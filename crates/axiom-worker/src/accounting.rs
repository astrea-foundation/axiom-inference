//! A private, bounded queue of signed public accounting metadata, never text.
use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{SignedDocument, sha256, strict};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

const MAX_PENDING: usize = 256;
const MAX_DOCUMENT: u64 = 200 * 1024;

pub struct ReceiptOutbox {
    directory: PathBuf,
    lock: Mutex<()>,
}

impl ReceiptOutbox {
    pub fn open(directory: PathBuf) -> Result<Self> {
        if !directory.exists() {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&directory)?;
        }
        let metadata = fs::symlink_metadata(&directory)?;
        ensure!(
            metadata.is_dir() && !metadata.is_symlink(),
            "private receipt directory required"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "receipt directory permissions are too broad"
            );
        }
        let value = Self {
            directory,
            lock: Mutex::new(()),
        };
        value.pending()?;
        Ok(value)
    }

    fn pending(&self) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().context("receipt filename")?;
            let metadata = fs::symlink_metadata(entry.path())?;
            ensure!(
                metadata.is_file() && !metadata.is_symlink() && metadata.len() <= MAX_DOCUMENT,
                "invalid receipt file"
            );
            if name.starts_with(".pending-") && name.ends_with(".tmp") {
                // A crash before atomic rename cannot leave a committed bill.
                fs::remove_file(entry.path())?;
                continue;
            }
            ensure!(
                name.strip_suffix(".json")
                    .is_some_and(|digest| axiom_pool_protocol::hex_bytes(digest, 32).is_ok()),
                "invalid receipt filename"
            );
            paths.push(entry.path());
            ensure!(paths.len() <= MAX_PENDING, "receipt backlog exceeds limit");
        }
        paths.sort();
        Ok(paths)
    }

    pub fn ensure_capacity(&self) -> Result<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("receipt queue lock"))?;
        ensure!(
            !fs::metadata(&self.directory)?.permissions().readonly(),
            "receipt storage is read-only"
        );
        ensure!(
            self.pending()?.len() <= MAX_PENDING - 32,
            "receipt accounting backlog is full"
        );
        Ok(())
    }

    pub fn enqueue(&self, document: &SignedDocument) -> Result<PathBuf> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("receipt queue lock"))?;
        let raw = serde_json::to_vec(document)?;
        ensure!(
            raw.len() as u64 <= MAX_DOCUMENT,
            "receipt document too large"
        );
        let path = self.directory.join(format!("{}.json", sha256(&raw)));
        if path.exists() {
            ensure!(
                self.read(&path)?.payload == document.payload && fs::read(&path)? == raw,
                "receipt collision"
            );
            return Ok(path);
        }
        ensure!(self.pending()?.len() < MAX_PENDING, "receipt queue full");
        let temporary = self
            .directory
            .join(format!(".pending-{}.tmp", axiom_pool_protocol::random_id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        fs::rename(&temporary, &path)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(path)
    }

    fn read(&self, path: &Path) -> Result<SignedDocument> {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_file() && !metadata.is_symlink() && metadata.len() <= MAX_DOCUMENT,
            "invalid receipt file"
        );
        let raw = fs::read(path)?;
        ensure!(
            path.file_stem().and_then(|v| v.to_str()) == Some(sha256(&raw).as_str()),
            "receipt file digest mismatch"
        );
        strict::decode(&raw)
    }

    pub async fn deliver(&self, http: &reqwest::Client, origin: &str, path: &Path) -> Result<()> {
        let document = self.read(path)?;
        let response = http
            .post(format!("{origin}/api/v1/pool/internal/receipts"))
            .json(&document)
            .send()
            .await?
            .error_for_status()?;
        ensure!(
            crate::engine::bounded_json(response, 64 * 1024).await?["accepted"] == true,
            "accounting receipt was not accepted"
        );
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("receipt queue lock"))?;
        match fs::remove_file(path) {
            Ok(()) => File::open(&self.directory)?.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub async fn flush(&self, http: &reqwest::Client, origin: &str) -> Result<()> {
        let paths = {
            let _guard = self
                .lock
                .lock()
                .map_err(|_| anyhow::anyhow!("receipt queue lock"))?;
            self.pending()?
        };
        for path in paths.into_iter().take(32) {
            // Another completion may have delivered this same idempotent bill.
            if path.exists() {
                self.deliver(http, origin, &path).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_receipts_survive_reopen_and_enqueue_is_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("receipts");
        let receipt = SignedDocument {
            payload: "public-usage-test".into(),
            signature: "11".repeat(64),
        };
        let path = ReceiptOutbox::open(directory.clone())
            .unwrap()
            .enqueue(&receipt)
            .unwrap();
        let outbox = ReceiptOutbox::open(directory).unwrap();
        assert_eq!(outbox.pending().unwrap(), vec![path.clone()]);
        assert_eq!(outbox.enqueue(&receipt).unwrap(), path);
        fs::write(&path, b"tampered").unwrap();
        assert!(outbox.read(&path).is_err());
    }

    #[tokio::test]
    async fn interrupted_callback_keeps_a_durable_bill_for_idempotent_retry() {
        use axum::{Json, Router, http::StatusCode, routing::post};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let app = Router::new().route(
            "/api/v1/pool/internal/receipts",
            post(move |Json(_): Json<SignedDocument>| {
                let seen = seen.clone();
                async move {
                    let count = seen.fetch_add(1, Ordering::SeqCst);
                    (
                        if count == 0 {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::OK
                        },
                        Json(serde_json::json!({"accepted": count > 0})),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("receipts");
        let outbox = ReceiptOutbox::open(directory.clone()).unwrap();
        let receipt = SignedDocument {
            payload: "synthetic-public-meter".into(),
            signature: "11".repeat(64),
        };
        let path = outbox.enqueue(&receipt).unwrap();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        assert!(outbox.deliver(&http, &origin, &path).await.is_err());
        assert!(path.is_file());
        drop(outbox);
        let reopened = ReceiptOutbox::open(directory).unwrap();
        reopened.flush(&http, &origin).await.unwrap();
        assert!(reopened.pending().unwrap().is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        task.abort();
    }

    #[cfg(unix)]
    #[test]
    fn shared_or_symlinked_receipt_storage_is_rejected() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("shared");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ReceiptOutbox::open(directory.clone()).is_err());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(
            root.path(),
            directory.join(format!("{}.json", "11".repeat(32))),
        )
        .unwrap();
        assert!(ReceiptOutbox::open(directory).is_err());
    }
}
