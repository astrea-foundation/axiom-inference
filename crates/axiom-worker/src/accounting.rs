//! A private, bounded queue of signed public accounting metadata, never text.
use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{SignedDocument, sha256, strict};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_PENDING: usize = 256;
const MAX_DOCUMENT: u64 = 200 * 1024;

pub struct ReceiptOutbox {
    directory: PathBuf,
    lock: Mutex<HashMap<PathBuf, Retry>>,
}

#[derive(Default)]
struct Retry {
    busy: bool,
    after: Option<Instant>,
    failures: u32,
}

// Dropping the delivery future (including the fast-path timeout) releases
// the claim without losing the durable bill or immediately retrying it.
struct Claim<'a> {
    outbox: &'a ReceiptOutbox,
    path: &'a Path,
    complete: bool,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        if let Ok(mut entries) = self.outbox.lock.lock()
            && let Some(retry) = entries.get_mut(self.path)
        {
            retry.busy = false;
            retry.after = Some(Instant::now() + Duration::from_secs(15 << retry.failures.min(4)));
            retry.failures = retry.failures.saturating_add(1);
        }
    }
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
            lock: Mutex::new(HashMap::new()),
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
        if path.try_exists()? {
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
        let mut claim = {
            let mut entries = self
                .lock
                .lock()
                .map_err(|_| anyhow::anyhow!("receipt queue lock"))?;
            if !path.try_exists()? {
                entries.remove(path);
                return Ok(());
            }
            let retry = entries.entry(path.to_owned()).or_default();
            if retry.busy || retry.after.is_some_and(|time| time > Instant::now()) {
                return Ok(());
            }
            retry.busy = true;
            Claim {
                outbox: self,
                path,
                complete: false,
            }
        };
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
        let mut entries = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("receipt queue lock"))?;
        match fs::remove_file(path) {
            Ok(()) => File::open(&self.directory)?.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        entries.remove(path);
        // Do not let a completed guard affect a subsequent enqueue of the same bill.
        claim.complete = true;
        Ok(())
    }

    pub async fn flush(&self, http: &reqwest::Client, origin: &str) -> Result<()> {
        use futures_util::{StreamExt, stream};
        let paths = {
            let mut entries = self
                .lock
                .lock()
                .map_err(|_| anyhow::anyhow!("receipt queue lock"))?;
            let mut paths = self.pending()?;
            entries.retain(|path, _| paths.binary_search(path).is_ok());
            let now = Instant::now();
            paths.retain(|path| {
                entries
                    .get(path)
                    .is_none_or(|retry| !retry.busy && retry.after.is_none_or(|time| time <= now))
            });
            paths.sort_by_key(|path| entries.get(path).and_then(|retry| retry.after));
            paths.truncate(32);
            paths
        };
        let results = stream::iter(
            paths
                .into_iter()
                .map(|path| async move { self.deliver(http, origin, &path).await }),
        )
        .buffer_unordered(4)
        .collect::<Vec<_>>()
        .await;
        // Report the first error only after independent attempts have finished.
        results.into_iter().collect()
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

    #[tokio::test]
    async fn concurrent_flush_skips_deferred_receipt_and_settles_its_neighbor_once() {
        use axum::{Json, Router, routing::post};
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let outbox = ReceiptOutbox::open(root.path().join("receipts")).unwrap();
        for name in ["first", "second"] {
            outbox
                .enqueue(&SignedDocument {
                    payload: name.into(),
                    signature: "11".repeat(64),
                })
                .unwrap();
        }
        let paths = outbox.pending().unwrap();
        let deferred = outbox.read(&paths[0]).unwrap().payload;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let app = Router::new().route(
            "/api/v1/pool/internal/receipts",
            post(move |Json(doc): Json<SignedDocument>| {
                let accepted = doc.payload != deferred;
                seen.lock().unwrap().push(doc.payload);
                async move { Json(serde_json::json!({"accepted":accepted})) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let (flush, delivery) = tokio::join!(
            outbox.flush(&http, &origin),
            outbox.deliver(&http, &origin, &paths[1])
        );
        assert!(flush.is_err());
        delivery.unwrap();
        outbox.flush(&http, &origin).await.unwrap();
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert_eq!(outbox.pending().unwrap(), paths[..1]);
        assert_eq!(outbox.lock.lock().unwrap().len(), 1);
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
