use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{
    IDENTITY_DOMAIN, PROTOCOL, SignedDocument, sign, strict,
    types::{WorkerEvidence, WorkerIdentity},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    #[default]
    Tinfoil,
    Direct,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub provider: Provider,
    pub listen: std::net::SocketAddr,
    pub public_origin: String,
    pub controller_origin: String,
    /// Measured opt-in to account-owned controller admission and settlement.
    #[serde(default)]
    pub account_controller: bool,
    pub issuer: String,
    pub issuer_key: String,
    /// Further account controllers (direct account-controller mode only).
    /// Each registers this boot, renews its own lease and settles only the
    /// grants it issued; the primary controller alone determines liveness.
    #[serde(default)]
    pub additional_controllers: Vec<ControllerConfig>,
    pub worker_id: String,
    pub model_root: PathBuf,
    pub model_manifest_file: PathBuf,
    #[serde(default)]
    pub deployment_digest: String,
    #[serde(default)]
    pub encryption_key_file: PathBuf,
    #[serde(default)]
    pub identity_key_file: PathBuf,
    pub boot_state_file: PathBuf,
    pub attestation_socket: PathBuf,
    #[serde(default)]
    pub policy_file: PathBuf,
    #[serde(default)]
    pub workload_manifest_file: PathBuf,
    pub verifier: Option<axiom_pool_client::attestation::VerifierConfig>,
    #[serde(default)]
    pub evidence_binary: PathBuf,
    #[serde(default)]
    pub evidence_binary_sha256: String,
    pub llm_origin: Option<String>,
    pub video_origin: Option<String>,
    pub image_origin: Option<String>,
    pub llm_model: Option<String>,
    #[serde(default)]
    pub fixture: bool,
}
/// A measured account controller: its HTTPS origin is also its grant issuer.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub origin: String,
    pub issuer_key: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelManifest {
    pub schema_version: u32,
    pub files: Vec<ModelFile>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}

#[cfg(test)]
mod provider_tests {
    use super::*;

    fn value() -> serde_json::Value {
        json!({
            "listen": "127.0.0.1:8005", "public_origin": "https://worker.example",
            "controller_origin": "https://controller.example", "issuer": "https://controller.example",
            "issuer_key": "11".repeat(32), "worker_id": "22".repeat(16),
            "model_root": "/models", "model_manifest_file": "/models.json",
            "deployment_digest": "33".repeat(32),
            "boot_state_file": "/private/worker.boot", "attestation_socket": "/private/attestation.sock",
            "verifier": null, "llm_origin": "http://127.0.0.1:8000", "llm_model": "example"
        })
    }

    #[cfg(feature = "test-fixture")]
    #[tokio::test(start_paused = true)]
    async fn four_public_proofs_and_renewal_fit_the_scheduling_window() {
        // Model each collection as long as the entire 14.3 s historical
        // transport preparation sample. This is a queue test, not a GPU benchmark.
        let fixture = axiom_pool_protocol::test_support::Fixture::new();
        let collector = Collector::new(
            fixture.worker,
            fixture.worker_key,
            serde_json::from_value(value()).unwrap(),
        );
        let duration = Duration::from_millis(14_300);
        let start = tokio::time::Instant::now();
        let mut jobs = Vec::new();
        for _ in 0..5 {
            let slots = collector.slots.clone();
            jobs.push(tokio::spawn(async move {
                let _permit = slots.acquire_owned().await.unwrap();
                let wait = start.elapsed();
                tokio::time::sleep(duration).await;
                (wait, start.elapsed())
            }));
            tokio::task::yield_now().await;
        }
        for (i, job) in jobs.into_iter().enumerate() {
            let (wait, total) = job.await.unwrap();
            assert_eq!(wait, duration * (i as u32 / 2));
            let seconds = if i == 4 { 90 } else { 70 };
            assert!(total < Duration::from_secs(seconds));
        }
    }

    #[test]
    fn existing_configuration_defaults_to_tinfoil_and_unknown_providers_fail() {
        let default: Config = serde_json::from_value(value()).unwrap();
        assert_eq!(default.provider, Provider::Tinfoil);
        // "chutes" is a retired provider; its configurations must fail closed.
        for provider in ["ordinary_tls", "chutes"] {
            let mut unknown = value();
            unknown["provider"] = json!(provider);
            assert!(serde_json::from_value::<Config>(unknown).is_err());
        }
    }

    #[tokio::test]
    async fn direct_deployment_digest_is_only_a_hint_and_nonce_paths_are_rejected() {
        let mut v = value();
        v["provider"] = json!("direct");
        let cfg: Config = serde_json::from_value(v).unwrap();
        assert_eq!(discover_deployment(&cfg).await.unwrap(), "33".repeat(32));
        assert!(local_document(&cfg, "../different-endpoint").await.is_err());
        let mut bad = cfg.clone();
        bad.deployment_digest = "unverified".into();
        assert!(discover_deployment(&bad).await.is_err());
    }
}

pub async fn local_document(config: &Config, challenge: &str) -> Result<serde_json::Value> {
    axiom_pool_protocol::hex_bytes(challenge, 32)?;
    let http = reqwest::Client::builder()
        .unix_socket(config.attestation_socket.clone())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()?;
    let request = match config.provider {
        Provider::Tinfoil => http.get(format!(
            "http://localhost/.well-known/tinfoil-attestation/v3?nonce={challenge}"
        )),
        Provider::Direct => {
            anyhow::bail!("direct collection requires the worker's own boot identity")
        }
    };
    let response = request.send().await?.error_for_status()?;
    crate::engine::bounded_json(response, 8 * 1024 * 1024).await
}

/// A hint for public manifest lookup. The installed verifier must subsequently
/// authenticate this digest, complete CPU/GPU evidence and both endorsed keys.
pub async fn discover_deployment(config: &Config) -> Result<String> {
    if config.provider == Provider::Direct {
        // This is only a release lookup hint. The installed verifier must
        // authenticate the release; a configured digest is never trusted alone.
        axiom_pool_protocol::hex_bytes(&config.deployment_digest, 32)?;
        return Ok(config.deployment_digest.clone());
    }
    let value = local_document(config, &axiom_pool_protocol::random_challenge()).await?;
    let entries = value["collateral"]
        .as_array()
        .context("missing provenance")?;
    let matches = entries
        .iter()
        .filter(|v| v["format"] == "https://tinfoil.sh/collateral/sigstore-code/v1")
        .collect::<Vec<_>>();
    ensure!(matches.len() == 1, "ambiguous provenance");
    let digest = matches[0]["data"]["digest"]
        .as_str()
        .context("missing deployment digest")?;
    axiom_pool_protocol::hex_bytes(digest, 32)?;
    Ok(digest.into())
}
pub fn check_models(root: &Path, manifest: &Path) -> Result<String> {
    let raw = std::fs::read(manifest)?;
    ensure!(raw.len() <= 1024 * 1024, "model manifest limit");
    let model: ModelManifest = strict::decode(&raw)?;
    ensure!(
        model.schema_version == 1 && !model.files.is_empty() && model.files.len() <= 4096,
        "invalid model manifest"
    );
    let root = root.canonicalize()?;
    let mut seen = std::collections::BTreeSet::new();
    let mut inventory = std::collections::BTreeSet::new();
    fn walk(
        root: &Path,
        at: &Path,
        depth: usize,
        out: &mut std::collections::BTreeSet<PathBuf>,
    ) -> Result<()> {
        ensure!(depth <= 32, "model directory depth");
        for entry in std::fs::read_dir(at)? {
            let path = entry?.path();
            let kind = path.symlink_metadata()?.file_type();
            ensure!(!kind.is_symlink(), "model symlinks forbidden");
            if kind.is_dir() {
                walk(root, &path, depth + 1, out)?
            } else {
                ensure!(kind.is_file() && out.len() < 4096, "model inventory limit");
                out.insert(path.strip_prefix(root)?.to_owned());
            }
        }
        Ok(())
    }
    walk(&root, &root, 0, &mut inventory)?;
    for file in model.files {
        axiom_pool_protocol::hex_bytes(&file.sha256, 32)?;
        ensure!(
            !file.path.is_absolute()
                && file
                    .path
                    .components()
                    .all(|p| matches!(p, Component::Normal(_)))
                && seen.insert(file.path.clone()),
            "invalid/duplicate model path"
        );
        let path = root.join(&file.path);
        ensure!(
            !path.is_symlink() && path.canonicalize()?.starts_with(&root),
            "model path escape"
        );
        ensure!(
            path.metadata()?.len() == file.bytes && file.bytes <= 200 * 1024 * 1024 * 1024,
            "model size mismatch"
        );
        let mut stream = std::fs::File::open(path)?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0u8; 8 * 1024 * 1024];
        loop {
            let count = stream.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        ensure!(
            hex::encode(hash.finalize()) == file.sha256,
            "model hash mismatch"
        );
    }
    ensure!(inventory == seen, "unlisted model artifact");
    Ok(axiom_pool_protocol::sha256(raw))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityStatement {
    pub worker: WorkerIdentity,
    pub challenge: String,
    pub issued_at: u64,
    pub expires_at: u64,
}
pub struct Collector {
    pub identity: WorkerIdentity,
    key: ed25519_dalek::SigningKey,
    config: Config,
    slots: Arc<tokio::sync::Semaphore>,
}
impl Collector {
    pub fn new(
        identity: WorkerIdentity,
        key: ed25519_dalek::SigningKey,
        config: Config,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity,
            key,
            config,
            slots: Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }
    pub async fn proof(&self, challenge: String) -> Result<WorkerEvidence> {
        axiom_pool_protocol::hex_bytes(&challenge, 32)?;
        let _permit = self.slots.clone().acquire_owned().await?;
        let (document, manifest, policy) = if self.config.fixture {
            ensure!(cfg!(feature = "test-fixture"), "fixture unavailable");
            (
                json!({"test_fixture_only":true}),
                SignedDocument {
                    payload: String::new(),
                    signature: String::new(),
                },
                SignedDocument {
                    payload: String::new(),
                    signature: String::new(),
                },
            )
        } else {
            if self.config.provider == Provider::Direct {
                let document = direct_document(&self.config, &challenge, &self.identity).await?;
                let manifest = read_signed_document(&self.config.workload_manifest_file).await?;
                let policy = read_signed_document(&self.config.policy_file).await?;
                (document, manifest, policy)
            } else {
                let document = local_document(&self.config, &challenge).await?;
                let release_http = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(20))
                    .build()?;
                let manifest = release_http
                    .get(format!(
                        "{}/api/v1/pool/manifests/{}",
                        self.config.controller_origin, self.identity.deployment_digest
                    ))
                    .send()
                    .await?
                    .error_for_status()?;
                let manifest: SignedDocument = strict::decode(&serde_json::to_vec(
                    &crate::engine::bounded_json(manifest, 180 * 1024).await?,
                )?)?;
                let policy = release_http
                    .get(format!(
                        "{}/api/v1/pool/trust-policy",
                        self.config.controller_origin
                    ))
                    .send()
                    .await?
                    .error_for_status()?;
                let policy: SignedDocument = strict::decode(&serde_json::to_vec(
                    &crate::engine::bounded_json(policy, 180 * 1024).await?,
                )?)?;
                (document, manifest, policy)
            }
        };
        let now = crate::now();
        let statement = IdentityStatement {
            worker: self.identity.clone(),
            challenge: challenge.clone(),
            issued_at: now,
            expires_at: now + 240,
        };
        Ok(WorkerEvidence {
            protocol: PROTOCOL.into(),
            challenge,
            identity: sign(&statement, &self.key, IDENTITY_DOMAIN)?,
            document,
            manifest,
            policy,
        })
    }
    pub async fn register(&self, http: &reqwest::Client) -> Result<SignedDocument> {
        self.register_with(http, &self.config.controller_origin)
            .await
    }
    /// Register this boot with one configured controller and return its lease.
    pub async fn register_with(
        &self,
        http: &reqwest::Client,
        controller_origin: &str,
    ) -> Result<SignedDocument> {
        let (certificate, _) = self.register_with_verified(http, controller_origin).await?;
        Ok(certificate)
    }
    /// Register this boot with one configured controller, returning both the lease
    /// and the expiry of the locally verified self-evidence used during registration.
    pub async fn register_with_verified(
        &self,
        http: &reqwest::Client,
        controller_origin: &str,
    ) -> Result<(SignedDocument, Option<u64>)> {
        let response = http
            .post(format!(
                "{controller_origin}/api/v1/pool/internal/challenges"
            ))
            .json(&json!({}))
            .send()
            .await?
            .error_for_status()?;
        let value = crate::engine::bounded_json(response, 16 * 1024).await?;
        let challenge = value["challenge"]
            .as_str()
            .context("missing admission challenge")?
            .to_owned();
        let evidence = self.proof(challenge.clone()).await?;
        let verified_until = if !self.config.fixture {
            let verified = self
                .config
                .verifier
                .as_ref()
                .context("installed worker verifier required")?
                .verify(
                    http,
                    evidence.clone(),
                    &challenge,
                    &self.identity,
                    self.config
                        .verifier
                        .as_ref()
                        .context("installed verifier required")?
                        .minimum_policy_sequence,
                    &tokio_util::sync::CancellationToken::new(),
                )
                .await?;
            Some(verified.expires_at())
        } else {
            None
        };
        let response = http
            .post(format!("{controller_origin}/api/v1/pool/internal/register"))
            .json(&json!({"evidence":evidence}))
            .send()
            .await?
            .error_for_status()?;
        let value = crate::engine::bounded_json(response, 64 * 1024).await?;
        let certificate = strict::decode(&serde_json::to_vec(&value["certificate"])?)?;
        Ok((certificate, verified_until))
    }
}

async fn read_signed_document(path: &std::path::Path) -> Result<SignedDocument> {
    let raw = tokio::fs::read(path).await?;
    ensure!(raw.len() <= 180 * 1024, "release document limit");
    strict::decode(&raw)
}

pub async fn direct_document(
    config: &Config,
    challenge: &str,
    worker: &WorkerIdentity,
) -> Result<serde_json::Value> {
    use tokio::io::AsyncWriteExt;
    axiom_pool_protocol::hex_bytes(challenge, 32)?;
    ensure!(
        config.provider == Provider::Direct
            && !config.fixture
            && worker.evidence_profile == "axiom-snp-nvidia-v1",
        "direct production evidence required"
    );
    ensure!(
        config.evidence_binary.is_absolute()
            && axiom_pool_protocol::sha256(tokio::fs::read(&config.evidence_binary).await?)
                == config.evidence_binary_sha256,
        "installed evidence collector digest mismatch"
    );
    let mut child = tokio::process::Command::new(&config.evidence_binary)
        .env_clear()
        .kill_on_drop(true)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().context("collector stdin")?;
    input
        .write_all(&serde_json::to_vec(
            &json!({"challenge": challenge, "worker": worker}),
        )?)
        .await?;
    drop(input);
    let output = tokio::time::timeout(Duration::from_secs(45), child.wait_with_output()).await??;
    ensure!(
        output.status.success() && output.stdout.len() <= 2 * 1024 * 1024,
        "direct evidence collection failed"
    );
    strict::decode(&output.stdout)
}
pub async fn challenge_handler(
    collector: Arc<Collector>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Challenge {
        challenge: String,
    }
    let value: Challenge = match strict::decode(&body) {
        Ok(v) => v,
        Err(_) => return axum::http::StatusCode::BAD_REQUEST.into_response(),
    };
    match collector.proof(value.challenge).await {
        Ok(value) => {
            let mut response = axum::Json(value).into_response();
            response.headers_mut().insert(
                "cache-control",
                axum::http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(_) => axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
