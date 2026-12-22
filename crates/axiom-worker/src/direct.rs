//! Single-worker operation with an independently held operator issuer key.
//! The operator must verify fresh full evidence before issuing a boot lease.
//! This mode reuses production HPKE, request proofs, scheduling and receipts;
//! account-controller mode uses durable service-owned claims and settlement.
//! Neither mode permits fixture verification or a provider SDK fallback.

use crate::{
    admission::{Admission, HttpAdmission},
    bootstrap::{Collector, Config, Provider, check_models},
    engine::PrivateEngines,
    runtime::{ControllerSpec, Core, MAX_CONTROLLERS},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use axiom_pool_protocol::{
    SignedDocument,
    crypto::Identity,
    strict,
    types::{Grant, WorkerIdentity},
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::StreamExt;
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::sync::Mutex;
use tower::ServiceExt;
use zeroize::Zeroizing;

struct LocalAdmission {
    consumed: Mutex<BTreeMap<String, u64>>,
    receipts: PathBuf,
}

#[async_trait]
impl Admission for LocalAdmission {
    async fn claim(&self, grant: &Grant, proof: &str, _wire: &str, _job: &str) -> Result<()> {
        ensure!(
            grant.max_charge_microusd == 0
                && grant.pricing.is_none()
                && grant.price_version == "pool-free-preview-v1",
            "direct operator mode accepts only free grants"
        );
        let keys = [
            format!("grant:{}", grant.binding.grant_jti),
            format!("reservation:{}", grant.binding.reservation_id),
            format!(
                "attempt:{}:{}:{}",
                grant.binding.account, grant.binding.request_id, grant.binding.attempt_id
            ),
            format!("proof:{proof}"),
        ];
        let mut consumed = self.consumed.lock().await;
        consumed.retain(|_, expiry| *expiry > crate::now());
        ensure!(
            consumed.len() <= 32764 && keys.iter().all(|k| !consumed.contains_key(k)),
            "direct request replay/budget"
        );
        let expiry = grant
            .binding
            .limits
            .deadline
            .max(grant.expires_at)
            .saturating_add(30);
        consumed.extend(keys.into_iter().map(|k| (k, expiry)));
        Ok(())
    }
    async fn finish(&self, receipt: &SignedDocument) -> Result<()> {
        // Public signed accounting metadata only. The same receipt is inside
        // the authenticated response terminal. No prompt or output is stored.
        let raw = serde_json::to_vec(receipt)?;
        ensure!(raw.len() <= 180 * 1024, "direct receipt limit");
        let name = axiom_pool_protocol::sha256(&raw);
        // This free operator mode has no external billing ledger. Retain a
        // bounded recent metadata history; every client receives its own
        // signed terminal receipt independently of this diagnostic history.
        let mut previous =
            std::fs::read_dir(&self.receipts)?.collect::<std::io::Result<Vec<_>>>()?;
        if previous.len() >= 1024 {
            previous.sort_by_key(|entry| entry.metadata().and_then(|m| m.modified()).ok());
            for entry in previous.iter().take(previous.len() - 1023) {
                std::fs::remove_file(entry.path())?;
            }
        }
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.receipts.join(format!("{name}.json")))?;
        file.write_all(&raw)?;
        file.sync_all()?;
        Ok(())
    }
    async fn failed(&self, _grant: &Grant, _status: &str) -> Result<()> {
        Ok(())
    }
    async fn cancelled(&self, _grant: &Grant) -> Result<bool> {
        Ok(false)
    }
}

struct DirectState {
    collector: Arc<Collector>,
    crypto: Mutex<Option<Identity>>,
    signing: ed25519_dalek::SigningKey,
    cfg: Config,
    core: Mutex<Option<Arc<Core>>>,
    admission_lock: Mutex<()>,
    own_evidence_until: AtomicU64,
    maintenance: AtomicBool,
}

fn protected_mounts(raw: &str) -> Result<()> {
    for (path, kind) in [("/", "squashfs"), ("/models", "tmpfs")] {
        let mounted = raw.lines().any(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            fields.len() >= 10
                && fields[4] == path
                && fields[5].split(',').any(|v| v == "ro")
                && fields
                    .iter()
                    .position(|v| *v == "-")
                    .and_then(|i| fields.get(i + 1))
                    == Some(&kind)
        });
        ensure!(
            mounted,
            "direct inference requires the measured read-only guest and private read-only models"
        );
    }
    Ok(())
}

fn verifying_key(hex_key: &str) -> Result<ed25519_dalek::VerifyingKey> {
    Ok(ed25519_dalek::VerifyingKey::from_bytes(
        &axiom_pool_protocol::hex_bytes(hex_key, 32)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("issuer key length"))?,
    )?)
}

/// (issuer origin, issuer key) of every measured controller; index 0 is primary.
fn controllers(cfg: &Config) -> Vec<(String, String)> {
    std::iter::once((cfg.issuer.clone(), cfg.issuer_key.clone()))
        .chain(
            cfg.additional_controllers
                .iter()
                .map(|c| (c.origin.clone(), c.issuer_key.clone())),
        )
        .collect()
}

/// Additional controllers exist only for account-controller mode, use
/// distinct HTTPS origins, and are bounded.
fn validate_controllers(cfg: &Config) -> Result<()> {
    if cfg.additional_controllers.is_empty() {
        return Ok(());
    }
    ensure!(
        cfg.account_controller && cfg.additional_controllers.len() < MAX_CONTROLLERS,
        "additional controllers require account-controller mode"
    );
    let mut origins = std::collections::BTreeSet::from([cfg.public_origin.clone()]);
    for (origin, key) in controllers(cfg) {
        axiom_pool_protocol::origin(&origin, false)?;
        verifying_key(&key)?;
        ensure!(
            origins.insert(origin),
            "controller origins must be distinct"
        );
    }
    Ok(())
}

fn sync_preverified_evidence(
    own_evidence_until: &AtomicU64,
    preverified_until: Option<u64>,
    cert_expires_at: u64,
) -> bool {
    if let Some(until) = preverified_until {
        own_evidence_until.fetch_max(until, Ordering::AcqRel);
    }
    own_evidence_until.load(Ordering::Acquire) < cert_expires_at
}

/// `registered_at` is the controller's epoch from before this worker started
/// its own registration. A lease from anywhere else has none, and can only
/// extend an open controller.
async fn activate(
    state: &DirectState,
    controller: usize,
    certificate: SignedDocument,
    preverified_until: Option<u64>,
    registered_at: Option<u64>,
) -> Result<()> {
    // The public relay bounds waiting control requests. Coalesce leases
    // for the same already verified boot instead of rejecting concurrent
    // customers or repeating manufacturer requests for each customer.
    let _slot = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        state.admission_lock.lock(),
    )
    .await?;
    ensure!(
        !state.maintenance.load(Ordering::Acquire),
        "boot is in maintenance"
    );
    let configured = controllers(&state.cfg);
    let (_, issuer_key) = configured.get(controller).context("unknown controller")?;
    let public = verifying_key(issuer_key)?;
    let cert: crate::runtime::AdmissionCertificate =
        axiom_pool_protocol::verify(&certificate, &public, "axiom-pool-admission-v1")?;
    crate::runtime::validate_certificate(&cert, &state.collector.identity)?;
    ensure!(
        cert.max_sequences <= 4
            && (state.cfg.video_origin.is_none() || cert.max_sequences >= 2)
            && cert.token_budget <= 65536,
        "direct lease exceeds measured engine capacity"
    );
    protected_mounts(&tokio::fs::read_to_string("/proc/self/mountinfo").await?)?;
    if sync_preverified_evidence(
        &state.own_evidence_until,
        preverified_until,
        cert.expires_at,
    ) {
        let challenge = axiom_pool_protocol::random_challenge();
        let evidence = state.collector.proof(challenge.clone()).await?;
        let verifier = state
            .cfg
            .verifier
            .as_ref()
            .context("installed direct verifier required")?;
        let verified = verifier
            .verify(
                &reqwest::Client::new(),
                evidence,
                &challenge,
                &state.collector.identity,
                verifier.minimum_policy_sequence,
                &tokio_util::sync::CancellationToken::new(),
            )
            .await?;
        ensure!(
            verified.expires_at() >= cert.expires_at,
            "self appraisal cannot cover admission"
        );
        state
            .own_evidence_until
            .store(verified.expires_at(), Ordering::Release);
    }
    let mut current = state.core.lock().await;
    if let Some(core) = current.as_ref() {
        match registered_at {
            Some(epoch) => core.register_controller(controller, &certificate, epoch)?,
            None => core.renew_controller(controller, &certificate)?,
        }
    } else {
        // Only the primary controller's verified lease commits this boot.
        ensure!(
            controller == 0,
            "primary controller must admit this boot first"
        );
        let receipts = state
            .cfg
            .boot_state_file
            .parent()
            .context("private state directory")?
            .join("receipts");
        tokio::fs::create_dir_all(&receipts).await?;
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&receipts, std::fs::Permissions::from_mode(0o700)).await?;
        // The measured supervisor supplies the same profile to Comfy and this worker.
        let profile =
            std::env::var("AXIOM_IMAGE_MODEL_PROFILE").unwrap_or_else(|_| "legacy".into());
        let engine = Arc::new(
            PrivateEngines::new(
                state.cfg.llm_origin.clone(),
                state.cfg.image_origin.clone(),
                state.cfg.llm_model.clone(),
                state.cfg.video_origin.clone(),
            )?
            .with_image_profile(&profile)?,
        );
        // First activation is recoverable: the initramfs sets the next
        // boot back to stock. Only a fully verified, operator-leased boot
        // re-arms this exact immutable candidate for subsequent starts.
        let status = tokio::process::Command::new("/usr/local/bin/axiom-direct-commit-boot")
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await?;
        ensure!(status.success(), "verified boot could not be committed");
        let admission: Arc<dyn Admission> = if state.cfg.account_controller {
            Arc::new(HttpAdmission::new(
                state.cfg.controller_origin.clone(),
                state.collector.identity.clone(),
                state.signing.clone(),
                false,
                receipts.clone(),
            )?)
        } else {
            Arc::new(LocalAdmission {
                consumed: Mutex::new(BTreeMap::new()),
                receipts: receipts.clone(),
            })
        };
        let mut specs = vec![ControllerSpec {
            issuer: state.cfg.issuer.clone(),
            issuer_key: public,
            admission,
        }];
        // Each additional controller keeps its own private receipt outbox,
        // so its settlement can never be delivered to another ledger.
        for (index, extra) in state.cfg.additional_controllers.iter().enumerate() {
            let outbox = receipts.with_file_name(format!("receipts-controller-{}", index + 1));
            tokio::fs::create_dir_all(&outbox).await?;
            tokio::fs::set_permissions(&outbox, std::fs::Permissions::from_mode(0o700)).await?;
            specs.push(ControllerSpec {
                issuer: extra.origin.clone(),
                issuer_key: verifying_key(&extra.issuer_key)?,
                admission: Arc::new(HttpAdmission::new(
                    extra.origin.clone(),
                    state.collector.identity.clone(),
                    state.signing.clone(),
                    false,
                    outbox,
                )?),
            });
        }
        let core = Core::with_controllers(
            state.collector.identity.clone(),
            state
                .crypto
                .lock()
                .await
                .take()
                .context("direct boot already consumed")?,
            state.signing.clone(),
            specs,
            0,
            certificate,
            engine,
        )?;
        *current = Some(core);
    }
    Ok(())
}

const RECOVERY_DOMAIN: &str = "axiom-direct-boot-stock-next-v1";
const RECOVERY_ACK_DOMAIN: &str = "axiom-direct-boot-stock-next-ack-v1";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryApproval {
    schema: String,
    worker: WorkerIdentity,
    issued_at: u64,
    expires_at: u64,
    nonce: String,
}

fn verify_recovery(
    document: &SignedDocument,
    publisher: &str,
    worker: &WorkerIdentity,
    now: u64,
    consumed: &AtomicBool,
) -> Result<RecoveryApproval> {
    let approval: RecoveryApproval =
        axiom_pool_protocol::verify(document, &verifying_key(publisher)?, RECOVERY_DOMAIN)?;
    ensure!(
        approval.schema == RECOVERY_DOMAIN && approval.worker == *worker,
        "recovery approval must bind the exact running boot"
    );
    axiom_pool_protocol::hex_bytes(&approval.nonce, 32)?;
    ensure!(
        approval.issued_at <= now
            && now < approval.expires_at
            && approval.expires_at.saturating_sub(approval.issued_at) <= 300,
        "recovery approval must be current and bounded to five minutes"
    );
    ensure!(
        !consumed.swap(true, Ordering::AcqRel),
        "recovery already consumed"
    );
    Ok(approval)
}

async fn maintenance(State(state): State<Arc<DirectState>>, body: Bytes) -> Response {
    let result: Result<SignedDocument> = async {
        let document: SignedDocument = strict::decode(&body)?;
        let publisher = &state
            .cfg
            .verifier
            .as_ref()
            .context("publisher required")?
            .publisher_key;
        // Serialize with admission, including the first boot commit. Once
        // consumed, neither another approval nor a lease can re-arm this boot.
        let _slot = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            state.admission_lock.lock(),
        )
        .await?;
        let approval = verify_recovery(
            &document,
            publisher,
            &state.collector.identity,
            crate::now(),
            &state.maintenance,
        )?;
        if let Some(core) = state.core.lock().await.as_ref() {
            core.drain();
        }
        // No HTTP-supplied paths, commands or reboot. Failure leaves admission
        // closed; the operator must reconcile uncertain outcomes before power actions.
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::process::Command::new("/usr/local/bin/axiom-direct-stock-next")
                .env_clear()
                .kill_on_drop(true)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status(),
        )
        .await??;
        ensure!(status.success(), "stock recovery selection failed");
        axiom_pool_protocol::sign(
            &json!({
                "schema": RECOVERY_ACK_DOMAIN, "worker": state.collector.identity,
                "nonce": approval.nonce, "stock_next": true, "admission_closed": true,
                "rebooted": false,
            }),
            &state.signing,
            RECOVERY_ACK_DOMAIN,
        )
    }
    .await;
    match result {
        Ok(ack) => axum::Json(ack).into_response(),
        Err(_) => StatusCode::FORBIDDEN.into_response(),
    }
}

async fn admit(State(state): State<Arc<DirectState>>, body: Bytes) -> Response {
    let result = async {
        let certificate: SignedDocument = strict::decode(&body)?;
        // Operator leases are always issued by the primary controller.
        activate(&state, 0, certificate, None, None).await
    }
    .await;
    match result {
        Ok(()) => axum::Json(json!({"admitted": true})).into_response(),
        Err(_) => StatusCode::FORBIDDEN.into_response(),
    }
}

async fn forward(State(state): State<Arc<DirectState>>, request: Request) -> Response {
    let core = state.core.lock().await.clone();
    let Some(core) = core else {
        return unavailable(request).await;
    };
    if state.maintenance.load(Ordering::Acquire) && request.uri().path() != "/v1/control" {
        return unavailable(request).await;
    }
    crate::runtime::router(core)
        .oneshot(request)
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// The guest relay streams request bodies. Answering while one is still
/// arriving resets the loopback connection and hides this status behind a relay
/// failure. Discard the body first. The relay bounds its size and concurrency.
async fn unavailable(request: Request) -> Response {
    let mut body = request.into_body().into_data_stream();
    while let Some(Ok(_)) = body.next().await {}
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

fn is_live(core: Option<&crate::runtime::Core>, registers: bool) -> bool {
    // An idle boot may have no admission lease. Only quarantine (boot-wide or
    // every configured controller), a suspension that registration has not
    // resolved in time, or a broken local ledger makes it dead. Overload and
    // lease expiry are readiness. A suspended boot must stay live meanwhile,
    // because its controller checks liveness before it registers it again. A
    // boot leased by its operator never registers, so it cannot recover.
    core.is_none_or(|core| core.accepting() || (registers && core.serviceable()))
}

fn should_register_controller(
    maintenance: bool,
    core: Option<&crate::runtime::Core>,
    index: usize,
) -> bool {
    !maintenance && core.is_none_or(|core| core.registrable(index))
}

async fn liveness(State(state): State<Arc<DirectState>>) -> StatusCode {
    let core = state.core.lock().await;
    if is_live(core.as_deref(), state.cfg.account_controller) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn renewal_sleep(result: &Result<()>, expires_at: u64, now: u64) -> std::time::Duration {
    if result.is_ok() {
        std::time::Duration::from_secs(
            expires_at
                .saturating_sub(now)
                .saturating_sub(90)
                .clamp(1, 120),
        )
    } else {
        std::time::Duration::from_secs(20)
    }
}

/// Wait for the next registration. A suspended controller registers again
/// early, but never sooner than after a failed attempt.
async fn wait_to_register(
    core: Option<Arc<crate::runtime::Core>>,
    index: usize,
    pause: std::time::Duration,
) {
    let least = pause.min(std::time::Duration::from_secs(20));
    tokio::time::sleep(least).await;
    let suspended = async {
        match &core {
            Some(core) => core.controller_suspended(index).await,
            None => std::future::pending().await,
        }
    };
    let _ = tokio::time::timeout(pause - least, suspended).await;
}

pub async fn run(cfg: Config) -> Result<()> {
    ensure!(
        cfg.provider == Provider::Direct
            && !cfg.fixture
            && cfg.listen == "127.0.0.1:8005".parse()?
            && cfg.encryption_key_file.as_os_str().is_empty()
            && cfg.identity_key_file.as_os_str().is_empty(),
        "direct operation requires loopback ingress and fresh in-process production keys"
    );
    for origin in [&cfg.public_origin, &cfg.controller_origin, &cfg.issuer] {
        axiom_pool_protocol::origin(origin, false)?;
    }
    axiom_pool_protocol::hex_bytes(&cfg.worker_id, 16)?;
    axiom_pool_protocol::hex_bytes(&cfg.issuer_key, 32)?;
    axiom_pool_protocol::hex_bytes(&cfg.deployment_digest, 32)?;
    ensure!(
        cfg.model_root == std::path::Path::new("/models")
            && cfg.model_manifest_file == std::path::Path::new("/opt/axiom/models.json")
            && cfg.issuer
                == if cfg.account_controller {
                    cfg.controller_origin.clone()
                } else {
                    cfg.public_origin.clone()
                },
        "fixed direct model inventory and issuer origin required"
    );
    validate_controllers(&cfg)?;
    ensure!(cfg.verifier.is_some(), "installed direct verifier required");
    let parent = cfg
        .boot_state_file
        .parent()
        .context("private state directory")?;
    ensure!(parent.is_dir(), "private state directory required");
    use std::os::unix::fs::OpenOptionsExt;
    let _boot = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&cfg.boot_state_file)?;
    let encryption = Zeroizing::new(rand::random::<[u8; 32]>());
    let signing = Zeroizing::new(rand::random::<[u8; 32]>());
    let crypto = Identity::from_bytes(encryption.as_ref())?;
    let key = ed25519_dalek::SigningKey::from_bytes(&signing);
    let root = cfg.model_root.clone();
    let manifest = cfg.model_manifest_file.clone();
    let model_manifest =
        tokio::task::spawn_blocking(move || check_models(&root, &manifest)).await??;
    let identity = WorkerIdentity {
        worker_id: cfg.worker_id.clone(),
        boot_id: axiom_pool_protocol::random_challenge(),
        encryption_key: crypto.public_key.clone(),
        identity_key: hex::encode(key.verifying_key().as_bytes()),
        model_manifest,
        logical_origin: cfg.public_origin.clone(),
        evidence_profile: "axiom-snp-nvidia-v1".into(),
        deployment_digest: cfg.deployment_digest.clone(),
    };
    identity.validate(false)?;
    let collector = Collector::new(identity, key.clone(), cfg.clone());
    let state = Arc::new(DirectState {
        collector: collector.clone(),
        crypto: Mutex::new(Some(crypto)),
        signing: key,
        cfg: cfg.clone(),
        core: Mutex::new(None),
        admission_lock: Mutex::new(()),
        own_evidence_until: AtomicU64::new(0),
        maintenance: AtomicBool::new(false),
    });
    if cfg.account_controller {
        let http = reqwest::Client::builder()
            .user_agent("axiom-worker/1")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        // Independent loops: one controller's outage never delays another's
        // registration or lease renewal.
        for (index, (origin, _)) in controllers(&cfg).into_iter().enumerate() {
            let registration_state = state.clone();
            let http = http.clone();
            tokio::spawn(async move {
                loop {
                    let (wait_primary, register, epoch) = {
                        let core = registration_state.core.lock().await;
                        (
                            index > 0 && core.is_none(),
                            should_register_controller(
                                registration_state.maintenance.load(Ordering::Acquire),
                                core.as_deref(),
                                index,
                            ),
                            core.as_ref().map_or(0, |core| core.controller_epoch(index)),
                        )
                    };
                    if !register {
                        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                        continue;
                    }
                    if wait_primary {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        continue;
                    }
                    let result = async {
                        let (certificate, verified_until) = registration_state
                            .collector
                            .register_with_verified(&http, &origin)
                            .await?;
                        activate(
                            &registration_state,
                            index,
                            certificate,
                            verified_until,
                            Some(epoch),
                        )
                        .await
                    }
                    .await;
                    if result.is_err() {
                        // No credentials, request contents or vendor payloads enter logs.
                        eprintln!(
                            "account controller {index} registration or lease renewal failed"
                        );
                    }
                    let core = registration_state.core.lock().await.clone();
                    let expires_at = core
                        .as_ref()
                        .map_or(0, |core| core.controller_expires_at(index));
                    let pause = renewal_sleep(&result, expires_at, crate::now());
                    wait_to_register(core, index, pause).await;
                }
            });
        }
    }
    let router = Router::new()
        .route("/livez", get(liveness))
        .route(
            "/v1/maintenance",
            post(maintenance).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/v1/attestation",
            post(move |body: Bytes| crate::bootstrap::challenge_handler(collector.clone(), body))
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/admission",
            post(admit).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/bootstrap/healthz",
            get(|| async { axum::Json(json!({"profile":"axiom-snp-nvidia-v1"})) }),
        )
        .fallback(forward)
        .layer(DefaultBodyLimit::max(axiom_pool_protocol::MAX_REQUEST * 2))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            if let Some(core) = state.core.lock().await.as_ref() {
                core.quarantine();
            }
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_requires_publisher_exact_boot_and_bounded_current_approval() {
        let publisher = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let other = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let worker = WorkerIdentity {
            worker_id: "11".repeat(16),
            boot_id: "22".repeat(32),
            encryption_key: "33".repeat(32),
            identity_key: "44".repeat(32),
            model_manifest: "55".repeat(32),
            logical_origin: "https://worker.example".into(),
            evidence_profile: "axiom-snp-nvidia-v1".into(),
            deployment_digest: "66".repeat(32),
        };
        let public = hex::encode(publisher.verifying_key().as_bytes());
        let base = json!({"schema":RECOVERY_DOMAIN,"worker":worker,"issued_at":1000,
            "expires_at":1120,"nonce":"77".repeat(32)});
        let doc = axiom_pool_protocol::sign(&base, &publisher, RECOVERY_DOMAIN).unwrap();
        assert!(verify_recovery(&doc, &public, &worker, 1000, &AtomicBool::new(false)).is_ok());
        assert!(verify_recovery(&doc, &public, &worker, 1120, &AtomicBool::new(false)).is_err());
        assert!(verify_recovery(&doc, &public, &worker, 999, &AtomicBool::new(false)).is_err());
        let wrong = axiom_pool_protocol::sign(&base, &other, RECOVERY_DOMAIN).unwrap();
        assert!(verify_recovery(&wrong, &public, &worker, 1000, &AtomicBool::new(false)).is_err());
        for (field, value) in [
            ("boot_id", "88".repeat(32)),
            ("encryption_key", "88".repeat(32)),
            ("identity_key", "88".repeat(32)),
            ("deployment_digest", "88".repeat(32)),
            ("model_manifest", "88".repeat(32)),
            ("logical_origin", "https://other.example".into()),
        ] {
            let mut changed = base.clone();
            changed["worker"][field] = json!(value);
            let doc = axiom_pool_protocol::sign(&changed, &publisher, RECOVERY_DOMAIN).unwrap();
            assert!(
                verify_recovery(&doc, &public, &worker, 1000, &AtomicBool::new(false)).is_err()
            );
        }
        for (field, value) in [
            ("schema", json!("other-domain")),
            ("expires_at", json!(1301)),
            ("nonce", json!("bad")),
            ("extra", json!(true)),
        ] {
            let mut changed = base.clone();
            changed[field] = value;
            let doc = axiom_pool_protocol::sign(&changed, &publisher, RECOVERY_DOMAIN).unwrap();
            assert!(
                verify_recovery(&doc, &public, &worker, 1000, &AtomicBool::new(false)).is_err()
            );
        }
        let consumed = AtomicBool::new(false);
        assert!(verify_recovery(&wrong, &public, &worker, 1000, &consumed).is_err());
        assert!(
            !consumed.load(Ordering::Acquire),
            "invalid signatures do not consume recovery"
        );
        assert!(verify_recovery(&doc, &public, &worker, 1000, &consumed).is_ok());
        assert!(
            verify_recovery(&doc, &public, &worker, 1000, &consumed).is_err(),
            "approval replay refused"
        );
        let mut fresh = base.clone();
        fresh["nonce"] = json!("99".repeat(32));
        let fresh = axiom_pool_protocol::sign(&fresh, &publisher, RECOVERY_DOMAIN).unwrap();
        assert!(
            verify_recovery(&fresh, &public, &worker, 1000, &consumed).is_err(),
            "one transition per boot"
        );
    }

    fn account_config(extra: serde_json::Value) -> Config {
        serde_json::from_value(json!({
            "provider": "direct", "listen": "127.0.0.1:8005",
            "public_origin": "https://worker.example:8443",
            "controller_origin": "https://api.example", "account_controller": true,
            "issuer": "https://api.example", "issuer_key": "11".repeat(32),
            "additional_controllers": extra,
            "worker_id": "22".repeat(16), "model_root": "/models",
            "model_manifest_file": "/opt/axiom/models.json", "deployment_digest": "33".repeat(32),
            "boot_state_file": "/run/axiom-state/worker.boot",
            "attestation_socket": "/run/axiom-state/unused.sock",
            "verifier": null, "llm_origin": "http://127.0.0.1:10101", "llm_model": "example"
        }))
        .unwrap()
    }

    #[test]
    fn additional_controllers_are_bounded_distinct_and_account_only() {
        let staging =
            json!({"origin": "https://api-staging.example", "issuer_key": "11".repeat(32)});
        let cfg = account_config(json!([staging]));
        assert!(validate_controllers(&cfg).is_ok());
        assert_eq!(
            controllers(&cfg),
            vec![
                ("https://api.example".to_owned(), "11".repeat(32)),
                ("https://api-staging.example".to_owned(), "11".repeat(32)),
            ]
        );
        assert!(validate_controllers(&account_config(json!([]))).is_ok());
        let mut operator = cfg.clone();
        operator.account_controller = false;
        assert!(validate_controllers(&operator).is_err());
        for bad in [
            json!([{"origin": "https://api.example", "issuer_key": "11".repeat(32)}]),
            json!([{"origin": "https://worker.example:8443", "issuer_key": "11".repeat(32)}]),
            json!([staging, staging]),
            json!([{"origin": "http://api-staging.example", "issuer_key": "11".repeat(32)}]),
            json!([{"origin": "https://api-staging.example", "issuer_key": "not-a-key"}]),
            json!([
                {"origin": "https://a.example", "issuer_key": "11".repeat(32)},
                {"origin": "https://b.example", "issuer_key": "11".repeat(32)},
                {"origin": "https://c.example", "issuer_key": "11".repeat(32)},
                {"origin": "https://d.example", "issuer_key": "11".repeat(32)}
            ]),
        ] {
            assert!(validate_controllers(&account_config(bad)).is_err());
        }
        let unknown_field =
            json!([{"origin": "https://a.example", "issuer_key": "11".repeat(32), "x": 1}]);
        assert!(
            std::panic::catch_unwind(|| account_config(unknown_field)).is_err(),
            "controller entries reject unknown fields"
        );
    }
    #[test]
    fn mutable_or_host_backed_models_cannot_open_direct_inference() {
        let good = "1 0 1:1 / / ro - squashfs /dev/mapper/axiom-root ro\n2 1 0:1 / /models ro - tmpfs tmpfs ro\n";
        assert!(protected_mounts(good).is_ok());
        for bad in [
            good.replace("/ / ro", "/ / rw"),
            good.replace("- squashfs", "- ext4"),
            good.replace("/models ro", "/models rw"),
            good.replace("- tmpfs", "- ext4"),
            String::new(),
        ] {
            assert!(protected_mounts(&bad).is_err());
        }
    }

    #[test]
    fn liveness_and_registration_gate_on_maintenance_and_idle_boot() {
        assert!(is_live(None, true) && is_live(None, false));
        assert!(should_register_controller(false, None, 0));
        assert!(!should_register_controller(true, None, 0));
    }

    #[cfg(feature = "test-fixture")]
    fn leased_core() -> Arc<Core> {
        struct Accepting;
        #[async_trait]
        impl Admission for Accepting {
            async fn claim(&self, _: &Grant, _: &str, _: &str, _: &str) -> Result<()> {
                Ok(())
            }
            async fn finish(&self, _: &SignedDocument) -> Result<()> {
                Ok(())
            }
            async fn failed(&self, _: &Grant, _: &str) -> Result<()> {
                Ok(())
            }
            async fn cancelled(&self, _: &Grant) -> Result<bool> {
                Ok(false)
            }
        }
        let f = axiom_pool_protocol::test_support::Fixture::new();
        let certificate = axiom_pool_protocol::sign(
            &crate::runtime::AdmissionCertificate {
                protocol: axiom_pool_protocol::PROTOCOL.into(),
                worker: f.worker.clone(),
                expires_at: crate::now() + 240,
                max_sequences: 4,
                token_budget: 131072,
            },
            &f.issuer,
            "axiom-pool-admission-v1",
        )
        .unwrap();
        Core::fixture(
            f.worker.clone(),
            Identity::from_bytes(&[10; 32]).unwrap(),
            f.worker_key.clone(),
            ControllerSpec {
                issuer: "https://issuer.example".into(),
                issuer_key: f.issuer.verifying_key(),
                admission: Arc::new(Accepting),
            },
            certificate,
            Arc::new(
                PrivateEngines::new(
                    Some("http://127.0.0.1:8000".into()),
                    None,
                    Some("example".into()),
                    None,
                )
                .unwrap(),
            ),
        )
        .unwrap()
    }

    #[cfg(feature = "test-fixture")]
    #[tokio::test(start_paused = true)]
    async fn a_suspended_controller_keeps_the_boot_live_while_it_can_register_again() {
        let core = leased_core();
        core.suspend_controller(0, 0);
        assert!(is_live(Some(&core), true));
        assert!(!is_live(Some(&core), false));
        assert!(should_register_controller(false, Some(&core), 0));
        assert!(!should_register_controller(true, Some(&core), 0));
        // Registering stays allowed, but a boot that never recovers restarts.
        tokio::time::advance(std::time::Duration::from_secs(9 * 60)).await;
        assert!(is_live(Some(&core), true));
        tokio::time::advance(std::time::Duration::from_secs(2 * 60)).await;
        assert!(!is_live(Some(&core), true));
        assert!(should_register_controller(false, Some(&core), 0));

        let core = leased_core();
        core.quarantine_controller(0);
        assert!(!is_live(Some(&core), true));
        assert!(!should_register_controller(false, Some(&core), 0));
    }

    #[cfg(feature = "test-fixture")]
    #[tokio::test(start_paused = true)]
    async fn a_suspension_brings_the_next_registration_forward_without_a_tight_loop() {
        use std::time::Duration;
        let core = leased_core();
        let start = tokio::time::Instant::now();
        let pause = Duration::from_secs(120);
        wait_to_register(Some(core.clone()), 0, pause).await;
        assert_eq!(start.elapsed().as_secs(), 120);

        let start = tokio::time::Instant::now();
        let waiting = tokio::spawn(wait_to_register(Some(core.clone()), 0, pause));
        tokio::time::sleep(Duration::from_secs(50)).await;
        core.suspend_controller(0, 0);
        waiting.await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 50);

        // Suspended right after a registration: still wait the retry interval.
        let core = leased_core();
        core.suspend_controller(0, 0);
        let start = tokio::time::Instant::now();
        wait_to_register(Some(core), 0, pause).await;
        assert_eq!(start.elapsed().as_secs(), 20);
    }

    #[tokio::test]
    async fn unavailable_worker_reads_the_streamed_body_before_answering() {
        let crypto = Identity::from_bytes(&[9; 32]).unwrap();
        let signing = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let cfg = account_config(json!([]));
        let identity = WorkerIdentity {
            worker_id: cfg.worker_id.clone(),
            boot_id: "44".repeat(32),
            encryption_key: crypto.public_key.clone(),
            identity_key: hex::encode(signing.verifying_key().as_bytes()),
            model_manifest: "55".repeat(32),
            logical_origin: cfg.public_origin.clone(),
            evidence_profile: "axiom-snp-nvidia-v1".into(),
            deployment_digest: cfg.deployment_digest.clone(),
        };
        let state = Arc::new(DirectState {
            collector: Collector::new(identity, signing.clone(), cfg.clone()),
            crypto: Mutex::new(Some(crypto)),
            signing,
            cfg,
            core: Mutex::new(None),
            admission_lock: Mutex::new(()),
            own_evidence_until: AtomicU64::new(0),
            maintenance: AtomicBool::new(false),
        });
        let sent = Arc::new(AtomicU64::new(0));
        let count = sent.clone();
        let body = futures_util::stream::iter(0..32).map(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::convert::Infallible>(Bytes::from_static(&[0; 1024]))
        });
        let request = Request::post("/v1/exchange")
            .body(axum::body::Body::from_stream(body))
            .unwrap();
        let response = forward(State(state), request).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(sent.load(Ordering::SeqCst), 32);
    }

    #[test]
    fn renewal_sleep_waits_for_lease_margin_instead_of_fixed_twenty_seconds() {
        let now = 1_800_000_000;
        assert_eq!(
            renewal_sleep(&Ok(()), now + 240, now),
            std::time::Duration::from_secs(120)
        );
        assert_eq!(
            renewal_sleep(&Ok(()), now + 150, now),
            std::time::Duration::from_secs(60)
        );
        assert_eq!(
            renewal_sleep(&Ok(()), now + 50, now),
            std::time::Duration::from_secs(1)
        );
        assert_eq!(
            renewal_sleep(&Err(anyhow::anyhow!("transient")), now + 240, now),
            std::time::Duration::from_secs(20)
        );
    }

    #[test]
    fn preverified_registration_evidence_avoids_duplicate_self_appraisal() {
        let own = AtomicU64::new(0);
        // Registration already verified evidence covering cert expiry 240.
        assert!(!sync_preverified_evidence(&own, Some(240), 240));
        assert_eq!(own.load(Ordering::Acquire), 240);
        // Shorter or missing preverified evidence still requires collection.
        assert!(sync_preverified_evidence(&own, Some(200), 260));
        assert!(sync_preverified_evidence(&AtomicU64::new(0), None, 240));
    }
}
