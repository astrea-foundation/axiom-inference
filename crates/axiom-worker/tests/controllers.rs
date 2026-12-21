#![cfg(feature = "test-fixture")]
//! A boot serving several account controllers accepts, claims and settles each
//! grant only with the controller named by its signed issuer, and a failure on
//! one controller's ledger never takes the other controllers offline.
use anyhow::{Result, ensure};
use async_trait::async_trait;
use axiom_pool_protocol::{
    PROTOCOL, SignedDocument,
    crypto::Identity,
    frames::FrameVerifier,
    sign,
    test_support::Fixture,
    types::{Grant, Input, Usage},
};
use axiom_worker::{
    admission::Admission,
    engine::{Completed, Engine, Event, Job},
    runtime::{self, AdmissionCertificate, ControllerSpec, Core},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::mpsc;
use tower::ServiceExt;

const PRIMARY: &str = "https://issuer.example";
const STAGING: &str = "https://staging.example";

#[derive(Default)]
struct Ledger {
    claims: AtomicUsize,
    receipts: AtomicUsize,
    fail_claim: AtomicBool,
    fail_status: AtomicBool,
    slow_status: AtomicBool,
    expired_status: AtomicBool,
    polls: AtomicUsize,
}
#[async_trait]
impl Admission for Ledger {
    async fn claim(&self, _: &Grant, _: &str, _: &str, _: &str) -> Result<()> {
        // A transport failure is an uncertain claim, not a refusal.
        ensure!(
            !self.fail_claim.load(Ordering::SeqCst),
            "controller unreachable"
        );
        self.claims.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn finish(&self, _: &SignedDocument) -> Result<()> {
        self.receipts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn failed(&self, _: &Grant, _: &str) -> Result<()> {
        Ok(())
    }
    async fn cancelled(&self, _: &Grant) -> Result<bool> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        if self.slow_status.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
        ensure!(
            !self.expired_status.load(Ordering::SeqCst),
            "worker admission expired"
        );
        if self.fail_status.load(Ordering::SeqCst) {
            return Err(axiom_worker::admission::ControllerPollUnavailable.into());
        }
        Ok(false)
    }
}

#[derive(Default)]
struct Echo {
    calls: AtomicUsize,
    wait_for_status: AtomicBool,
}
#[async_trait]
impl Engine for Echo {
    async fn preflight(
        &self,
        _: &Input,
        limits: &axiom_pool_protocol::types::Limits,
    ) -> Result<u32> {
        Ok(u32::try_from(limits.context_tokens)?)
    }
    async fn run(&self, _: &Job, input: Input, sender: mpsc::Sender<Event>) -> Result<Completed> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.wait_for_status.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let Input::Chat { messages, .. } = input else {
            anyhow::bail!("chat only")
        };
        for message in messages {
            sender.send(Event::Text(message.content)).await?;
        }
        Ok(Completed {
            usage: Usage {
                input_tokens: 2,
                output_tokens: 2,
                ..Usage::default()
            },
            finish_reason: "stop".into(),
        })
    }
}

fn lease(f: &Fixture, key: &ed25519_dalek::SigningKey) -> SignedDocument {
    sign(
        &AdmissionCertificate {
            protocol: PROTOCOL.into(),
            worker: f.worker.clone(),
            expires_at: axiom_worker::now() + 240,
            max_sequences: 32,
            token_budget: 131072,
        },
        key,
        "axiom-pool-admission-v1",
    )
    .unwrap()
}

/// A fixture whose grants are signed by `key` and name `issuer`.
fn signer(key: [u8; 32]) -> Fixture {
    let mut f = Fixture::new();
    f.issuer = ed25519_dalek::SigningKey::from_bytes(&key);
    f
}

struct Setup {
    core: Arc<Core>,
    primary: Arc<Ledger>,
    staging: Arc<Ledger>,
    engine: Arc<Echo>,
}

/// Primary signs with `primary_key`, staging with `staging_key`; only the
/// primary is leased unless `lease_staging`.
fn setup(primary_key: [u8; 32], staging_key: [u8; 32], lease_staging: bool) -> Setup {
    let primary_signer = signer(primary_key);
    let staging_signer = signer(staging_key);
    let primary = Arc::new(Ledger::default());
    let staging = Arc::new(Ledger::default());
    let engine = Arc::new(Echo::default());
    let core = Core::fixture_with_controllers(
        primary_signer.worker.clone(),
        Identity::from_bytes(&[10; 32]).unwrap(),
        primary_signer.worker_key.clone(),
        vec![
            ControllerSpec {
                issuer: PRIMARY.into(),
                issuer_key: primary_signer.issuer.verifying_key(),
                admission: primary.clone(),
            },
            ControllerSpec {
                issuer: STAGING.into(),
                issuer_key: staging_signer.issuer.verifying_key(),
                admission: staging.clone(),
            },
        ],
        0,
        lease(&primary_signer, &primary_signer.issuer),
        engine.clone(),
    )
    .unwrap();
    if lease_staging {
        core.renew_controller(1, &lease(&staging_signer, &staging_signer.issuer))
            .unwrap();
    }
    Setup {
        core,
        primary,
        staging,
        engine,
    }
}

/// Send one request whose grant names `issuer` and is signed by `f.issuer`.
/// Returns the HTTP status and whether an authenticated success terminal arrived.
async fn exchange(
    core: &Arc<Core>,
    f: &Fixture,
    issuer: &str,
    account: &str,
) -> (StatusCode, bool) {
    let mut grant = f.grant(account, axiom_worker::now());
    grant.issuer = issuer.into();
    let (request, context, binding) = f.request(&grant, "hello", axiom_worker::now());
    let digest = request.digest().unwrap();
    let response = runtime::router(core.clone())
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    if status != StatusCode::OK {
        response.into_body().collect().await.unwrap();
        return (status, false);
    }
    let nonce = response.headers()["axiom-pool-response-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let mut reader = context.response(&nonce).unwrap();
    let mut frames = FrameVerifier::new(
        grant.binding,
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let mut valid = true;
    for frame in reader.push(&body).unwrap() {
        if frames.push(&frame).is_err() {
            valid = false;
        }
    }
    reader.finish().unwrap();
    (
        status,
        valid && frames.finish().map(|t| t.success).unwrap_or(false),
    )
}

#[tokio::test]
async fn each_grant_is_claimed_and_settled_only_by_its_issuing_controller() {
    let s = setup([7; 32], [21; 32], true);
    assert_eq!(
        exchange(&s.core, &signer([21; 32]), STAGING, "staging-account").await,
        (StatusCode::OK, true)
    );
    assert_eq!(s.staging.claims.load(Ordering::SeqCst), 1);
    assert_eq!(s.staging.receipts.load(Ordering::SeqCst), 1);
    assert_eq!(s.primary.claims.load(Ordering::SeqCst), 0);
    assert_eq!(
        exchange(&s.core, &signer([7; 32]), PRIMARY, "production-account").await,
        (StatusCode::OK, true)
    );
    assert_eq!(s.primary.claims.load(Ordering::SeqCst), 1);
    assert_eq!(s.primary.receipts.load(Ordering::SeqCst), 1);
    assert_eq!(s.staging.claims.load(Ordering::SeqCst), 1);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_shared_issuer_key_is_disambiguated_by_the_signed_issuer_origin() {
    // Staging and production may share one issuer key; the signed origin
    // still routes each grant to exactly one ledger.
    let s = setup([7; 32], [7; 32], true);
    let shared = signer([7; 32]);
    assert_eq!(
        exchange(&s.core, &shared, STAGING, "staging-account").await,
        (StatusCode::OK, true)
    );
    assert_eq!(s.staging.claims.load(Ordering::SeqCst), 1);
    assert_eq!(s.primary.claims.load(Ordering::SeqCst), 0);
    // An origin that no measured controller owns is refused before any claim.
    let (status, _) = exchange(&s.core, &shared, "https://unconfigured.example", "other").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(s.staging.claims.load(Ordering::SeqCst), 1);
    assert_eq!(s.primary.claims.load(Ordering::SeqCst), 0);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_grant_signed_with_another_controllers_key_is_refused() {
    let s = setup([7; 32], [21; 32], true);
    // Names the primary but is signed by the staging key, and vice versa.
    let (status, _) = exchange(&s.core, &signer([21; 32]), PRIMARY, "forged-a").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = exchange(&s.core, &signer([7; 32]), STAGING, "forged-b").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(s.primary.claims.load(Ordering::SeqCst), 0);
    assert_eq!(s.staging.claims.load(Ordering::SeqCst), 0);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unleased_controller_cannot_dispatch_while_the_primary_serves() {
    let s = setup([7; 32], [21; 32], false);
    assert!(s.core.ready_for(0) && !s.core.ready_for(1));
    let (status, _) = exchange(&s.core, &signer([21; 32]), STAGING, "staging-account").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(s.staging.claims.load(Ordering::SeqCst), 0);
    assert_eq!(
        exchange(&s.core, &signer([7; 32]), PRIMARY, "production-account").await,
        (StatusCode::OK, true)
    );
}

#[tokio::test]
async fn an_uncertain_claim_quarantines_only_its_own_controller() {
    let s = setup([7; 32], [21; 32], true);
    s.staging.fail_claim.store(true, Ordering::SeqCst);
    let (_, success) = exchange(&s.core, &signer([21; 32]), STAGING, "staging-account").await;
    assert!(!success);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 0);
    // Staging stops; production stays live, ready and serving.
    assert!(!s.core.ready_for(1));
    assert!(s.core.live() && s.core.ready_for(0) && s.core.ready());
    assert!(
        s.core
            .renew_controller(1, &lease(&signer([21; 32]), &signer([21; 32]).issuer))
            .is_err()
    );
    assert_eq!(
        exchange(&s.core, &signer([7; 32]), PRIMARY, "production-account").await,
        (StatusCode::OK, true)
    );
    let (status, _) = exchange(&s.core, &signer([21; 32]), STAGING, "staging-again").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_uncertain_primary_claim_isolates_its_ledger_and_preserves_healthy_boot() {
    let s = setup([7; 32], [21; 32], true);
    s.primary.fail_claim.store(true, Ordering::SeqCst);
    let (_, success) = exchange(&s.core, &signer([7; 32]), PRIMARY, "production-account").await;
    assert!(!success);
    assert!(s.core.live() && !s.core.ready_for(0) && s.core.ready_for(1));
    assert_eq!(
        exchange(
            &s.core,
            &signer([21; 32]),
            STAGING,
            "staging-after-primary-outage"
        )
        .await,
        (StatusCode::OK, true)
    );
}

#[tokio::test]
async fn boot_quarantine_stops_every_controller() {
    let s = setup([7; 32], [21; 32], true);
    s.core.quarantine();
    assert!(!s.core.ready() && !s.core.ready_for(0) && !s.core.ready_for(1) && !s.core.live());
    let (status, _) = exchange(&s.core, &signer([21; 32]), STAGING, "staging-account").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[test]
fn invalid_controller_sets_are_refused() {
    let f = signer([7; 32]);
    let build = |issuers: &[&str], initial: usize, key: &ed25519_dalek::SigningKey| {
        Core::fixture_with_controllers(
            f.worker.clone(),
            Identity::from_bytes(&[10; 32]).unwrap(),
            f.worker_key.clone(),
            issuers
                .iter()
                .map(|issuer| ControllerSpec {
                    issuer: (*issuer).into(),
                    issuer_key: f.issuer.verifying_key(),
                    admission: Arc::new(Ledger::default()),
                })
                .collect(),
            initial,
            lease(&f, key),
            Arc::new(Echo::default()),
        )
    };
    assert!(build(&[PRIMARY, STAGING], 0, &f.issuer).is_ok());
    assert!(build(&[], 0, &f.issuer).is_err());
    assert!(build(&[PRIMARY, PRIMARY], 0, &f.issuer).is_err());
    assert!(build(&[PRIMARY, STAGING], 2, &f.issuer).is_err());
    assert!(
        build(
            &[
                PRIMARY,
                STAGING,
                "https://a.example",
                "https://b.example",
                "https://c.example"
            ],
            0,
            &f.issuer
        )
        .is_err()
    );
    // The initial lease must be signed by the initial controller's key.
    assert!(build(&[PRIMARY], 0, &signer([21; 32]).issuer).is_err());
}

#[tokio::test]
async fn maintenance_drain_stays_closed_after_lease_renewal_without_engine_quarantine() {
    let s = setup([7; 32], [21; 32], true);
    s.core.drain();
    assert!(s.core.live());
    assert!(!s.core.ready_for(0) && !s.core.ready_for(1));
    // A background renewal may extend authorization, but never re-open dispatch.
    s.core
        .renew_controller(0, &lease(&signer([7; 32]), &signer([7; 32]).issuer))
        .unwrap();
    assert!(!s.core.ready_for(0));
    assert_eq!(
        exchange(&s.core, &signer([7; 32]), PRIMARY, "maintenance")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn slow_and_transient_controller_status_do_not_block_events_or_quarantine_engines() {
    for slow in [false, true] {
        let s = setup([7; 32], [21; 32], true);
        s.engine.wait_for_status.store(true, Ordering::SeqCst);
        s.primary.fail_status.store(true, Ordering::SeqCst);
        s.primary.slow_status.store(slow, Ordering::SeqCst);
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            exchange(&s.core, &signer([7; 32]), PRIMARY, "transient-status"),
        )
        .await
        .unwrap();
        assert_eq!(result, (StatusCode::OK, true));
        assert!(s.primary.polls.load(Ordering::SeqCst) > 0);
        assert!(s.core.live() && s.core.ready_for(0) && s.core.ready_for(1));
    }
}

#[tokio::test]
async fn definitive_authorization_expiry_closes_its_controller_and_drains_without_success() {
    let s = setup([7; 32], [21; 32], true);
    s.engine.wait_for_status.store(true, Ordering::SeqCst);
    s.primary.expired_status.store(true, Ordering::SeqCst);
    let (_, success) = exchange(&s.core, &signer([7; 32]), PRIMARY, "expired-status").await;
    assert!(!success);
    assert!(s.core.live() && !s.core.ready_for(0) && s.core.ready_for(1));
    assert_eq!(s.primary.receipts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn quarantining_every_controller_closes_accepting_state_for_liveness_and_registration() {
    // Single-controller production layout: quarantining controller 0 must mark
    // the boot no longer accepting so /livez returns 503 and re-registration stops.
    let f = signer([7; 32]);
    let ledger = Arc::new(Ledger::default());
    let single = Core::fixture_with_controllers(
        f.worker.clone(),
        Identity::from_bytes(&[10; 32]).unwrap(),
        f.worker_key.clone(),
        vec![ControllerSpec {
            issuer: PRIMARY.into(),
            issuer_key: f.issuer.verifying_key(),
            admission: ledger.clone(),
        }],
        0,
        lease(&f, &f.issuer),
        Arc::new(Echo::default()),
    )
    .unwrap();
    assert!(single.accepting() && single.accepting_for(0));
    ledger.fail_claim.store(true, Ordering::SeqCst);
    let (_, success) = exchange(&single, &f, PRIMARY, "single-quarantine").await;
    assert!(!success);
    assert!(single.live());
    assert!(!single.accepting_for(0));
    assert!(!single.accepting());

    // Multi-controller layout: quarantining only one controller keeps the boot
    // accepting until every configured controller is quarantined.
    let s = setup([7; 32], [21; 32], true);
    assert!(s.core.accepting() && s.core.accepting_for(0) && s.core.accepting_for(1));
    s.core.quarantine_controller(1);
    assert!(s.core.accepting() && s.core.accepting_for(0) && !s.core.accepting_for(1));
    s.core.quarantine_controller(0);
    assert!(!s.core.accepting() && !s.core.accepting_for(0) && !s.core.accepting_for(1));
}

#[tokio::test]
async fn http_402_on_claim_is_treated_as_claim_refused_without_quarantining_controller() {
    use axiom_worker::admission::HttpAdmission;
    use axum::{Router, routing::post};

    let calls = Arc::new(AtomicUsize::new(0));
    let route_calls = calls.clone();
    let receipts = Arc::new(AtomicUsize::new(0));
    let seen = receipts.clone();
    let app = Router::new()
        .route(
            "/api/v1/pool/internal/claim",
            post(move || {
                let n = route_calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        (StatusCode::PAYMENT_REQUIRED, "insufficient credit").into_response()
                    } else {
                        axum::Json(serde_json::json!({"claimed": true, "cancelled": false}))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/v1/pool/internal/status",
            post(|| async {
                axum::Json(serde_json::json!({
                    "cancelled": false,
                    "admission_expires_at": axiom_worker::now() + 240,
                }))
            }),
        )
        .route(
            "/api/v1/pool/internal/receipts",
            post(move |axum::Json(_): axum::Json<SignedDocument>| {
                seen.fetch_add(1, Ordering::SeqCst);
                async { axum::Json(serde_json::json!({"accepted": true})) }
            }),
        );
    use axum::response::IntoResponse as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let f = signer([7; 32]);
    let dir = std::env::temp_dir().join(format!(
        "axiom-worker-402-test-{}",
        axiom_pool_protocol::random_id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let admission = Arc::new(
        HttpAdmission::new(
            format!("http://{addr}"),
            f.worker.clone(),
            f.worker_key.clone(),
            true,
            dir.clone(),
        )
        .unwrap(),
    );
    let core = Core::fixture_with_controllers(
        f.worker.clone(),
        Identity::from_bytes(&[10; 32]).unwrap(),
        f.worker_key.clone(),
        vec![ControllerSpec {
            issuer: PRIMARY.into(),
            issuer_key: f.issuer.verifying_key(),
            admission,
        }],
        0,
        lease(&f, &f.issuer),
        Arc::new(Echo::default()),
    )
    .unwrap();

    // First request hits HTTP 402 on claim: must fail closed WITHOUT quarantining!
    let (_, first_ok) = exchange(&core, &f, PRIMARY, "broke-account").await;
    assert!(!first_ok);
    assert_eq!(receipts.load(Ordering::SeqCst), 0);
    assert!(core.live() && core.accepting() && core.accepting_for(0) && core.ready_for(0));

    // Subsequent valid user immediately succeeds on the same boot!
    let (status, second_ok) = exchange(&core, &f, PRIMARY, "healthy-account").await;
    assert_eq!((status, second_ok), (StatusCode::OK, true));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(receipts.load(Ordering::SeqCst), 1);

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
