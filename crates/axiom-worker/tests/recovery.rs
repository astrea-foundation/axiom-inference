#![cfg(feature = "test-fixture")]
//! One job that ends badly must not close its controller. Only a controller
//! that denies this worker's authority does, and work then stops.
use anyhow::Result;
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
    admission::HttpAdmission,
    engine::{ChatCancelled, Completed, Engine, Event, Job},
    runtime::{self, AdmissionCertificate, ControllerSpec, Core},
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";

/// One scripted controller answer.
#[derive(Clone, Copy, Debug)]
enum Reply {
    Status(u16),
    /// The headers of a success arrive, then the connection breaks.
    Broken,
    /// This attempt is refused; the worker itself was authenticated.
    AttemptRefused,
}
impl Reply {
    fn response(self) -> Response {
        match self {
            Self::Status(code) => StatusCode::from_u16(code).unwrap().into_response(),
            Self::Broken => {
                Body::from_stream(futures_util::stream::iter([Err::<Bytes, std::io::Error>(
                    std::io::Error::other("connection lost"),
                )]))
                .into_response()
            }
            Self::AttemptRefused => (
                StatusCode::CONFLICT,
                axum::Json(json!({"detail": {"code": "attempt_refused", "message": "refused"}})),
            )
                .into_response(),
        }
    }
}

#[derive(Default)]
struct Api {
    claims: Mutex<VecDeque<Reply>>,
    failures: Mutex<VecDeque<Reply>>,
    statuses: Mutex<VecDeque<Reply>>,
    /// Unix time, in milliseconds, before which status answers are held back.
    hold_status_until: Mutex<u128>,
    claimed: AtomicUsize,
    reported: Mutex<Vec<String>>,
    receipts: AtomicUsize,
}

fn millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn payload(document: &SignedDocument) -> Value {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let call: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&document.payload).unwrap()).unwrap();
    call["payload"].clone()
}

async fn claim(State(api): State<Arc<Api>>) -> Response {
    let scripted = api.claims.lock().unwrap().pop_front();
    if let Some(reply) = scripted {
        return reply.response();
    }
    api.claimed.fetch_add(1, Ordering::SeqCst);
    axum::Json(json!({"claimed": true, "cancelled": false})).into_response()
}
async fn status(State(api): State<Arc<Api>>) -> Response {
    let until = *api.hold_status_until.lock().unwrap();
    if let Some(wait) = until.checked_sub(millis()) {
        tokio::time::sleep(Duration::from_millis(u64::try_from(wait).unwrap())).await;
    }
    let scripted = api.statuses.lock().unwrap().pop_front();
    if let Some(reply) = scripted {
        return reply.response();
    }
    axum::Json(json!({"cancelled": false, "admission_expires_at": axiom_worker::now() + 240}))
        .into_response()
}
async fn failed(
    State(api): State<Arc<Api>>,
    axum::Json(document): axum::Json<SignedDocument>,
) -> Response {
    let scripted = api.failures.lock().unwrap().pop_front();
    if let Some(reply) = scripted {
        return reply.response();
    }
    api.reported
        .lock()
        .unwrap()
        .push(payload(&document)["status"].as_str().unwrap().into());
    axum::Json(json!({"accepted": true})).into_response()
}
async fn receipts(State(api): State<Arc<Api>>) -> Response {
    api.receipts.fetch_add(1, Ordering::SeqCst);
    axum::Json(json!({"accepted": true})).into_response()
}

#[derive(Default)]
struct Chat {
    calls: AtomicUsize,
    /// Hold a job until the worker cancels it.
    hold: AtomicBool,
    /// Give status polls time to be answered before finishing.
    pause: AtomicBool,
}
#[async_trait]
impl Engine for Chat {
    async fn run(&self, _: &Job, _: Input, _: mpsc::Sender<Event>) -> Result<Completed> {
        unreachable!("the worker always passes a cancellation token")
    }
    async fn run_with_cancel(
        &self,
        _: &Job,
        _: Input,
        events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> Result<Completed> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        events.send(Event::Text("hello".into())).await?;
        if self.hold.load(Ordering::SeqCst) {
            cancel.cancelled().await;
            return Err(ChatCancelled.into());
        }
        if self.pause.load(Ordering::SeqCst) {
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(500)) => {}
                () = cancel.cancelled() => return Err(ChatCancelled.into()),
            }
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

fn lease(f: &Fixture) -> SignedDocument {
    sign(
        &AdmissionCertificate {
            protocol: PROTOCOL.into(),
            worker: f.worker.clone(),
            expires_at: axiom_worker::now() + 240,
            max_sequences: 32,
            token_budget: 131072,
        },
        &f.issuer,
        "axiom-pool-admission-v1",
    )
    .unwrap()
}

struct Setup {
    f: Fixture,
    api: Arc<Api>,
    engine: Arc<Chat>,
    core: Arc<Core>,
    server: tokio::task::JoinHandle<()>,
    receipts: PathBuf,
}
impl Drop for Setup {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.receipts);
    }
}

/// A worker whose account controller is a real HTTP server.
async fn setup() -> Setup {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new();
    let api = Arc::new(Api::default());
    let app = Router::new()
        .route("/api/v1/pool/internal/claim", post(claim))
        .route("/api/v1/pool/internal/status", post(status))
        .route("/api/v1/pool/internal/failed", post(failed))
        .route("/api/v1/pool/internal/receipts", post(receipts))
        .with_state(api.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let directory = std::env::temp_dir().join(format!(
        "axiom-worker-recovery-{}",
        axiom_pool_protocol::random_id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let engine = Arc::new(Chat::default());
    let core = Core::fixture(
        f.worker.clone(),
        Identity::from_bytes(&[10; 32]).unwrap(),
        f.worker_key.clone(),
        ControllerSpec {
            issuer: ISSUER.into(),
            issuer_key: f.issuer.verifying_key(),
            admission: Arc::new(
                HttpAdmission::new(
                    origin,
                    f.worker.clone(),
                    f.worker_key.clone(),
                    true,
                    directory.clone(),
                )
                .unwrap(),
            ),
        },
        lease(&f),
        engine.clone(),
    )
    .unwrap();
    Setup {
        f,
        api,
        engine,
        core,
        server,
        receipts: directory,
    }
}

impl Setup {
    async fn send(&self, grant: &Grant) -> (Response, impl FnOnce(&[u8]) -> bool + use<>) {
        let (request, context, binding) = self.f.request(grant, "hello", axiom_worker::now());
        let digest = request.digest().unwrap();
        let response = runtime::router(self.core.clone())
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonce = response
            .headers()
            .get("axiom-pool-response-nonce")
            .map(|v| v.to_str().unwrap().to_owned());
        let grant = grant.clone();
        let verify = move |body: &[u8]| {
            let Some(nonce) = nonce else { return false };
            let mut reader = context.response(&nonce).unwrap();
            let mut frames = FrameVerifier::new(
                grant.binding,
                &binding,
                &digest,
                &hex::decode(&nonce).unwrap(),
            )
            .unwrap();
            let valid = reader
                .push(body)
                .unwrap()
                .iter()
                .all(|frame| frames.push(frame).is_ok());
            valid && frames.finish().is_ok_and(|t| t.success)
        };
        (response, verify)
    }
    /// Whether one request ended in an authenticated success.
    async fn exchange(&self, account: &str) -> bool {
        self.exchange_grant(&self.f.grant(account, axiom_worker::now()))
            .await
    }
    async fn exchange_grant(&self, grant: &Grant) -> bool {
        let (response, verify) = self.send(grant).await;
        verify(&response.into_body().collect().await.unwrap().to_bytes())
    }
    async fn reported(&self, expected: &[&str]) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while *self.api.reported.lock().unwrap() != expected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("reported {:?}", self.api.reported.lock().unwrap()));
    }
}

#[tokio::test]
async fn a_job_that_reaches_its_deadline_does_not_close_its_controller() {
    let s = setup().await;
    s.engine.hold.store(true, Ordering::SeqCst);
    // Late in a wall-clock second, a deadline in whole seconds and a timer
    // counting whole seconds disagree by most of that second.
    let fraction = u64::try_from(millis() % 1000).unwrap();
    tokio::time::sleep(Duration::from_millis((1700 - fraction) % 1000)).await;
    let mut grant = s.f.grant("deadline-account", axiom_worker::now());
    grant.binding.limits.deadline = axiom_worker::now() + 3;
    // The controller still answers, just after the deadline, that all is well.
    *s.api.hold_status_until.lock().unwrap() =
        u128::from(grant.binding.limits.deadline) * 1000 + 50;
    assert!(!s.exchange_grant(&grant).await);
    s.reported(&["failed"]).await;
    s.engine.hold.store(false, Ordering::SeqCst);
    assert!(s.core.live() && s.core.ready_for(0));
    assert!(s.exchange("next-account").await);
}

#[tokio::test]
async fn an_unanswered_claim_never_runs_and_does_not_close_its_controller() {
    for reply in [
        Reply::Status(503),
        Reply::Status(500),
        Reply::Status(429),
        Reply::Broken,
    ] {
        let s = setup().await;
        s.api.claims.lock().unwrap().push_back(reply);
        s.api.failures.lock().unwrap().push_back(Reply::Status(503));
        assert!(!s.exchange("first-account").await, "{reply:?}");
        assert_eq!(s.engine.calls.load(Ordering::SeqCst), 0, "{reply:?}");
        assert!(s.core.ready_for(0), "{reply:?}");
        assert!(s.exchange("next-account").await, "{reply:?}");
        // The controller learns that the job never ran, even after an outage.
        s.reported(&["failed"]).await;
        assert_eq!(s.engine.calls.load(Ordering::SeqCst), 1, "{reply:?}");
    }
}

#[tokio::test]
async fn an_unanswered_failure_report_does_not_close_its_controller() {
    let s = setup().await;
    s.engine.hold.store(true, Ordering::SeqCst);
    s.api
        .failures
        .lock()
        .unwrap()
        .extend([Reply::Status(503), Reply::Broken]);
    let grant = s.f.grant("closed-tab", axiom_worker::now());
    let (response, _) = s.send(&grant).await;
    let mut body = response.into_body();
    body.frame().await.unwrap().unwrap();
    while s.engine.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(body);
    s.reported(&["failed"]).await;
    s.engine.hold.store(false, Ordering::SeqCst);
    assert!(s.core.ready_for(0));
    assert!(s.exchange("next-account").await);
}

#[tokio::test]
async fn a_refused_attempt_stops_without_closing_its_controller() {
    // Refused at the claim: the engine never starts.
    let s = setup().await;
    s.api
        .claims
        .lock()
        .unwrap()
        .push_back(Reply::AttemptRefused);
    assert!(!s.exchange("refused-claim").await);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 0);
    assert!(s.core.ready_for(0));
    // Refused while running: the job stops and is never settled.
    s.engine.hold.store(true, Ordering::SeqCst);
    s.api
        .statuses
        .lock()
        .unwrap()
        .push_back(Reply::AttemptRefused);
    s.api
        .failures
        .lock()
        .unwrap()
        .push_back(Reply::AttemptRefused);
    assert!(!s.exchange("refused-running").await);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 1);
    s.engine.hold.store(false, Ordering::SeqCst);
    assert!(s.core.ready_for(0));
    assert!(s.exchange("next-account").await);
    assert_eq!(s.api.receipts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_denied_worker_stops_its_work() {
    // The controller does not recognise this worker's claim.
    let s = setup().await;
    s.api.claims.lock().unwrap().push_back(Reply::Status(409));
    assert!(!s.exchange("denied-claim").await);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 0);
    assert!(s.core.live() && !s.core.ready_for(0));
    assert!(!s.exchange("next-account").await);

    // The controller stops recognising the worker while a job is running.
    let s = setup().await;
    s.engine.pause.store(true, Ordering::SeqCst);
    s.api.statuses.lock().unwrap().push_back(Reply::Status(409));
    assert!(!s.exchange("denied-status").await);
    assert!(s.core.live() && !s.core.ready_for(0));
    assert_eq!(s.api.receipts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn only_a_registration_started_after_the_denial_reopens_a_controller() {
    let s = setup().await;
    let before = s.core.controller_epoch(0);
    s.api.claims.lock().unwrap().push_back(Reply::Status(409));
    assert!(!s.exchange("denied").await);
    // The boot is still worth keeping, but it accepts nothing.
    assert!(s.core.serviceable() && s.core.registrable(0));
    assert!(!s.core.accepting() && !s.core.ready());
    assert_eq!(s.core.controller_expires_at(0), 0);
    // A lease handed to the worker, and one from a registration that was
    // already under way, cannot answer the denial.
    assert!(s.core.renew(&lease(&s.f)).is_err());
    assert!(s.core.register_controller(0, &lease(&s.f), before).is_err());
    assert!(!s.exchange("still-denied").await);
    assert_eq!(s.engine.calls.load(Ordering::SeqCst), 0);
    let epoch = s.core.controller_epoch(0);
    // A certificate from anyone but the controller is refused as always.
    let mut stranger = Fixture::new();
    stranger.issuer = ed25519_dalek::SigningKey::from_bytes(&[99; 32]);
    assert!(
        s.core
            .register_controller(0, &lease(&stranger), epoch)
            .is_err()
    );
    s.core.register_controller(0, &lease(&s.f), epoch).unwrap();
    assert!(s.core.ready_for(0));
    assert!(s.exchange("next-account").await);
}

#[tokio::test]
async fn work_from_before_a_suspension_never_resumes_or_settles() {
    let s = Arc::new(setup().await);
    s.engine.pause.store(true, Ordering::SeqCst);
    let old = s.core.controller_epoch(0);
    let running = {
        let s = s.clone();
        tokio::spawn(async move { s.exchange("running").await })
    };
    while s.engine.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Suspended and reopened between two of the job's own lease checks.
    s.core.suspend_controller(0, old);
    s.core
        .register_controller(0, &lease(&s.f), s.core.controller_epoch(0))
        .unwrap();
    assert!(!running.await.unwrap());
    assert_eq!(s.api.receipts.load(Ordering::SeqCst), 0);
    // A late denial of that old work does not close the new lease.
    s.core.suspend_controller(0, old);
    assert!(s.core.ready_for(0));
    assert!(s.exchange("next-account").await);
}

#[tokio::test]
async fn a_registration_cannot_reopen_a_quarantined_controller_or_boot() {
    let s = setup().await;
    s.core.quarantine_controller(0);
    assert!(!s.core.registrable(0) && !s.core.serviceable());
    // A denial that arrives later cannot soften the closure.
    s.core.suspend_controller(0, s.core.controller_epoch(0));
    let epoch = s.core.controller_epoch(0);
    assert!(s.core.register_controller(0, &lease(&s.f), epoch).is_err());
    let s = setup().await;
    s.core.suspend_controller(0, s.core.controller_epoch(0));
    s.core.quarantine();
    let epoch = s.core.controller_epoch(0);
    assert!(s.core.register_controller(0, &lease(&s.f), epoch).is_err());
    assert!(!s.core.registrable(0) && !s.core.serviceable());
}
