#![cfg(feature = "test-fixture")]
//! A media lane closes only while the state of its engine is unknown. A job
//! that never started, or that is confirmed to have ended, leaves it open.
use anyhow::Result;
use async_trait::async_trait;
use axiom_pool_protocol::{
    PROTOCOL, SignedDocument,
    crypto::Identity,
    frames::{Frame, FrameVerifier},
    sign,
    test_support::Fixture,
    types::{Grant, Input, Operation, Usage},
    video::VideoPreset,
};
use axiom_worker::{
    admission::Admission,
    engine::{Completed, Engine, Event, Job, PrivateEngines},
    runtime::{self, AdmissionCertificate, ControllerSpec, Core},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const PNG: &[u8] = include_bytes!("fixtures/blue-256.png");

#[derive(Default)]
struct Ledger {
    receipts: AtomicUsize,
    failures: Mutex<Vec<String>>,
}
#[async_trait]
impl Admission for Ledger {
    async fn claim(&self, _: &Grant, _: &str, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
    async fn finish(&self, _: &SignedDocument) -> Result<()> {
        self.receipts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn failed(&self, _: &Grant, status: &str) -> Result<()> {
        self.failures.lock().unwrap().push(status.into());
        Ok(())
    }
    async fn cancelled(&self, _: &Grant) -> Result<bool> {
        Ok(false)
    }
}

struct Setup {
    f: Fixture,
    core: Arc<Core>,
    ledger: Arc<Ledger>,
}
fn setup(engine: Arc<dyn Engine>) -> Setup {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let certificate = sign(
        &AdmissionCertificate {
            protocol: PROTOCOL.into(),
            worker: f.worker.clone(),
            expires_at: axiom_worker::now() + 240,
            max_sequences: 2,
            token_budget: 131072,
        },
        &f.issuer,
        "axiom-pool-admission-v1",
    )
    .unwrap();
    let core = Core::fixture(
        f.worker.clone(),
        Identity::from_bytes(&[10; 32]).unwrap(),
        f.worker_key.clone(),
        ControllerSpec {
            issuer: "https://issuer.example".into(),
            issuer_key: f.issuer.verifying_key(),
            admission: ledger.clone(),
        },
        certificate,
        engine,
    )
    .unwrap();
    Setup { f, core, ledger }
}

struct Outcome {
    success: bool,
    /// The code of a refusal or error frame.
    code: Option<String>,
}

impl Setup {
    fn grant(&self, operation: Operation, seconds: u64) -> Grant {
        let mut grant = self.f.grant("account", axiom_worker::now());
        grant.binding.operation = operation;
        grant.binding.limits.deadline = axiom_worker::now() + seconds;
        grant.binding.limits.output_bytes = 64 * 1024 * 1024;
        if operation == Operation::Video {
            grant.binding.limits.video = Some(VideoPreset::Square5s.spec());
            grant.binding.limits.image_pixels = 0;
            grant.binding.limits.image_steps = 0;
            grant.binding.limits.input_image_pixels = 16 * 16;
        }
        grant
    }
    fn input(&self, operation: Operation) -> Input {
        if operation == Operation::Video {
            Input::Video {
                prompt: "synthetic".into(),
                references: vec![self.f.image()],
                opening_reference_index: None,
                preset: VideoPreset::Square5s,
                seed: 1,
            }
        } else {
            Input::Image {
                prompt: "synthetic".into(),
                references: vec![],
                uncensored: false,
                width: 256,
                height: 256,
                steps: 8,
                seed: 1,
            }
        }
    }
    async fn run(&self, operation: Operation, seconds: u64) -> Outcome {
        self.run_reading(operation, seconds, Duration::ZERO).await
    }
    /// Run one job, reading its response with a pause before every part.
    async fn run_reading(&self, operation: Operation, seconds: u64, pause: Duration) -> Outcome {
        let grant = self.grant(operation, seconds);
        let (request, context, binding) =
            self.f
                .request_input(&grant, self.input(operation), axiom_worker::now());
        let digest = request.digest().unwrap();
        let response = runtime::router(self.core.clone())
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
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
        let mut body = response.into_body();
        let (mut code, mut valid) = (None, true);
        loop {
            if !pause.is_zero() {
                tokio::time::sleep(pause).await;
            }
            let Some(part) = body.frame().await else {
                break;
            };
            let Ok(opened) = reader.push(part.unwrap().data_ref().unwrap()) else {
                valid = false;
                continue;
            };
            for frame in opened {
                let parsed: Frame = serde_json::from_slice(&frame.plaintext).unwrap();
                if matches!(parsed.kind.as_str(), "rejected" | "error") {
                    code = parsed.data["code"].as_str().map(str::to_owned);
                }
                valid &= frames.push(&frame).is_ok();
            }
        }
        Outcome {
            success: valid && frames.finish().is_ok_and(|t| t.success),
            code,
        }
    }
    async fn closed_lanes(&self) -> Value {
        let response = runtime::router(self.core.clone())
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        // A closed lane alone does not make the other lane unhealthy.
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice::<Value>(&body).unwrap()["closed_lanes"].take()
    }
    async fn failures(&self, count: usize) -> Vec<String> {
        while self.ledger.failures.lock().unwrap().len() < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.ledger.failures.lock().unwrap().clone()
    }
}

/// What a synthetic render does once it has started.
#[derive(Clone, Copy)]
enum Render {
    /// Finish at once with this many bytes of output.
    Finish(usize),
    /// Render until cancelled, then stop after a while.
    StopAfter(Duration),
    /// Never answer again.
    Hang,
}
struct Renderer {
    next: Mutex<Vec<Render>>,
    running: AtomicUsize,
    overlapped: AtomicUsize,
    cancelled: AtomicUsize,
}
impl Renderer {
    fn new(renders: &[Render]) -> Arc<Self> {
        Arc::new(Self {
            next: Mutex::new(renders.iter().rev().copied().collect()),
            running: AtomicUsize::new(0),
            overlapped: AtomicUsize::new(0),
            cancelled: AtomicUsize::new(0),
        })
    }
}
#[async_trait]
impl Engine for Renderer {
    fn isolated_media(&self) -> bool {
        true
    }
    async fn preflight(&self, _: &Input, _: &axiom_pool_protocol::types::Limits) -> Result<u32> {
        Ok(1)
    }
    async fn run(&self, _: &Job, _: Input, _: mpsc::Sender<Event>) -> Result<Completed> {
        unreachable!("the worker always passes a cancellation token")
    }
    async fn run_with_cancel(
        &self,
        job: &Job,
        _: Input,
        events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> Result<Completed> {
        let render = self.next.lock().unwrap().pop().unwrap();
        if job.binding.operation == Operation::Image {
            let others = self.running.fetch_add(1, Ordering::SeqCst);
            self.overlapped.fetch_add(others, Ordering::SeqCst);
        }
        let bytes = match render {
            Render::Finish(bytes) => bytes,
            Render::StopAfter(delay) => {
                cancel.cancelled().await;
                self.cancelled.fetch_add(1, Ordering::SeqCst);
                // More progress than the event queue holds: a worker that
                // stopped listening would hide the end of this render.
                for _ in 0..32 {
                    events.send(Event::ImageProgress(8)).await?;
                }
                tokio::time::sleep(delay).await;
                PNG.len()
            }
            Render::Hang => std::future::pending().await,
        };
        let limits = &job.binding.limits;
        let usage = if job.binding.operation == Operation::Image {
            self.running.fetch_sub(1, Ordering::SeqCst);
            events.send(Event::Image(vec![7; bytes], 256, 256)).await?;
            Usage {
                image_pixels: 256 * 256,
                image_steps: 8,
                ..Usage::default()
            }
        } else {
            events.send(Event::Video(vec![7; bytes])).await?;
            Usage {
                video: limits.video,
                input_image_pixels: limits.input_image_pixels,
                ..Usage::default()
            }
        };
        Ok(Completed {
            usage,
            finish_reason: "stop".into(),
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_finished_render_with_slow_delivery_keeps_its_lane() {
    let s = setup(Renderer::new(&[
        Render::Finish(24 * 1024 * 1024),
        Render::Finish(PNG.len()),
    ]));
    let start = Instant::now();
    // About 128 parts at one part every two seconds do not fit in 20 seconds.
    let slow = s
        .run_reading(Operation::Image, 20, Duration::from_secs(2))
        .await;
    assert!(!slow.success);
    // Delivery stops at the deadline. Only what was buffered still arrives.
    assert!(start.elapsed() < Duration::from_secs(80));
    assert_eq!(s.failures(1).await, ["failed"]);
    assert!(s.run(Operation::Image, 120).await.success);
    assert_eq!(s.ledger.receipts.load(Ordering::SeqCst), 1);
    assert_eq!(s.closed_lanes().await, json!([]));
}

#[tokio::test(start_paused = true)]
async fn a_render_that_stops_after_its_deadline_keeps_its_lane() {
    let engine = Renderer::new(&[
        Render::StopAfter(Duration::from_secs(25)),
        Render::Finish(PNG.len()),
    ]);
    let s = Arc::new(setup(engine.clone()));
    let start = Instant::now();
    let late = s.run(Operation::Image, 20);
    let next = async {
        // Waits for the lane while the engine is still stopping.
        tokio::time::sleep(Duration::from_secs(30)).await;
        s.run(Operation::Image, 120).await
    };
    let (late, next) = tokio::join!(late, next);
    assert!(!late.success);
    assert_eq!(engine.cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(s.failures(1).await, ["failed"]);
    assert!(next.success, "{:?}", next.code);
    // The next render started only after the first one was confirmed to be over.
    assert_eq!(engine.overlapped.load(Ordering::SeqCst), 0);
    assert!(start.elapsed() >= Duration::from_secs(44));
    assert_eq!(s.ledger.receipts.load(Ordering::SeqCst), 1);
    assert_eq!(s.closed_lanes().await, json!([]));
}

#[tokio::test(start_paused = true)]
async fn a_render_that_never_confirms_its_end_closes_only_its_lane() {
    let s = setup(Renderer::new(&[Render::Hang, Render::Finish(PNG.len())]));
    let late = s.run(Operation::Image, 20).await;
    assert!(!late.success);
    assert_eq!(s.failures(1).await, ["unknown"]);
    let refused = s.run(Operation::Image, 120).await;
    assert_eq!(refused.code.as_deref(), Some("WORKER_BUSY"));
    assert_eq!(s.closed_lanes().await, json!(["image"]));
    assert!(s.run(Operation::Video, 120).await.success);
    assert!(s.core.live() && s.core.ready());
}

/// Run this test again in a child process that has the engine tokens. They
/// are read from the environment, which a threaded test must not change.
fn in_child_with_tokens(name: &str) -> bool {
    if std::env::var_os("AXIOM_IMAGE_ENGINE_TOKEN").is_some() {
        return true;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env("AXIOM_IMAGE_ENGINE_TOKEN", "a".repeat(64))
        .env("AXIOM_VIDEO_ENGINE_TOKEN", "b".repeat(64))
        .status()
        .unwrap();
    assert!(status.success());
    false
}

/// How the synthetic engine answers its first job. Later jobs succeed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    /// Names the job it refused, which proves that this job never started.
    Refusal,
    /// Names a different job.
    ForeignRefusal,
    Status(u16),
}

async fn engines(answer: Answer) -> (PrivateEngines, tokio::task::JoinHandle<()>) {
    use axum::response::IntoResponse;
    let calls = Arc::new(AtomicUsize::new(0));
    let app = axum::Router::new().route(
        "/axiom/v1/generate",
        axum::routing::post(move |axum::Json(job): axum::Json<Value>| {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                let owner = |kind: &str| {
                    json!({"kind": kind, "job_id": job["job_id"],
                           "request_sha256": job["request_sha256"]})
                };
                if first {
                    let status = match answer {
                        Answer::Status(code) => code,
                        _ => 400,
                    };
                    let mut body = owner("refused");
                    if answer == Answer::ForeignRefusal {
                        body["job_id"] = json!("0".repeat(64));
                    }
                    let status = StatusCode::from_u16(status).unwrap();
                    return if matches!(answer, Answer::Status(_)) {
                        status.into_response()
                    } else {
                        (status, axum::Json(body)).into_response()
                    };
                }
                use base64::{Engine as _, engine::general_purpose::STANDARD};
                let mut result = owner("result");
                result["image_base64"] = json!(STANDARD.encode(PNG));
                result["image_sha256"] = json!(axiom_pool_protocol::sha256(PNG));
                format!("{result}\n").into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let engines = PrivateEngines::new(None, Some(origin.clone()), None, Some(origin)).unwrap();
    (engines, server)
}

#[tokio::test]
async fn a_job_refused_before_rendering_keeps_its_lane() {
    if !in_child_with_tokens("a_job_refused_before_rendering_keeps_its_lane") {
        return;
    }
    let (engines, server) = engines(Answer::Refusal).await;
    let s = setup(Arc::new(engines));
    assert!(!s.run(Operation::Image, 60).await.success);
    assert_eq!(s.failures(1).await, ["failed"]);
    assert!(s.run(Operation::Image, 60).await.success);
    server.abort();
}

#[tokio::test]
async fn an_answer_that_does_not_prove_a_refusal_closes_the_lane() {
    if !in_child_with_tokens("an_answer_that_does_not_prove_a_refusal_closes_the_lane") {
        return;
    }
    for answer in [
        Answer::ForeignRefusal,
        Answer::Status(400),
        Answer::Status(403),
        Answer::Status(413),
        Answer::Status(503),
    ] {
        let (engines, server) = engines(answer).await;
        let s = setup(Arc::new(engines));
        assert!(!s.run(Operation::Image, 60).await.success);
        assert_eq!(s.failures(1).await, ["unknown"], "{answer:?}");
        let refused = s.run(Operation::Image, 60).await;
        assert_eq!(refused.code.as_deref(), Some("WORKER_BUSY"), "{answer:?}");
        server.abort();
    }
}
