#![cfg(feature = "test-fixture")]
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
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::sync::{Mutex, mpsc};
use tower::ServiceExt;

#[derive(Default)]
struct Ledger {
    claims: Mutex<BTreeSet<String>>,
    receipts: AtomicUsize,
    fail_storage: AtomicBool,
    unknown: AtomicUsize,
    refuse_claim: AtomicBool,
}
#[async_trait]
impl Admission for Ledger {
    async fn claim(&self, g: &Grant, _: &str, _: &str, _: &str) -> Result<()> {
        if self.refuse_claim.load(Ordering::SeqCst) {
            return Err(axiom_worker::admission::ClaimRefused.into());
        }
        ensure!(
            self.claims
                .lock()
                .await
                .insert(g.binding.attempt_id.clone()),
            "duplicate claim"
        );
        Ok(())
    }
    async fn finish(&self, _: &SignedDocument) -> Result<()> {
        ensure!(
            !self.fail_storage.load(Ordering::SeqCst),
            "synthetic accounting disk failure"
        );
        self.receipts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn failed(&self, _: &Grant, state: &str) -> Result<()> {
        if state == "unknown" {
            self.unknown.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
    async fn cancelled(&self, _: &Grant) -> Result<bool> {
        Ok(false)
    }
}

#[tokio::test]
async fn a_fenced_customer_claim_never_runs_or_quarantines_the_next_customer() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    ledger.refuse_claim.store(true, Ordering::SeqCst);
    let engine = Arc::new(Echo::default());
    let core = core(&f, ledger.clone(), engine.clone());
    let app = runtime::router(core.clone());
    let grant = f.grant("cancelled-account-A", axiom_worker::now());
    let (request, _, _) = f.request(&grant, "must not execute", axiom_worker::now());
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    response.into_body().collect().await.unwrap();
    assert!(core.ready());
    assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    assert!(ledger.claims.lock().await.is_empty());
    ledger.refuse_claim.store(false, Ordering::SeqCst);
    let grant = f.grant("independent-account-B", axiom_worker::now());
    let (request, context, binding) = f.request(&grant, "unaffected peer", axiom_worker::now());
    let digest = request.digest().unwrap();
    let response = app
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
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
    for frame in reader.push(&body).unwrap() {
        frames.push(&frame).unwrap();
    }
    reader.finish().unwrap();
    assert!(frames.finish().unwrap().success);
    assert!(core.ready());
    assert_eq!(engine.calls.load(Ordering::SeqCst), 1);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn accounting_storage_failure_never_authenticates_success_or_releases_the_attempt() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    ledger.fail_storage.store(true, Ordering::SeqCst);
    let engine = Arc::new(Echo::default());
    let core = core(&f, ledger.clone(), engine.clone());
    let grant = f.grant("account-A", axiom_worker::now());
    let (request, context, binding) =
        f.request(&grant, "synthetic-private-text", axiom_worker::now());
    let digest = request.digest().unwrap();
    let response = runtime::router(core.clone())
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = response.headers()["axiom-pool-response-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let mut reader = context.response(&nonce).unwrap();
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let raw = response.into_body().collect().await.unwrap().to_bytes();
    for frame in reader.push(&raw).unwrap() {
        let _ = verifier.push(&frame);
    }
    assert!(verifier.finish().is_err());
    assert!(!core.ready());
    assert_eq!(ledger.unknown.load(Ordering::SeqCst), 1);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 0);
    assert_eq!(engine.calls.load(Ordering::SeqCst), 1);
}
#[derive(Default)]
struct Echo {
    calls: AtomicUsize,
    salts: Mutex<Vec<(String, String)>>,
    image_inputs: Mutex<Vec<u64>>,
}
#[async_trait]
impl Engine for Echo {
    async fn preflight(
        &self,
        input: &Input,
        limits: &axiom_pool_protocol::types::Limits,
    ) -> Result<u32> {
        if let Input::Chat { messages, .. } = input {
            ensure!(
                !messages.iter().any(|m| m.content == "reject-before-claim"),
                "synthetic context rejection"
            );
        }
        Ok(u32::try_from(limits.context_tokens)?)
    }
    async fn run(&self, job: &Job, input: Input, sender: mpsc::Sender<Event>) -> Result<Completed> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.salts
            .lock()
            .await
            .push((job.binding.account.clone(), job.cache_salt.clone()));
        let Input::Chat {
            messages, tools, ..
        } = input
        else {
            anyhow::bail!("chat only")
        };
        let pixels = messages
            .iter()
            .flat_map(|message| &message.images)
            .map(|image| image.pixels())
            .sum();
        self.image_inputs.lock().await.push(pixels);
        if !tools.is_empty() {
            sender
                .send(Event::ToolCall(axiom_pool_protocol::tools::ToolCall {
                    id: "call_image".into(),
                    kind: "function".into(),
                    function: axiom_pool_protocol::tools::FunctionCall {
                        name: "generate".into(),
                        arguments: "{\"prompt\":\"synthetic private bird\"}".into(),
                    },
                }))
                .await?;
            return Ok(Completed {
                usage: Usage {
                    input_tokens: 2,
                    output_tokens: 2,
                    ..Usage::default()
                },
                finish_reason: "tool_calls".into(),
            });
        }
        for message in messages {
            sender.send(Event::Text(message.content)).await?;
        }
        Ok(Completed {
            usage: Usage {
                input_tokens: 2,
                output_tokens: 2,
                input_image_pixels: pixels,
                ..Usage::default()
            },
            finish_reason: "stop".into(),
        })
    }
}

struct ImageSteps {
    advance: tokio::sync::Semaphore,
    finished: AtomicBool,
}

#[async_trait]
impl Engine for ImageSteps {
    async fn run(&self, _: &Job, _: Input, sender: mpsc::Sender<Event>) -> Result<Completed> {
        for steps in [2, 6] {
            sender.send(Event::ImageProgress(steps - 1)).await?;
            sender.send(Event::ImageProgress(steps)).await?;
            self.advance.acquire().await?.forget();
        }
        self.finished.store(true, Ordering::SeqCst);
        sender.send(Event::ImageProgress(8)).await?;
        sender
            .send(Event::Image(
                include_bytes!("fixtures/blue-256.png").to_vec(),
                256,
                256,
            ))
            .await?;
        Ok(Completed {
            usage: Usage {
                image_pixels: 256 * 256,
                image_steps: 8,
                ..Default::default()
            },
            finish_reason: "stop".into(),
        })
    }
}

#[tokio::test]
async fn image_progress_is_authenticated_coalesced_and_stops_before_manifest() {
    use axiom_pool_protocol::types::Operation;
    let fixture = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(ImageSteps {
        advance: tokio::sync::Semaphore::new(0),
        finished: AtomicBool::new(false),
    });
    let core = core(&fixture, ledger.clone(), engine.clone());
    let mut grant = fixture.grant("image-progress-account", axiom_worker::now());
    grant.binding.operation = Operation::Image;
    let (request, context, binding) = fixture.request_input(
        &grant,
        Input::Image {
            prompt: "Synthetic progress fixture".into(),
            references: vec![],
            uncensored: false,
            width: 256,
            height: 256,
            steps: 8,
            seed: 1,
        },
        axiom_worker::now(),
    );
    let response = runtime::router(core.clone())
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
        .unwrap();
    let mut reader = context.response(nonce).unwrap();
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &request.digest().unwrap(),
        &hex::decode(nonce).unwrap(),
    )
    .unwrap();
    let mut body = response.into_body();
    let mut progress = Vec::new();
    let mut manifest = false;
    while let Some(chunk) = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
        .await
        .unwrap()
    {
        for opened in reader.push(&chunk.unwrap().into_data().unwrap()).unwrap() {
            let frame = verifier.push(&opened).unwrap();
            if frame.kind == "usage" {
                assert!(
                    !manifest,
                    "sampling updates must stop before image delivery"
                );
                let usage: Usage = serde_json::from_value(frame.data).unwrap();
                let steps = usage.image_steps;
                let changed = progress.last().is_none_or(|(old, _)| *old != steps);
                progress.push((steps, tokio::time::Instant::now()));
                if changed && (steps == 2 || steps == 6) {
                    assert!(
                        !engine.finished.load(Ordering::SeqCst),
                        "progress must arrive before completion"
                    );
                    engine.advance.add_permits(1);
                }
            } else if frame.kind == "image_manifest" {
                manifest = true;
            }
        }
    }
    reader.finish().unwrap();
    assert!(verifier.finish().unwrap().success);
    assert!(manifest && core.ready());
    let mut counters = progress
        .iter()
        .map(|(steps, _)| *steps)
        .filter(|steps| *steps != 0)
        .collect::<Vec<_>>();
    counters.dedup();
    assert_eq!(counters, vec![2, 6, 8]);
    let periodic = progress
        .iter()
        .filter(|(steps, _)| *steps < 8)
        .collect::<Vec<_>>();
    for pair in periodic.windows(2) {
        assert!(pair[1].1.duration_since(pair[0].1) >= std::time::Duration::from_millis(800));
    }
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn vision_inputs_are_sealed_request_bound_and_receipted() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(Echo::default());
    let core = core(&f, ledger.clone(), engine.clone());
    let image = f.image();
    let mut grant = f.grant("vision-account", axiom_worker::now());
    grant.binding.limits.input_image_pixels = image.pixels();
    let input = Input::Chat {
        messages: vec![axiom_pool_protocol::types::Message {
            tool_calls: vec![],
            tool_call_id: None,
            role: "user".into(),
            content: "private-vision-question".into(),
            images: vec![image.clone()],
        }],
        max_tokens: 128,
        reasoning_effort: "medium".into(),
        tools: vec![],
    };
    let (request, context, binding) = f.request_input(&grant, input, axiom_worker::now());
    let wire = serde_json::to_vec(&request).unwrap();
    assert!(!String::from_utf8_lossy(&wire).contains(&image.data));
    assert!(!String::from_utf8_lossy(&wire).contains("private-vision-question"));
    let digest = request.digest().unwrap();
    let response = runtime::router(core.clone())
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(wire.clone()))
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
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &digest,
        &hex::decode(nonce).unwrap(),
    )
    .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    for frame in reader.push(&body).unwrap() {
        verifier.push(&frame).unwrap();
    }
    reader.finish().unwrap();
    let terminal = verifier.finish().unwrap();
    assert_eq!(terminal.usage.input_image_pixels, image.pixels());
    assert_eq!(*engine.image_inputs.lock().await, vec![image.pixels()]);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);
    let replay = runtime::router(core.clone())
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(wire))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(engine.calls.load(Ordering::SeqCst), 1);
    assert!(core.ready());
}

#[tokio::test]
async fn vision_over_budget_or_forged_metadata_never_claims_or_dispatches() {
    for forged_metadata in [false, true] {
        let f = Fixture::new();
        let ledger = Arc::new(Ledger::default());
        let engine = Arc::new(Echo::default());
        let core = core(&f, ledger.clone(), engine.clone());
        let mut image = f.image();
        let mut grant = f.grant("vision-account", axiom_worker::now());
        grant.binding.limits.input_image_pixels = if forged_metadata {
            image.pixels()
        } else {
            image.pixels() - 1
        };
        if forged_metadata {
            image.width += 1;
        }
        let input = Input::Chat {
            messages: vec![axiom_pool_protocol::types::Message {
                tool_calls: vec![],
                tool_call_id: None,
                role: "user".into(),
                content: "question".into(),
                images: vec![image],
            }],
            max_tokens: 128,
            reasoning_effort: "medium".into(),
            tools: vec![],
        };
        let (request, _, _) = f.request_input(&grant, input, axiom_worker::now());
        let response = runtime::router(core.clone())
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(ledger.claims.lock().await.is_empty());
        assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
        assert!(core.ready());
    }
}
fn core(f: &Fixture, ledger: Arc<Ledger>, engine: Arc<dyn Engine>) -> Arc<Core> {
    limited_core(f, ledger, engine, 32)
}
fn limited_core(
    f: &Fixture,
    ledger: Arc<Ledger>,
    engine: Arc<dyn Engine>,
    sequences: u32,
) -> Arc<Core> {
    let certificate = sign(
        &AdmissionCertificate {
            protocol: PROTOCOL.into(),
            worker: f.worker.clone(),
            expires_at: axiom_worker::now() + 240,
            max_sequences: sequences,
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
            admission: ledger,
        },
        certificate,
        engine,
    )
    .unwrap()
}

#[tokio::test]
async fn rejected_context_never_claims_or_dispatches_and_keeps_worker_healthy() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(Echo::default());
    let core = core(&f, ledger.clone(), engine.clone());
    let grant = f.grant("account-A", axiom_worker::now());
    let (request, _, _) = f.request(&grant, "reject-before-claim", axiom_worker::now());
    let response = runtime::router(core.clone())
        .oneshot(
            Request::post("/v1/exchange")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(core.ready());
    assert!(ledger.claims.lock().await.is_empty());
    assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn identical_external_ids_keep_accounts_outputs_and_cache_namespaces_separate() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(Echo::default());
    let app = runtime::router(core(&f, ledger.clone(), engine.clone()));
    for account in ["account-A", "account-B"] {
        let mut grant = f.grant(account, axiom_worker::now());
        grant.binding.request_id = "aa".repeat(16);
        let secret = format!("only-{account}-{}", axiom_pool_protocol::random_id());
        let (request, context, binding) = f.request(&grant, &secret, axiom_worker::now());
        let digest = request.digest().unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/exchange")
                    .header("content-type", "application/json")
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
        let mut verifier = FrameVerifier::new(
            grant.binding.clone(),
            &binding,
            &digest,
            &hex::decode(&nonce).unwrap(),
        )
        .unwrap();
        let raw = response.into_body().collect().await.unwrap().to_bytes();
        let mut texts = Vec::new();
        for frame in reader.push(&raw).unwrap() {
            let frame = verifier.push(&frame).unwrap();
            if frame.kind == "text_delta" {
                texts.push(frame.data["text"].as_str().unwrap().to_owned());
            }
        }
        reader.finish().unwrap();
        verifier.finish().unwrap();
        assert_eq!(texts, vec![secret]);
        let replay = app
            .clone()
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(engine.calls.load(Ordering::SeqCst), 2);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 2);
    let salts = engine.salts.lock().await;
    assert_ne!(salts[0].1, salts[1].1);
}
#[tokio::test]
async fn invalid_grants_and_wrong_worker_do_not_dispatch() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(Echo::default());
    let app = runtime::router(core(&f, ledger.clone(), engine.clone()));
    for variant in 0..3 {
        let mut grant = f.grant("account-A", axiom_worker::now());
        match variant {
            0 => grant.binding.worker.boot_id = "00".repeat(32),
            1 => grant.expires_at = axiom_worker::now() - 1,
            _ => grant.binding.client_jkt = "wrong-client".into(),
        };
        let (request, _, _) = f.request(&grant, "never-dispatch", axiom_worker::now());
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    assert!(ledger.claims.lock().await.is_empty());
}

#[tokio::test]
async fn encrypted_tool_calls_require_bound_receipt_and_eof() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(Echo::default());
    let worker = core(&f, ledger.clone(), engine);
    let grant = f.grant("image-tool-account", axiom_worker::now());
    let input = Input::Chat {
        messages: vec![axiom_pool_protocol::types::Message::text(
            "user",
            "private draw request",
        )],
        max_tokens: 128,
        reasoning_effort: "medium".into(),
        tools: vec![
            serde_json::json!({"type":"function","function":{"name":"generate","parameters":{"type":"object"}}}),
        ],
    };
    let (sealed, context, binding) = f.request_input(&grant, input, axiom_worker::now());
    let digest = sealed.digest().unwrap();
    let wire = serde_json::to_vec(&sealed).unwrap();
    assert!(!String::from_utf8_lossy(&wire).contains("private draw request"));
    let response = runtime::router(worker.clone())
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(wire))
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
        grant.binding.clone(),
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let raw = response.into_body().collect().await.unwrap().to_bytes();
    let opened = reader.push(&raw).unwrap();
    let mut observed = 0;
    for frame in &opened {
        let parsed = frames.push(frame).unwrap();
        if parsed.kind == "tool_call" {
            observed += 1;
            assert_eq!(parsed.data["function"]["name"], "generate");
        }
    }
    reader.finish().unwrap();
    let mut incomplete = FrameVerifier::new(
        grant.binding.clone(),
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    for item in opened.iter().take(opened.len() - 1) {
        incomplete.push(item).unwrap();
    }
    assert!(incomplete.finish().is_err());
    let mut tampered = FrameVerifier::new(
        grant.binding.clone(),
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let mut rejected = false;
    for item in &opened {
        let mut plaintext = item.plaintext.clone();
        let mut value: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
        if value["kind"] == "tool_call" {
            value["data"]["function"]["name"] = serde_json::json!("different_tool");
            *plaintext = serde_json::to_vec(&value).unwrap();
            plaintext.push(b'\n');
        }
        let altered = axiom_pool_protocol::crypto::OpenedFrame {
            plaintext,
            wire: item.wire.clone(),
        };
        if tampered.push(&altered).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(rejected || tampered.finish().is_err());
    let terminal = frames.finish().unwrap();
    assert_eq!(terminal.finish_reason, "tool_calls");
    assert_eq!(observed, 1);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);
    assert!(worker.ready());
}
#[tokio::test]
async fn shorter_renewal_cannot_cut_off_an_existing_admission() {
    let f = Fixture::new();
    let worker = core(&f, Arc::new(Ledger::default()), Arc::new(Echo::default()));
    let expiry = worker.admission_expires_at();
    let shorter = sign(
        &AdmissionCertificate {
            protocol: PROTOCOL.into(),
            worker: f.worker.clone(),
            expires_at: axiom_worker::now() + 30,
            max_sequences: 32,
            token_budget: 131072,
        },
        &f.issuer,
        "axiom-pool-admission-v1",
    )
    .unwrap();
    worker.renew(&shorter).unwrap();
    assert_eq!(worker.admission_expires_at(), expiry);
}

struct GateEngine {
    started: tokio::sync::Notify,
    gate: tokio::sync::Semaphore,
}
#[async_trait]
impl Engine for GateEngine {
    async fn run(
        &self,
        _job: &Job,
        _input: Input,
        sender: mpsc::Sender<Event>,
    ) -> Result<Completed> {
        self.started.notify_one();
        self.gate.acquire().await?.forget();
        sender
            .send(Event::Text("synthetic response".into()))
            .await?;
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
#[tokio::test]
async fn queued_disconnect_never_claims_dispatches_or_quarantines_the_active_customer() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(GateEngine {
        started: tokio::sync::Notify::new(),
        gate: tokio::sync::Semaphore::new(0),
    });
    let core = limited_core(&f, ledger.clone(), engine.clone(), 1);
    let app = runtime::router(core.clone());
    let a = f.grant("account-A", axiom_worker::now());
    let (a, _, _) = f.request(&a, "synthetic A", axiom_worker::now());
    let running = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&a).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    engine.started.notified().await;
    let b = f.grant("account-B", axiom_worker::now());
    let (b, _, _) = f.request(&b, "synthetic B", axiom_worker::now());
    let queued = app
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&b).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(ledger.claims.lock().await.len(), 1);
    drop(queued);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert!(core.ready());
    assert_eq!(ledger.claims.lock().await.len(), 1);
    engine.gate.add_permits(1);
    running.into_body().collect().await.unwrap();
    assert!(core.ready());
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn full_queue_returns_authenticated_refusal_without_a_claim_or_engine_dispatch() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(GateEngine {
        started: tokio::sync::Notify::new(),
        gate: tokio::sync::Semaphore::new(0),
    });
    let core = limited_core(&f, ledger.clone(), engine.clone(), 1);
    let app = runtime::router(core.clone());
    let mut held = Vec::new();
    // The first request owns the single running slot. Fill every waiting
    // slot with a distinct account before testing immediate admission refusal.
    for i in 0..=axiom_worker::MAX_WAITING {
        let grant = f.grant(&format!("account-{i}"), axiom_worker::now());
        let (request, _, _) = f.request(&grant, "synthetic", axiom_worker::now());
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        held.push(response);
        if i == 0 {
            engine.started.notified().await;
        }
    }
    let grant = f.grant("overflow", axiom_worker::now());
    let (request, context, binding) = f.request(&grant, "synthetic", axiom_worker::now());
    let response = app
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
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &request.digest().unwrap(),
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    for opened in reader.push(&body).unwrap() {
        verifier.push(&opened).unwrap();
    }
    reader.finish().unwrap();
    assert_eq!(verifier.rejection().unwrap().unwrap().code, "WORKER_BUSY");
    assert!(verifier.finish().is_err());
    assert_eq!(ledger.claims.lock().await.len(), 1);
    assert!(core.ready());
    // Complete the active request before dropping the synthetic queued ones.
    engine.gate.add_permits(1);
    held.remove(0).into_body().collect().await.unwrap();
}

#[test]
fn refusals_cannot_follow_output_or_be_followed_by_more_frames() {
    use axiom_pool_protocol::frames::Transcript;
    for after_output in [false, true] {
        let f = Fixture::new();
        let grant = f.grant("synthetic", axiom_worker::now());
        let (request, context, binding) = f.request(&grant, "synthetic", axiom_worker::now());
        let crypto = Identity::from_bytes(&[10; 32]).unwrap();
        let (_, mut reply) = crypto.open(&request).unwrap();
        let nonce = hex::encode(reply.nonce);
        let mut reader = context.response(&nonce).unwrap();
        let mut verify = FrameVerifier::new(
            grant.binding,
            &binding,
            &request.digest().unwrap(),
            &reply.nonce,
        )
        .unwrap();
        let mut transcript = Transcript::new(&binding, &request.digest().unwrap());
        if after_output {
            let raw = transcript
                .frame(
                    "text_delta",
                    axiom_pool_protocol::frames::text_delta("synthetic"),
                )
                .unwrap();
            for opened in reader.push(&reply.frame(&raw).unwrap()).unwrap() {
                verify.push(&opened).unwrap();
            }
        }
        let raw = transcript
            .frame(
                "rejected",
                serde_json::json!({"code":"WORKER_BUSY","retry_after_secs":2}),
            )
            .unwrap();
        let wire = reply.frame(&raw).unwrap();
        for opened in reader.push(&wire).unwrap() {
            let result = verify.push(&opened);
            if after_output {
                assert!(result.is_err());
            } else {
                result.unwrap();
            }
        }
        assert!(
            transcript
                .frame("heartbeat", serde_json::json!({"provisional":true}))
                .is_err()
        );
        // A malicious writer can bypass Transcript; the receiving verifier must
        // still reject any trailing authenticated frame after the refusal.
        let extra = reply.frame(b"{}\n").unwrap();
        for opened in reader.push(&extra).unwrap() {
            assert!(verify.push(&opened).is_err());
        }
        assert!(verify.rejection().is_err());
    }
}

#[tokio::test]
async fn valid_renewal_cannot_resurrect_a_quarantined_boot() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let core = core(&f, ledger, Arc::new(Echo::default()));
    let renewal = sign(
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
    .unwrap();
    core.quarantine();
    assert!(core.renew(&renewal).is_err());
    assert!(!core.ready() && !core.live());
}

#[tokio::test]
async fn active_disconnect_drains_with_its_original_permit_before_the_next_customer_runs() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(GateEngine {
        started: tokio::sync::Notify::new(),
        gate: tokio::sync::Semaphore::new(0),
    });
    let core = limited_core(&f, ledger.clone(), engine.clone(), 1);
    let app = runtime::router(core.clone());
    let a = f.grant("account-A", axiom_worker::now());
    let (request, _, _) = f.request(&a, "synthetic A", axiom_worker::now());
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    engine.started.notified().await;
    drop(response);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert!(
        core.live(),
        "a lost subscriber must not quarantine unrelated customers"
    );
    let b = f.grant("account-B", axiom_worker::now());
    let (request, context, binding) = f.request(&b, "synthetic B", axiom_worker::now());
    let response = app
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(
        ledger.claims.lock().await.len(),
        1,
        "disconnected work must keep its resources until joined"
    );
    engine.gate.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(2), engine.started.notified())
        .await
        .unwrap();
    assert_eq!(ledger.claims.lock().await.len(), 2);
    assert_eq!(
        ledger.receipts.load(Ordering::SeqCst),
        0,
        "disconnected work cannot authenticate completion"
    );
    engine.gate.add_permits(1);
    let nonce = response.headers()["axiom-pool-response-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let mut reader = context.response(&nonce).unwrap();
    let mut verifier = FrameVerifier::new(
        b.binding,
        &binding,
        &request.digest().unwrap(),
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    for opened in reader
        .push(&response.into_body().collect().await.unwrap().to_bytes())
        .unwrap()
    {
        verifier.push(&opened).unwrap();
    }
    reader.finish().unwrap();
    assert!(verifier.finish().unwrap().success);
    assert_eq!(ledger.unknown.load(Ordering::SeqCst), 0);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);
    assert!(core.ready());
}

#[tokio::test]
async fn maintenance_drain_preserves_running_work_and_its_signed_completion() {
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let engine = Arc::new(GateEngine {
        started: tokio::sync::Notify::new(),
        gate: tokio::sync::Semaphore::new(0),
    });
    let core = limited_core(&f, ledger.clone(), engine.clone(), 1);
    let grant = f.grant("account-A", axiom_worker::now());
    let (request, context, binding) = f.request(&grant, "active maintenance", axiom_worker::now());
    let digest = request.digest().unwrap();
    let response = runtime::router(core.clone())
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    engine.started.notified().await;
    core.drain();
    assert!(!core.ready() && core.live());
    engine.gate.add_permits(1);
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
    for frame in reader.push(&body).unwrap() {
        frames.push(&frame).unwrap();
    }
    reader.finish().unwrap();
    assert!(frames.finish().unwrap().success);
    assert!(core.live());
}

struct FixtureVideo(&'static [u8]);

#[async_trait]
impl Engine for FixtureVideo {
    async fn run(&self, _: &Job, input: Input, events: mpsc::Sender<Event>) -> Result<Completed> {
        let Input::Video {
            references, preset, ..
        } = input
        else {
            anyhow::bail!("expected video")
        };
        events.send(Event::VideoProgress(4)).await?;
        events.send(Event::Video(self.0.to_vec())).await?;
        Ok(Completed {
            finish_reason: "stop".into(),
            usage: Usage {
                video: Some(preset.spec()),
                input_image_pixels: references.iter().map(|r| r.pixels()).sum(),
                ..Default::default()
            },
        })
    }
}

#[tokio::test]
async fn video_exchange_authenticates_the_fixture_and_its_fixed_price_once() {
    use axiom_pool_protocol::video::VideoPreset;
    let cases: &[(VideoPreset, &[u8])] = &[
        (
            VideoPreset::H3Ref2va768V1,
            include_bytes!("fixtures/h3-synthetic.mp4"),
        ),
        (
            VideoPreset::Square5s,
            include_bytes!("fixtures/h3-square-5s.mp4"),
        ),
        (
            VideoPreset::Landscape5s,
            include_bytes!("fixtures/h3-landscape-5s.mp4"),
        ),
        (
            VideoPreset::Portrait5s,
            include_bytes!("fixtures/h3-portrait-5s.mp4"),
        ),
    ];
    for &(preset, bytes) in cases {
        verify_video_exchange(preset, bytes).await;
    }
}

async fn verify_video_exchange(
    preset: axiom_pool_protocol::video::VideoPreset,
    expected: &'static [u8],
) {
    use axiom_pool_protocol::{
        pricing::Price,
        types::{Operation, Receipt},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let app = runtime::router(limited_core(
        &f,
        ledger.clone(),
        Arc::new(FixtureVideo(expected)),
        2,
    ));
    let mut g = f.grant("video", axiom_worker::now());
    let reference = f.image();
    g.binding.operation = Operation::Video;
    g.binding.limits.video = Some(preset.spec());
    g.binding.limits.input_image_pixels = reference.pixels();
    g.binding.limits.image_pixels = 0;
    g.binding.limits.image_steps = 0;
    g.pricing = Some(Price {
        version: g.price_version.clone(),
        currency: "USD".into(),
        request_microusd: 1234,
        input_microusd_per_million: 0,
        cached_input_microusd_per_million: 0,
        output_microusd_per_million: 0,
        image_microusd_per_megapixel_step: 0,
        video_microusd_per_second: 0,
    });
    g.max_charge_microusd = 1234;
    let (request, context, binding) = f.request_input(
        &g,
        Input::Video {
            prompt: "A synthetic reference".into(),
            references: vec![reference],
            opening_reference_index: Some(0),
            preset,
            seed: 17021,
        },
        axiom_worker::now(),
    );
    let wire = request.digest().unwrap();
    let response = app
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
        .unwrap();
    let mut reader = context.response(nonce).unwrap();
    let mut verifier =
        FrameVerifier::new(g.binding, &binding, &wire, &hex::decode(nonce).unwrap()).unwrap();
    let mut bytes = Vec::new();
    let mut progress = false;
    for opened in reader
        .push(&response.into_body().collect().await.unwrap().to_bytes())
        .unwrap()
    {
        let frame = verifier.push(&opened).unwrap();
        match frame.kind.as_str() {
            "video_progress" => progress = frame.data["step"] == 4,
            "video_chunk" => bytes.extend(
                STANDARD
                    .decode(frame.data["bytes_base64"].as_str().unwrap())
                    .unwrap(),
            ),
            _ => {}
        }
    }
    reader.finish().unwrap();
    let terminal = verifier.finish().unwrap();
    assert!(progress);
    assert_eq!(bytes, expected);
    assert_eq!(terminal.usage.video, Some(preset.spec()));
    let receipt: Receipt = axiom_pool_protocol::verify(
        &terminal.receipt,
        &f.worker_key.verifying_key(),
        axiom_pool_protocol::RECEIPT_DOMAIN,
    )
    .unwrap();
    assert_eq!(receipt.charge_microusd, 1234);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);
}

fn binary_request(
    f: &Fixture,
    grant: &Grant,
    input: Input,
    proof_now: u64,
) -> (
    Vec<u8>,
    String,
    axiom_pool_protocol::crypto::RequestContext,
    String,
) {
    let binding = serde_json::to_string(&grant.binding).unwrap();
    let payload = serde_json::to_string(&axiom_pool_protocol::types::Payload {
        binding: binding.clone(),
        input,
    })
    .unwrap();
    let token =
        serde_json::to_string(&sign(grant, &f.issuer, axiom_pool_protocol::GRANT_DOMAIN).unwrap())
            .unwrap();
    let proof = axiom_pool_protocol::authorization::proof(
        &f.client,
        &token,
        &format!("{}/v1/exchange", f.worker.logical_origin),
        &f.worker.encryption_key,
        &payload,
        proof_now,
    )
    .unwrap();
    let envelope = axiom_pool_protocol::types::Envelope {
        protocol: PROTOCOL.into(),
        grant: token,
        proof,
        payload,
    };
    let (raw, digest, context) = axiom_pool_protocol::crypto::RequestContext::seal_binary(
        &f.worker.encryption_key,
        &serde_json::to_vec(&envelope).unwrap(),
    )
    .unwrap();
    (raw, digest, context, binding)
}

fn minimal_solid_png(width: u32, height: u32) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
            }
        }
        !crc
    }
    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    let row_len = 1 + width as usize * 3;
    let raw = vec![0u8; row_len * height as usize];
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(chunk) = chunks.next() {
        zlib.push(u8::from(chunks.peek().is_none()));
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    let (mut s1, mut s2) = (1u32, 0u32);
    for &byte in &raw {
        s1 = (s1 + u32::from(byte)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    zlib.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

struct FixtureImage(axiom_worker::engine::PrivateEngines);

impl FixtureImage {
    fn media() -> Self {
        // Keep the production media worker's admission rules. Only rendering is synthetic.
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/direct/media/engines.json"))
                .unwrap();
        let profile = config["environment"]["AXIOM_IMAGE_MODEL_PROFILE"]
            .as_str()
            .unwrap();
        Self(
            axiom_worker::engine::PrivateEngines::new(
                None,
                Some("http://127.0.0.1:8080".into()),
                None,
                Some("http://127.0.0.1:8081".into()),
            )
            .unwrap()
            .with_image_profile(profile)
            .unwrap(),
        )
    }
}

#[async_trait]
impl Engine for FixtureImage {
    async fn preflight(
        &self,
        input: &Input,
        limits: &axiom_pool_protocol::types::Limits,
    ) -> Result<u32> {
        self.0.preflight(input, limits).await
    }

    async fn run(&self, _: &Job, input: Input, events: mpsc::Sender<Event>) -> Result<Completed> {
        let Input::Image {
            references,
            width,
            height,
            steps,
            ..
        } = input
        else {
            anyhow::bail!("expected image")
        };
        events
            .send(Event::Image(
                minimal_solid_png(width, height),
                width,
                height,
            ))
            .await?;
        Ok(Completed {
            finish_reason: "stop".into(),
            usage: Usage {
                image_pixels: u64::from(width) * u64::from(height),
                image_steps: u64::from(steps),
                input_image_pixels: references.iter().map(|r| r.pixels()).sum(),
                ..Default::default()
            },
        })
    }
}

#[tokio::test]
async fn media_image_profiles_pass_preflight_and_return_bound_step_counts() {
    use axiom_pool_protocol::{crypto::BINARY_EXCHANGE_CONTENT_TYPE, types::Operation};
    let fixture = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let app = runtime::router(limited_core(
        &fixture,
        ledger.clone(),
        Arc::new(FixtureImage::media()),
        2,
    ));
    for (steps, budget, allowed) in [(8, 8, true), (25, 25, true), (9, 9, false), (25, 8, false)] {
        let now = axiom_worker::now();
        let mut grant = fixture.grant("media", now);
        grant.binding.operation = Operation::Image;
        grant.binding.limits.image_steps = budget;
        grant.binding.limits.deadline = now + if steps == 8 { 180 } else { 300 };
        let input = Input::Image {
            prompt: "Synthetic image".into(),
            references: vec![],
            uncensored: false,
            width: 256,
            height: 256,
            steps,
            seed: 1,
        };
        let (raw, digest, ctx, binding) = binary_request(&fixture, &grant, input, now);
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/exchange")
                    .header("content-type", BINARY_EXCHANGE_CONTENT_TYPE)
                    .body(Body::from(raw))
                    .unwrap(),
            )
            .await
            .unwrap();
        if !allowed {
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{steps} steps, budget {budget}"
            );
            continue;
        }
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{steps} steps, budget {budget}"
        );
        let nonce = response.headers()["axiom-pool-response-nonce"]
            .to_str()
            .unwrap();
        let mut reader = ctx.response(nonce).unwrap();
        let mut frames = FrameVerifier::new(
            grant.binding,
            &binding,
            &digest,
            &hex::decode(nonce).unwrap(),
        )
        .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        for opened in reader.push(&body).unwrap() {
            frames.push(&opened).unwrap();
        }
        reader.finish().unwrap();
        assert_eq!(frames.finish().unwrap().usage.image_steps, u64::from(steps));
    }
    assert_eq!(ledger.claims.lock().await.len(), 2);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn binary_exchange_proof_window_and_webp_references_verify_end_to_end() {
    use axiom_pool_protocol::{
        pricing::Price,
        types::{Operation, Receipt},
        video::VideoPreset,
        vision::{InlineImage, ReferenceFormat},
    };
    use axum::http::header;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());

    // 1. Binary video exchange with WebP reference and 90s-aged DPoP proof succeeds.
    let now = axiom_worker::now();
    let video_bytes = include_bytes!("fixtures/h3-square-5s.mp4");
    let app_video = runtime::router(limited_core(
        &f,
        ledger.clone(),
        Arc::new(FixtureVideo(video_bytes)),
        2,
    ));
    let png_ref = f.image();
    let webp_ref = InlineImage::from_video_reference_upload(
        &png_ref.mime_type,
        &png_ref.data,
        ReferenceFormat::Webp,
    )
    .unwrap();
    assert_eq!(webp_ref.mime_type, "image/webp");

    let mut vid_grant = f.grant("binary-video", now);
    vid_grant.binding.operation = Operation::Video;
    vid_grant.binding.limits.video = Some(VideoPreset::Square5s.spec());
    vid_grant.binding.limits.input_image_pixels = webp_ref.pixels();
    vid_grant.binding.limits.image_pixels = 0;
    vid_grant.binding.limits.image_steps = 0;
    vid_grant.pricing = Some(Price {
        version: vid_grant.price_version.clone(),
        currency: "USD".into(),
        request_microusd: 1234,
        input_microusd_per_million: 0,
        cached_input_microusd_per_million: 0,
        output_microusd_per_million: 0,
        image_microusd_per_megapixel_step: 0,
        video_microusd_per_second: 0,
    });
    vid_grant.max_charge_microusd = 1234;

    let (raw, digest, context, binding) = binary_request(
        &f,
        &vid_grant,
        Input::Video {
            prompt: "webp video via binary".into(),
            references: vec![webp_ref.clone()],
            opening_reference_index: Some(0),
            preset: VideoPreset::Square5s,
            seed: 42,
        },
        now.saturating_sub(90),
    );
    let response = app_video
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .header(
                    header::CONTENT_TYPE,
                    axiom_pool_protocol::crypto::BINARY_EXCHANGE_CONTENT_TYPE,
                )
                .body(Body::from(raw.clone()))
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
    let mut verifier = FrameVerifier::new(
        vid_grant.binding,
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let mut out_video = Vec::new();
    for opened in reader
        .push(&response.into_body().collect().await.unwrap().to_bytes())
        .unwrap()
    {
        let frame = verifier.push(&opened).unwrap();
        if frame.kind == "video_chunk" {
            out_video.extend(
                STANDARD
                    .decode(frame.data["bytes_base64"].as_str().unwrap())
                    .unwrap(),
            );
        }
    }
    reader.finish().unwrap();
    let terminal = verifier.finish().unwrap();
    assert_eq!(out_video, video_bytes);
    let receipt: Receipt = axiom_pool_protocol::verify(
        &terminal.receipt,
        &f.worker_key.verifying_key(),
        axiom_pool_protocol::RECEIPT_DOMAIN,
    )
    .unwrap();
    assert_eq!(receipt.request_wire_sha256, digest);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 1);

    // 2. Malformed binary frame returns 400; bit-flipped ciphertext returns uniform 403.
    let truncated = raw[..raw.len() - 1].to_vec();
    let resp_400 = app_video
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .header(
                    header::CONTENT_TYPE,
                    axiom_pool_protocol::crypto::BINARY_EXCHANGE_CONTENT_TYPE,
                )
                .body(Body::from(truncated))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_400.status(), StatusCode::BAD_REQUEST);

    let mut flipped = raw;
    let last = flipped.len() - 1;
    flipped[last] ^= 0xff;
    let resp_corrupt = app_video
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .header(
                    header::CONTENT_TYPE,
                    axiom_pool_protocol::crypto::BINARY_EXCHANGE_CONTENT_TYPE,
                )
                .body(Body::from(flipped))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_corrupt.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp_corrupt
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"pool request rejected"
    );

    // 3. Proof aged 121s returns uniform 403 and does not claim or run.
    let mut expired_grant = f.grant("expired-proof", now);
    expired_grant.binding.operation = Operation::Image;
    expired_grant.binding.limits.image_pixels = 256 * 256;
    expired_grant.binding.limits.image_steps = 8;
    expired_grant.binding.limits.input_image_pixels = webp_ref.pixels();
    let app_image = runtime::router(limited_core(
        &f,
        ledger.clone(),
        Arc::new(FixtureImage::media()),
        2,
    ));
    let (expired_raw, _, _, _) = binary_request(
        &f,
        &expired_grant,
        Input::Image {
            prompt: "expired proof".into(),
            references: vec![webp_ref.clone()],
            uncensored: false,
            width: 256,
            height: 256,
            steps: 8,
            seed: 9,
        },
        now.saturating_sub(121),
    );
    let resp_expired = app_image
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .header(
                    header::CONTENT_TYPE,
                    axiom_pool_protocol::crypto::BINARY_EXCHANGE_CONTENT_TYPE,
                )
                .body(Body::from(expired_raw))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_expired.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp_expired
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"pool request rejected"
    );

    // 4. WebP reference also succeeds for Input::Image via binary /v1/exchange.
    let mut img_grant = f.grant("binary-image", now);
    img_grant.binding.operation = Operation::Image;
    img_grant.binding.limits.image_pixels = 256 * 256;
    img_grant.binding.limits.image_steps = 8;
    img_grant.binding.limits.input_image_pixels = webp_ref.pixels();
    let (img_raw, img_digest, img_ctx, img_binding) = binary_request(
        &f,
        &img_grant,
        Input::Image {
            prompt: "webp image via binary".into(),
            references: vec![webp_ref],
            uncensored: false,
            width: 256,
            height: 256,
            steps: 8,
            seed: 11,
        },
        now,
    );
    let resp_img = app_image
        .oneshot(
            Request::post("/v1/exchange")
                .header(
                    header::CONTENT_TYPE,
                    axiom_pool_protocol::crypto::BINARY_EXCHANGE_CONTENT_TYPE,
                )
                .body(Body::from(img_raw))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_img.status(), StatusCode::OK);
    let img_nonce = resp_img.headers()["axiom-pool-response-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let mut img_reader = img_ctx.response(&img_nonce).unwrap();
    let mut img_verifier = FrameVerifier::new(
        img_grant.binding,
        &img_binding,
        &img_digest,
        &hex::decode(&img_nonce).unwrap(),
    )
    .unwrap();
    for opened in img_reader
        .push(&resp_img.into_body().collect().await.unwrap().to_bytes())
        .unwrap()
    {
        img_verifier.push(&opened).unwrap();
    }
    img_reader.finish().unwrap();
    assert!(img_verifier.finish().unwrap().success);
    assert_eq!(ledger.receipts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn per_request_chat_error_and_cancelled_chat_keep_worker_alive_while_unhealthy_quarantines() {
    struct ConfigurableChatEngine {
        mode: Arc<AtomicUsize>, // 0 = ok, 1 = EngineRequestError, 2 = plain integrity err, 3 = ContextBudgetExceeded preflight, 4 = slow cancellable
        chat_healthy: Arc<AtomicBool>,
        calls: AtomicUsize,
        started: tokio::sync::Notify,
    }
    #[async_trait]
    impl Engine for ConfigurableChatEngine {
        async fn verify_chat_healthy(&self) -> Result<bool> {
            Ok(self.chat_healthy.load(Ordering::SeqCst))
        }
        async fn preflight(
            &self,
            _input: &Input,
            limits: &axiom_pool_protocol::types::Limits,
        ) -> Result<u32> {
            if self.mode.load(Ordering::SeqCst) == 3 {
                return Err(axiom_worker::engine::ContextBudgetExceeded.into());
            }
            Ok(u32::try_from(limits.context_tokens)?)
        }
        async fn run(
            &self,
            job: &Job,
            input: Input,
            sender: mpsc::Sender<Event>,
        ) -> Result<Completed> {
            self.run_with_cancel(
                job,
                input,
                sender,
                tokio_util::sync::CancellationToken::new(),
            )
            .await
        }
        async fn run_with_cancel(
            &self,
            _: &Job,
            input: Input,
            sender: mpsc::Sender<Event>,
            cancel: tokio_util::sync::CancellationToken,
        ) -> Result<Completed> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.mode.load(Ordering::SeqCst) {
                1 => Err(axiom_worker::engine::EngineRequestError("bad tool call").into()),
                2 => Err(anyhow::anyhow!("integrity failure")),
                5 | 6 => {
                    let text = if self.mode.load(Ordering::SeqCst) == 5 {
                        "over budget".to_owned()
                    } else {
                        "\n".repeat(axiom_pool_protocol::MAX_FRAME / 2)
                    };
                    sender.send(Event::Text(text)).await?;
                    cancel.cancelled().await;
                    Err(axiom_worker::engine::ChatCancelled.into())
                }
                4 => {
                    self.started.notify_one();
                    cancel.cancelled().await;
                    Err(axiom_worker::engine::ChatCancelled.into())
                }
                _ => {
                    let Input::Chat { messages, .. } = input else {
                        anyhow::bail!("chat only");
                    };
                    for m in messages {
                        sender.send(Event::Text(m.content)).await?;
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
        }
    }

    let f = Fixture::new();
    let ledger = Arc::new(Ledger::default());
    let mode = Arc::new(AtomicUsize::new(3));
    let chat_healthy = Arc::new(AtomicBool::new(true));
    let engine = Arc::new(ConfigurableChatEngine {
        mode: mode.clone(),
        chat_healthy: chat_healthy.clone(),
        calls: AtomicUsize::new(0),
        started: tokio::sync::Notify::new(),
    });
    let core = limited_core(&f, ledger.clone(), engine.clone(), 1);
    let app = runtime::router(core.clone());

    // #4: Preflight ContextBudgetExceeded -> HTTP 200 encrypted Rejection, zero claim, healthy worker.
    let grant = f.grant("overflow-user", axiom_worker::now());
    let (request, context, binding) = f.request(&grant, "too big", axiom_worker::now());
    let digest = request.digest().unwrap();
    let response = app
        .clone()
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
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    for frame in reader.push(&body).unwrap() {
        verifier.push(&frame).unwrap();
    }
    reader.finish().unwrap();
    assert_eq!(
        verifier.rejection().unwrap().unwrap().code,
        "CONTEXT_LENGTH_EXCEEDED"
    );
    assert!(ledger.claims.lock().await.is_empty());
    assert_eq!(engine.calls.load(Ordering::SeqCst), 0);
    assert!(core.live() && core.ready());

    // #3: Per-request chat error keeps worker alive & marks failed (not unknown).
    mode.store(1, Ordering::SeqCst);
    let grant = f.grant("bad-tool-user", axiom_worker::now());
    let (request, _, _) = f.request(&grant, "malformed", axiom_worker::now());
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();
    assert!(core.live() && core.ready());
    assert_eq!(ledger.unknown.load(Ordering::SeqCst), 0);

    for scenario in [5, 6] {
        mode.store(scenario, Ordering::SeqCst);
        let mut grant = f.grant("budget-user", axiom_worker::now());
        if scenario == 5 {
            grant.binding.limits.output_bytes = 5;
        }
        let (request, context, _) = f.request(&grant, "hello", axiom_worker::now());
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut reader = context
            .response(
                response.headers()["axiom-pool-response-nonce"]
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
        let body = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            response.into_body().collect(),
        )
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
        let frames = reader.push(&body).unwrap();
        reader.finish().unwrap();
        let kinds: Vec<_> = frames
            .iter()
            .map(|frame| {
                serde_json::from_slice::<axiom_pool_protocol::frames::Frame>(&frame.plaintext)
                    .unwrap()
                    .kind
            })
            .collect();
        assert_eq!(kinds, ["accepted", "error"]);
        assert!(core.live() && core.ready());
        assert_eq!(ledger.receipts.load(Ordering::SeqCst), 0);
        assert_eq!(ledger.unknown.load(Ordering::SeqCst), 0);
    }

    // #6: Repeated chat stop/disconnect cancels vLLM & releases Ticket immediately even with max_sequences=1.
    mode.store(4, Ordering::SeqCst);
    for i in 0..4 {
        let grant = f.grant("stop-spammer", axiom_worker::now());
        let (request, _, _) = f.request(&grant, &format!("cancel {i}"), axiom_worker::now());
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/exchange")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        engine.started.notified().await;
        drop(response);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    mode.store(0, Ordering::SeqCst);
    let grant = f.grant("stop-spammer", axiom_worker::now());
    let (request, context, binding) = f.request(&grant, "works now", axiom_worker::now());
    let digest = request.digest().unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = response.headers()["axiom-pool-response-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let mut reader = context.response(&nonce).unwrap();
    let mut verifier = FrameVerifier::new(
        grant.binding,
        &binding,
        &digest,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    for frame in reader.push(&body).unwrap() {
        verifier.push(&frame).unwrap();
    }
    reader.finish().unwrap();
    assert!(verifier.finish().unwrap().success);

    // Integrity error still quarantines and records unknown.
    mode.store(2, Ordering::SeqCst);
    let grant = f.grant("tamper-user", axiom_worker::now());
    let (request, _, _) = f.request(&grant, "integrity", axiom_worker::now());
    let response = app
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    response.into_body().collect().await.unwrap();
    assert!(!core.live() && !core.ready());
    assert_eq!(ledger.unknown.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn queued_request_survives_transient_controller_status_errors_and_honors_cancel() {
    struct QueueLedger {
        fail_poll: AtomicBool,
        cancel_poll: AtomicBool,
        polls: AtomicUsize,
    }
    #[async_trait]
    impl Admission for QueueLedger {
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
            self.polls.fetch_add(1, Ordering::SeqCst);
            if self.fail_poll.load(Ordering::SeqCst) {
                return Err(axiom_worker::admission::ControllerPollUnavailable.into());
            }
            Ok(self.cancel_poll.load(Ordering::SeqCst))
        }
    }

    let f = Fixture::new();
    let ledger = Arc::new(QueueLedger {
        fail_poll: AtomicBool::new(true),
        cancel_poll: AtomicBool::new(false),
        polls: AtomicUsize::new(0),
    });
    let engine = Arc::new(GateEngine {
        started: tokio::sync::Notify::new(),
        gate: tokio::sync::Semaphore::new(0),
    });
    let certificate = sign(
        &AdmissionCertificate {
            protocol: PROTOCOL.into(),
            worker: f.worker.clone(),
            expires_at: axiom_worker::now() + 240,
            max_sequences: 1,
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
        engine.clone(),
    )
    .unwrap();
    let app = runtime::router(core.clone());

    let ga = f.grant("acct-running", axiom_worker::now());
    let (ra, _, _) = f.request(&ga, "hold slot", axiom_worker::now());
    let running = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&ra).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    engine.started.notified().await;

    // Queued job waits >2.1s so queue_status_task fires and hits ControllerPollUnavailable, yet completes cleanly.
    let gb = f.grant("acct-queued", axiom_worker::now());
    let (rb, ctx_b, bind_b) = f.request(&gb, "queued", axiom_worker::now());
    let digest_b = rb.digest().unwrap();
    let queued = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&rb).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2300)).await;
    assert!(ledger.polls.load(Ordering::SeqCst) >= 1);
    engine.gate.add_permits(2);
    running.into_body().collect().await.unwrap();
    let nonce = queued.headers()["axiom-pool-response-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let mut reader = ctx_b.response(&nonce).unwrap();
    let mut verifier = FrameVerifier::new(
        gb.binding,
        &bind_b,
        &digest_b,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let body = queued.into_body().collect().await.unwrap().to_bytes();
    for frame in reader.push(&body).unwrap() {
        verifier.push(&frame).unwrap();
    }
    reader.finish().unwrap();
    assert!(verifier.finish().unwrap().success);
    assert!(core.live() && core.ready());

    // Now test definitive controller cancellation during queue wait emits encrypted CANCELLED error frame.
    let engine_hold = Arc::new(GateEngine {
        started: tokio::sync::Notify::new(),
        gate: tokio::sync::Semaphore::new(0),
    });
    let core_cancel = Core::fixture(
        f.worker.clone(),
        Identity::from_bytes(&[10; 32]).unwrap(),
        f.worker_key.clone(),
        ControllerSpec {
            issuer: "https://issuer.example".into(),
            issuer_key: f.issuer.verifying_key(),
            admission: ledger.clone(),
        },
        sign(
            &AdmissionCertificate {
                protocol: PROTOCOL.into(),
                worker: f.worker.clone(),
                expires_at: axiom_worker::now() + 240,
                max_sequences: 1,
                token_budget: 131072,
            },
            &f.issuer,
            "axiom-pool-admission-v1",
        )
        .unwrap(),
        engine_hold.clone(),
    )
    .unwrap();
    let app_cancel = runtime::router(core_cancel.clone());
    ledger.fail_poll.store(false, Ordering::SeqCst);
    ledger.cancel_poll.store(false, Ordering::SeqCst);

    let g1 = f.grant("acct-running-2", axiom_worker::now());
    let (r1, _, _) = f.request(&g1, "hold slot 2", axiom_worker::now());
    let running2 = app_cancel
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&r1).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    engine_hold.started.notified().await;

    ledger.cancel_poll.store(true, Ordering::SeqCst);
    let g2 = f.grant("acct-cancelled-queued", axiom_worker::now());
    let (r2, ctx_c, bind_c) = f.request(&g2, "cancel while queued", axiom_worker::now());
    let digest_c = r2.digest().unwrap();
    let queued_cancel = app_cancel
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&r2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = queued_cancel.headers()["axiom-pool-response-nonce"]
        .to_str()
        .unwrap()
        .to_owned();
    let mut reader = ctx_c.response(&nonce).unwrap();
    let mut verifier = FrameVerifier::new(
        g2.binding,
        &bind_c,
        &digest_c,
        &hex::decode(&nonce).unwrap(),
    )
    .unwrap();
    let body = queued_cancel
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let mut saw_cancelled_error = false;
    for frame in reader.push(&body).unwrap() {
        if let Ok(parsed) =
            serde_json::from_slice::<axiom_pool_protocol::frames::Frame>(&frame.plaintext)
            && parsed.kind == "error"
            && parsed.data["code"] == "CANCELLED"
        {
            saw_cancelled_error = true;
        }
        let _ = verifier.push(&frame);
    }
    reader.finish().unwrap();
    assert!(saw_cancelled_error);
    assert!(verifier.finish().is_err());
    engine_hold.gate.add_permits(1);
    running2.into_body().collect().await.unwrap();
    assert!(core_cancel.live() && core_cancel.ready());
}

#[tokio::test]
async fn verified_controller_stop_signals_media_engine_while_disconnect_alone_does_not() {
    use axiom_pool_protocol::types::Operation;

    struct CancelLedger {
        cancelled: AtomicBool,
        unknown: AtomicUsize,
        failed: AtomicUsize,
    }
    #[async_trait]
    impl Admission for CancelLedger {
        async fn claim(&self, _: &Grant, _: &str, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
        async fn finish(&self, _: &SignedDocument) -> Result<()> {
            Ok(())
        }
        async fn failed(&self, _: &Grant, state: &str) -> Result<()> {
            if state == "unknown" {
                self.unknown.fetch_add(1, Ordering::SeqCst);
            } else {
                self.failed.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        }
        async fn cancelled(&self, _: &Grant) -> Result<bool> {
            Ok(self.cancelled.load(Ordering::SeqCst))
        }
    }

    struct MediaCancelEngine {
        started: tokio::sync::Notify,
        release: tokio::sync::Semaphore,
        saw_cancel: AtomicBool,
    }
    #[async_trait]
    impl Engine for MediaCancelEngine {
        async fn preflight(
            &self,
            _: &Input,
            _: &axiom_pool_protocol::types::Limits,
        ) -> Result<u32> {
            Ok(1)
        }
        async fn run(&self, _: &Job, _: Input, _: mpsc::Sender<Event>) -> Result<Completed> {
            unreachable!()
        }
        async fn run_with_cancel(
            &self,
            _: &Job,
            _: Input,
            sender: mpsc::Sender<Event>,
            cancel: tokio_util::sync::CancellationToken,
        ) -> Result<Completed> {
            self.started.notify_one();
            tokio::select! {
                () = cancel.cancelled() => {
                    self.saw_cancel.store(true, Ordering::SeqCst);
                }
                permit = self.release.acquire() => {
                    permit?.forget();
                }
            }
            let _ = sender
                .send(Event::Image(
                    include_bytes!("fixtures/blue-256.png").to_vec(),
                    256,
                    256,
                ))
                .await;
            Ok(Completed {
                usage: Usage {
                    image_pixels: 256 * 256,
                    image_steps: 8,
                    ..Default::default()
                },
                finish_reason: "stop".into(),
            })
        }
    }

    let f = Fixture::new();
    let ledger = Arc::new(CancelLedger {
        cancelled: AtomicBool::new(false),
        unknown: AtomicUsize::new(0),
        failed: AtomicUsize::new(0),
    });
    let engine = Arc::new(MediaCancelEngine {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Semaphore::new(0),
        saw_cancel: AtomicBool::new(false),
    });
    let cert = sign(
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
        cert,
        engine.clone(),
    )
    .unwrap();
    let app = runtime::router(core.clone());

    let image_input = || Input::Image {
        prompt: "Synthetic stop fixture".into(),
        references: vec![],
        uncensored: false,
        width: 256,
        height: 256,
        steps: 8,
        seed: 1,
    };

    // 1. Disconnecting the client stream alone must NOT signal engine_cancel for media.
    let mut g1 = f.grant("disconnect-media", axiom_worker::now());
    g1.binding.operation = Operation::Image;
    let (r1, _, _) = f.request_input(&g1, image_input(), axiom_worker::now());
    let resp1 = app
        .clone()
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&r1).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    engine.started.notified().await;
    drop(resp1);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !engine.saw_cancel.load(Ordering::SeqCst),
        "dropped reader alone must never cancel a media render"
    );
    engine.release.add_permits(1);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(core.live() && core.ready());
    assert_eq!(ledger.unknown.load(Ordering::SeqCst), 0);
    assert_eq!(ledger.failed.load(Ordering::SeqCst), 1);

    // 2. Controller-authenticated cancellation DOES signal engine_cancel for media.
    ledger.cancelled.store(true, Ordering::SeqCst);
    let mut g2 = f.grant("stop-media", axiom_worker::now());
    g2.binding.operation = Operation::Image;
    let (r2, _, _) = f.request_input(&g2, image_input(), axiom_worker::now());
    let resp2 = app
        .oneshot(
            Request::post("/v1/exchange")
                .body(Body::from(serde_json::to_vec(&r2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    resp2.into_body().collect().await.unwrap();
    assert!(
        engine.saw_cancel.load(Ordering::SeqCst),
        "controller-confirmed stop must signal media engine_cancel"
    );
    assert!(core.live() && core.ready());
    assert_eq!(ledger.unknown.load(Ordering::SeqCst), 0);
}
