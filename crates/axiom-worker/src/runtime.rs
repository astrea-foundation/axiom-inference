use crate::{
    admission::Admission,
    capacity::{Capacity, MAX_QUEUE_SECONDS, Ticket},
    engine::{Completed, Engine, Event, Job},
};
use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{
    GRANT_DOMAIN, PROTOCOL, RECEIPT_DOMAIN, SignedDocument, authorization,
    crypto::{Identity, ResponseWriter, SealedRequest},
    frames::{ImageChunk, ImageManifest, Terminal, Transcript, prefix_hash, text_delta},
    sign, strict,
    types::{Binding, Envelope, Grant, Input, Operation, Payload, Receipt, Usage, WorkerIdentity},
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionCertificate {
    pub protocol: String,
    pub worker: WorkerIdentity,
    pub expires_at: u64,
    pub max_sequences: u32,
    pub token_budget: u32,
}

/// One account controller this boot accepts grants from.
pub struct ControllerSpec {
    pub issuer: String,
    pub issuer_key: ed25519_dalek::VerifyingKey,
    pub admission: Arc<dyn Admission>,
}

/// Lease, ledger and health of one controller. A grant is accepted only from
/// the controller named by its signed issuer, and is claimed and settled only
/// with that controller. An uncertain claim or settlement for one controller's
/// ledger quarantines that controller; engine failures quarantine the boot.
struct Controller {
    issuer: String,
    issuer_key: ed25519_dalek::VerifyingKey,
    admission: Arc<dyn Admission>,
    expires: AtomicU64,
    healthy: AtomicBool,
}

/// At most one primary and three additional controllers.
pub const MAX_CONTROLLERS: usize = 4;

pub struct Core {
    pub identity: WorkerIdentity,
    crypto: Identity,
    key: ed25519_dalek::SigningKey,
    /// Independent admission leases and ledgers; engine liveness is boot-wide.
    controllers: Vec<Controller>,
    engine: Arc<dyn Engine>,
    healthy: AtomicBool,
    draining: AtomicBool,
    fixture: bool,
    cache_secret: [u8; 32],
    capacity: Arc<Capacity>,
    preflights: Arc<Semaphore>,
    replay: Mutex<BTreeMap<String, u64>>,
    active: Mutex<BTreeMap<(String, String), CancellationToken>>,
    max_sequences: u32,
    token_budget: u32,
}
impl Core {
    pub fn new(
        identity: WorkerIdentity,
        crypto: Identity,
        key: ed25519_dalek::SigningKey,
        controller: ControllerSpec,
        certificate: SignedDocument,
        engine: Arc<dyn Engine>,
    ) -> Result<Arc<Self>> {
        Self::construct(
            identity,
            crypto,
            key,
            vec![controller],
            0,
            certificate,
            engine,
            false,
        )
    }
    /// A boot serving several account controllers. `certificate` is the
    /// lease issued by `controllers[initial]`; the others start unleased.
    pub fn with_controllers(
        identity: WorkerIdentity,
        crypto: Identity,
        key: ed25519_dalek::SigningKey,
        controllers: Vec<ControllerSpec>,
        initial: usize,
        certificate: SignedDocument,
        engine: Arc<dyn Engine>,
    ) -> Result<Arc<Self>> {
        Self::construct(
            identity,
            crypto,
            key,
            controllers,
            initial,
            certificate,
            engine,
            false,
        )
    }
    #[cfg(any(test, feature = "test-fixture"))]
    pub fn fixture_with_controllers(
        identity: WorkerIdentity,
        crypto: Identity,
        key: ed25519_dalek::SigningKey,
        controllers: Vec<ControllerSpec>,
        initial: usize,
        certificate: SignedDocument,
        engine: Arc<dyn Engine>,
    ) -> Result<Arc<Self>> {
        Self::construct(
            identity,
            crypto,
            key,
            controllers,
            initial,
            certificate,
            engine,
            true,
        )
    }
    #[cfg(any(test, feature = "test-fixture"))]
    pub fn fixture(
        identity: WorkerIdentity,
        crypto: Identity,
        key: ed25519_dalek::SigningKey,
        controller: ControllerSpec,
        certificate: SignedDocument,
        engine: Arc<dyn Engine>,
    ) -> Result<Arc<Self>> {
        Self::construct(
            identity,
            crypto,
            key,
            vec![controller],
            0,
            certificate,
            engine,
            true,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn construct(
        identity: WorkerIdentity,
        crypto: Identity,
        key: ed25519_dalek::SigningKey,
        controllers: Vec<ControllerSpec>,
        initial: usize,
        certificate: SignedDocument,
        engine: Arc<dyn Engine>,
        fixture: bool,
    ) -> Result<Arc<Self>> {
        identity.validate(fixture)?;
        ensure!(
            identity.encryption_key == crypto.public_key
                && identity.identity_key == hex::encode(key.verifying_key().as_bytes()),
            "boot keys do not match identity"
        );
        ensure!(
            (1..=MAX_CONTROLLERS).contains(&controllers.len()) && initial < controllers.len(),
            "invalid controller set"
        );
        let mut issuers = std::collections::BTreeSet::new();
        for controller in &controllers {
            ensure!(
                !controller.issuer.is_empty() && issuers.insert(controller.issuer.clone()),
                "controller issuers must be distinct"
            );
        }
        let cert: AdmissionCertificate = axiom_pool_protocol::verify(
            &certificate,
            &controllers[initial].issuer_key,
            "axiom-pool-admission-v1",
        )?;
        validate_certificate(&cert, &identity)?;
        let controllers = controllers
            .into_iter()
            .enumerate()
            .map(|(index, spec)| Controller {
                issuer: spec.issuer,
                issuer_key: spec.issuer_key,
                admission: spec.admission,
                expires: AtomicU64::new(if index == initial { cert.expires_at } else { 0 }),
                healthy: AtomicBool::new(true),
            })
            .collect();
        Ok(Arc::new(Self {
            identity,
            crypto,
            key,
            controllers,
            engine,
            healthy: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            fixture,
            cache_secret: rand::random(),
            capacity: Capacity::new(cert.max_sequences, cert.token_budget),
            preflights: Arc::new(Semaphore::new(4)),
            replay: Mutex::new(BTreeMap::new()),
            active: Mutex::new(BTreeMap::new()),
            max_sequences: cert.max_sequences,
            token_budget: cert.token_budget,
        }))
    }
    /// Renew the primary controller's lease.
    pub fn renew(&self, certificate: &SignedDocument) -> Result<()> {
        self.renew_controller(0, certificate)
    }
    pub fn renew_controller(&self, index: usize, certificate: &SignedDocument) -> Result<()> {
        let controller = self
            .controllers
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("unknown controller"))?;
        ensure!(
            self.accepting_for(index),
            "quarantined worker cannot be renewed"
        );
        let cert: AdmissionCertificate = axiom_pool_protocol::verify(
            certificate,
            &controller.issuer_key,
            "axiom-pool-admission-v1",
        )?;
        validate_certificate(&cert, &self.identity)?;
        ensure!(
            cert.max_sequences == self.max_sequences && cert.token_budget == self.token_budget,
            "capacity change requires a drained boot"
        );
        // Renewal cannot silently change capacity while permits are in use.
        // Independently verified concurrent clients can renew the same boot.
        // A shorter lease must never truncate an already accepted longer one.
        controller
            .expires
            .fetch_max(cert.expires_at, Ordering::AcqRel);
        Ok(())
    }
    pub fn controller_count(&self) -> usize {
        self.controllers.len()
    }
    /// Engine health only. Controller availability, lease expiry and durable
    /// ledger quarantine close admission without killing healthy engines.
    pub fn live(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }
    /// Whether this specific controller is unquarantined and its local receipt
    /// outbox can accept work. Lease expiry alone is readiness, not quarantine.
    pub fn accepting_for(&self, index: usize) -> bool {
        self.healthy.load(Ordering::Acquire)
            && self
                .controllers
                .get(index)
                .is_some_and(|c| c.healthy.load(Ordering::Acquire) && c.admission.accepting())
    }
    /// At least one configured controller is unquarantined and its local
    /// receipt outbox can still accept new claims.
    pub fn accepting(&self) -> bool {
        (0..self.controllers.len()).any(|index| self.accepting_for(index))
    }
    /// Ready to accept grants from at least one controller.
    pub fn ready(&self) -> bool {
        (0..self.controllers.len()).any(|index| self.ready_for(index))
    }
    pub fn ready_for(&self, index: usize) -> bool {
        !self.draining.load(Ordering::Acquire)
            && self.accepting_for(index)
            && self.authorized_for(index)
    }
    fn authorized_for(&self, index: usize) -> bool {
        self.healthy.load(Ordering::Acquire)
            && self.controllers.get(index).is_some_and(|c| {
                c.healthy.load(Ordering::Acquire)
                    && c.expires.load(Ordering::Acquire) > crate::now()
            })
    }
    /// The primary controller's lease expiry.
    pub fn admission_expires_at(&self) -> u64 {
        self.controller_expires_at(0)
    }
    pub fn controller_expires_at(&self, index: usize) -> u64 {
        self.controllers
            .get(index)
            .map_or(0, |c| c.expires.load(Ordering::Acquire))
    }
    /// Close new dispatch while existing work finishes under its original lease.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::Release);
    }
    /// Stop the whole boot: every controller's grants are refused.
    pub fn quarantine(&self) {
        self.healthy.store(false, Ordering::Release);
    }
    /// Stop accepting grants from one controller after an uncertain claim or
    /// settlement on its ledger. Other controllers are unaffected.
    pub fn quarantine_controller(&self, index: usize) {
        if let Some(controller) = self.controllers.get(index) {
            controller.healthy.store(false, Ordering::Release);
        }
    }
    /// The configured controller whose key signed this grant and whose
    /// origin it names. Controllers may share a key; the signed issuer
    /// origin selects exactly one.
    fn verify_grant(&self, doc: &SignedDocument) -> Result<(usize, Grant)> {
        for (index, controller) in self.controllers.iter().enumerate() {
            let Ok(grant) =
                axiom_pool_protocol::verify::<Grant>(doc, &controller.issuer_key, GRANT_DOMAIN)
            else {
                continue;
            };
            if grant.issuer != controller.issuer {
                continue;
            }
            grant.validate(
                &controller.issuer,
                &self.identity,
                crate::now(),
                self.fixture,
            )?;
            return Ok((index, grant));
        }
        anyhow::bail!("grant issuer is not a configured controller")
    }
    fn cache_salt(&self, binding: &Binding) -> Result<String> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.cache_secret)?;
        mac.update(&serde_json::to_vec(&(
            &binding.account,
            &binding.client_jkt,
            &binding.worker.model_manifest,
            &binding.worker.boot_id,
        ))?);
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
    async fn prepare(self: &Arc<Self>, request: SealedInput) -> Result<Prepared> {
        ensure!(self.ready(), "worker unavailable");
        let (raw, reply, wire_hash) = match &request {
            SealedInput::Json(sealed) => {
                let (raw, reply) = self.crypto.open(sealed)?;
                let wire_hash = sealed.digest()?;
                (raw, reply, wire_hash)
            }
            SealedInput::Binary(bytes) => self.crypto.open_binary(bytes)?,
        };
        let envelope: Envelope = strict::decode(&raw)?;
        ensure!(
            envelope.protocol == PROTOCOL && envelope.grant.len() <= 180 * 1024,
            "invalid envelope"
        );
        let doc: SignedDocument = strict::decode(envelope.grant.as_bytes())?;
        let (controller, grant) = self.verify_grant(&doc)?;
        ensure!(self.ready_for(controller), "worker unavailable");
        ensure!(
            raw.len() as u64 <= grant.binding.limits.input_bytes,
            "request budget"
        );
        let payload: Payload = strict::decode(envelope.payload.as_bytes())?;
        let binding: Binding = strict::decode(payload.binding.as_bytes())?;
        ensure!(binding == grant.binding, "grant/payload mismatch");
        payload.input.validate(&binding)?;
        let proof = authorization::verify(
            &envelope.proof,
            &binding.client_jkt,
            &envelope.grant,
            &format!("{}/v1/exchange", self.identity.logical_origin),
            &self.identity.encryption_key,
            &envelope.payload,
            crate::now(),
        )?;
        let mut replay = self.replay.lock().await;
        // Expired grants fail validation before this point. Keep only live
        // grants locally; the durable claim ledger remains the replay authority.
        replay.retain(|_, expires| *expires > crate::now());
        ensure!(
            replay.len() < 4096 && !replay.contains_key(&binding.grant_jti),
            "grant replay/boot capacity"
        );
        replay.insert(binding.grant_jti.clone(), grant.expires_at);
        drop(replay);
        let engine_id = axiom_pool_protocol::random_id();
        // Tokenization is bounded separately; it cannot enqueue generation.
        let preflight = self.preflights.acquire().await?;
        let token_result = tokio::time::timeout(
            Duration::from_secs(30),
            self.engine.preflight(&payload.input, &binding.limits),
        )
        .await?;
        drop(preflight);
        if let Err(error) = token_result {
            if binding.operation == Operation::Chat
                && error.is::<crate::engine::ContextBudgetExceeded>()
            {
                let job = Job {
                    engine_id,
                    binding: binding.clone(),
                    cache_salt: self.cache_salt(&binding)?,
                };
                return Ok(Prepared {
                    controller,
                    grant,
                    exact_binding: payload.binding,
                    input: payload.input,
                    reply,
                    wire_hash,
                    job,
                    cancellation: CancellationToken::new(),
                    ticket: None,
                    proof_jti: proof.jti,
                    preflight_rejection: Some("CONTEXT_LENGTH_EXCEEDED"),
                });
            }
            return Err(error);
        }
        let token_cost = token_result?;
        ensure!(
            token_cost > 0 && u64::from(token_cost) <= binding.limits.context_tokens,
            "invalid engine reservation"
        );
        let ticket = self
            .capacity
            .enter(&binding.account, token_cost, binding.operation);
        let cancellation = CancellationToken::new();
        let active_key = (binding.account.clone(), binding.attempt_id.clone());
        let mut active = self.active.lock().await;
        ensure!(!active.contains_key(&active_key), "attempt active");
        active.insert(active_key, cancellation.clone());
        drop(active);
        let job = Job {
            engine_id,
            binding: binding.clone(),
            cache_salt: self.cache_salt(&binding)?,
        };
        Ok(Prepared {
            controller,
            grant,
            exact_binding: payload.binding,
            input: payload.input,
            reply,
            wire_hash,
            job,
            cancellation,
            ticket,
            proof_jti: proof.jti,
            preflight_rejection: None,
        })
    }
    async fn execute(
        self: Arc<Self>,
        mut run: Prepared,
        sink: mpsc::Sender<std::result::Result<Bytes, Infallible>>,
    ) -> Result<()> {
        let mut transcript = Transcript::new(&run.exact_binding, &run.wire_hash);
        let mut prefix = prefix_hash(&run.wire_hash, &run.reply.nonce)?;
        async fn send(
            reply: &mut ResponseWriter,
            transcript: &mut Transcript,
            prefix: &mut Sha256,
            sink: &mpsc::Sender<std::result::Result<Bytes, Infallible>>,
            kind: &str,
            data: Value,
        ) -> Result<bool> {
            let raw = transcript.frame(kind, data)?;
            let wire = reply.frame(&raw)?;
            if kind != "terminal" {
                prefix.update(&wire);
            }
            Ok(matches!(
                tokio::time::timeout(Duration::from_secs(30), sink.send(Ok(Bytes::from(wire))))
                    .await,
                Ok(Ok(()))
            ))
        }
        if let Some(code) = run.preflight_rejection {
            let _ = send(
                &mut run.reply,
                &mut transcript,
                &mut prefix,
                &sink,
                "rejected",
                json!({"code": code, "retry_after_secs": 0}),
            )
            .await;
            return Ok(());
        }
        let index = run.controller;
        let admission = self.controllers[index].admission.clone();
        let active_key = (
            run.grant.binding.account.clone(),
            run.grant.binding.attempt_id.clone(),
        );
        async fn wait_queue_status(
            task: Option<&mut tokio::task::JoinHandle<Result<()>>>,
        ) -> Result<()> {
            match task {
                Some(handle) => match handle.await {
                    Ok(result) => result,
                    Err(error) => Err(error.into()),
                },
                None => std::future::pending().await,
            }
        }
        let mut queue_status_task: Option<tokio::task::JoinHandle<Result<()>>> = None;
        let acquired: Result<()> = async {
            let Some(ticket) = run.ticket.as_mut() else {
                anyhow::bail!("WORKER_BUSY");
            };
            let owner = ticket.owner();
            let queue_deadline = tokio::time::sleep(Duration::from_secs(MAX_QUEUE_SECONDS.min(
                run.grant.binding.limits.deadline.saturating_sub(crate::now()).saturating_sub(5))));
            tokio::pin!(queue_deadline);
            let mut heartbeat = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(2),
                Duration::from_secs(2),
            );
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            send(&mut run.reply,&mut transcript,&mut prefix,&sink,"accepted",json!({"provisional":true})).await?;
            loop {
                // Register before inspecting capacity so a release cannot be missed.
                let notified = owner.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                ensure!(self.ready_for(index) && admission.accepting()
                    && crate::now() < run.grant.binding.limits.deadline, "worker unavailable");
                if ticket.try_start() { break; }
                if queue_status_task.is_none() {
                    let poll_admission = admission.clone();
                    let poll_grant = run.grant.clone();
                    queue_status_task = Some(tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        loop {
                            match tokio::time::timeout(
                                Duration::from_secs(5),
                                poll_admission.cancelled(&poll_grant),
                            )
                            .await
                            {
                                Ok(Ok(true)) => return Ok::<(), anyhow::Error>(()),
                                Ok(Ok(false)) | Err(_) => {}
                                Ok(Err(error))
                                    if error.is::<crate::admission::ControllerPollUnavailable>() => {}
                                Ok(Err(error)) => return Err(error),
                            }
                            ensure!(
                                crate::now() < poll_grant.binding.limits.deadline,
                                "status polling expired"
                            );
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }));
                }
                tokio::select! {
                    biased;
                    _=sink.closed()=>anyhow::bail!("subscriber closed"),
                    _=run.cancellation.cancelled()=>anyhow::bail!("cancelled"),
                    _=&mut queue_deadline=>anyhow::bail!("QUEUE_TIMEOUT"),
                    status=wait_queue_status(queue_status_task.as_mut())=> {
                        queue_status_task = None;
                        match status {
                            Ok(()) => anyhow::bail!("CANCELLED"),
                            Err(_) => {
                                self.quarantine_controller(index);
                                anyhow::bail!("worker unavailable");
                            }
                        }
                    }
                    _=notified=>{},
                    _=heartbeat.tick()=> {
                        send(&mut run.reply,&mut transcript,&mut prefix,&sink,"heartbeat",json!({"provisional":true})).await?;
                    }
                }
            }
            ensure!(!sink.is_closed() && !run.cancellation.is_cancelled(), "cancelled");
            // Queued requests are never claimed or billed. Claim only after
            // all resources are owned, immediately before engine dispatch.
            if let Err(error) = admission.claim(&run.grant, &run.proof_jti, &run.wire_hash, &run.job.engine_id).await {
                if !error.is::<crate::admission::ClaimRefused>() {
                    self.quarantine_controller(index);
                }
                return Err(error);
            }
            Ok(())
        }.await;
        if let Some(task) = queue_status_task {
            task.abort();
            let _ = task.await;
        }
        if let Err(error) = acquired {
            let code = error.to_string();
            if matches!(code.as_str(), "WORKER_BUSY" | "QUEUE_TIMEOUT") {
                let _ = send(
                    &mut run.reply,
                    &mut transcript,
                    &mut prefix,
                    &sink,
                    "rejected",
                    json!({"code":code,"retry_after_secs":2}),
                )
                .await;
            } else if !sink.is_closed() {
                let err_code = if matches!(code.as_str(), "CANCELLED" | "cancelled") {
                    "CANCELLED"
                } else {
                    "WORKER_EXECUTION_INCOMPLETE"
                };
                let _ = send(
                    &mut run.reply,
                    &mut transcript,
                    &mut prefix,
                    &sink,
                    "error",
                    json!({"code": err_code}),
                )
                .await;
            }
            self.active.lock().await.remove(&active_key);
            return Ok(());
        }
        let (events, mut receiver) = mpsc::channel(16);
        let engine = self.engine.clone();
        let job = run.job.clone();
        let input = run.input.clone();
        let chat_job = run.grant.binding.operation == Operation::Chat;
        let engine_cancel = CancellationToken::new();
        let task_cancel = engine_cancel.clone();
        let mut task = tokio::spawn(async move {
            engine
                .run_with_cancel(&job, input, events, task_cancel)
                .await
        });
        let deadline = tokio::time::sleep(Duration::from_secs(
            run.grant
                .binding
                .limits
                .deadline
                .saturating_sub(crate::now()),
        ));
        tokio::pin!(deadline);
        let image_job = run.grant.binding.operation == Operation::Image;
        let video_job = run.grant.binding.operation == Operation::Video;
        let mut completed_image_steps = 0;
        let mut media_sent = false;
        let mut poll = tokio::time::interval(Duration::from_secs(if image_job { 1 } else { 2 }));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let poll_admission = admission.clone();
        let poll_grant = run.grant.clone();
        // Network waits must never hold up encrypted events, deadlines or local
        // lease checks. Retry only observational transport failures. A definitive
        // denial/expired authorization still fails closed.
        let mut status_task = tokio::spawn(async move {
            loop {
                match tokio::time::timeout(
                    Duration::from_secs(5),
                    poll_admission.cancelled(&poll_grant),
                )
                .await
                {
                    Ok(Ok(true)) => return Ok::<(), anyhow::Error>(()),
                    Ok(Ok(false)) | Err(_) => {}
                    Ok(Err(error)) if error.is::<crate::admission::ControllerPollUnavailable>() => {
                    }
                    Ok(Err(error)) => return Err(error),
                }
                ensure!(
                    crate::now() < poll_grant.binding.limits.deadline,
                    "status polling expired"
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        let mut status_active = true;
        let mut heartbeat = tokio::time::Instant::now();
        let mut engine_done = false;
        let mut engine_joined = false;
        let mut detached = false;
        let mut authorization_lost = false;
        let mut chat_cancelled = false;
        let mut chat_request_error = false;
        let detach_now = |detached: &mut bool| {
            *detached = true;
            if chat_job {
                engine_cancel.cancel();
            }
        };
        let result:Result<Completed>=async {
            let mut output_bytes=0usize;
            let mut ended=false;
            let result=loop {
                tokio::select! {
                    biased;
                    _=sink.closed(),if !detached=>{detach_now(&mut detached);},
                    _=run.cancellation.cancelled(),if !detached=>{detach_now(&mut detached);},
                    _=&mut deadline=>{
                        if chat_job {
                            chat_request_error = true;
                            engine_cancel.cancel();
                        }
                        anyhow::bail!("deadline");
                    },
                    status=&mut status_task,if status_active=> {
                        status_active=false;
                        if !matches!(status, Ok(Ok(()))) {
                            self.quarantine_controller(index);
                            authorization_lost=true;
                        } else if image_job || video_job {
                            // The controller authenticated cancellation/revocation
                            // for this attempt. A closed stream alone never triggers it.
                            engine_cancel.cancel();
                        }
                        detach_now(&mut detached);
                    },
                    _=poll.tick()=> {
                        if !self.authorized_for(index) {
                            authorization_lost=true;
                            detach_now(&mut detached);
                        }
                        if !detached && image_job && !media_sent {
                            // Provisional step usage is already understood by older
                            // clients; only the signed terminal is final metering.
                            let usage = Usage { image_steps:completed_image_steps, ..Default::default() };
                            if !send(&mut run.reply,&mut transcript,&mut prefix,&sink,"usage",serde_json::to_value(usage)?).await? {
                                detach_now(&mut detached);
                            }
                            heartbeat=tokio::time::Instant::now();
                        } else if !detached && heartbeat.elapsed()>=Duration::from_secs(15){
                            if !send(&mut run.reply,&mut transcript,&mut prefix,&sink,"heartbeat",json!({"provisional":true})).await? {
                                detach_now(&mut detached);
                            }
                            heartbeat=tokio::time::Instant::now();
                        }
                    },
                    event=receiver.recv(),if !ended=> {
                        if let Some(event)=event {
                            if !self.authorized_for(index) {
                                authorization_lost=true;
                                detach_now(&mut detached);
                            }
                            match event {
                                Event::ImageProgress(steps)=> {
                                    ensure!(image_job && !media_sent && steps >= completed_image_steps
                                        && steps <= run.grant.binding.limits.image_steps,"invalid image progress");
                                    completed_image_steps=steps;
                                },
                                Event::VideoProgress(step)=> {
                                    let expected_steps = run
                                        .grant
                                        .binding
                                        .limits
                                        .video
                                        .map(|spec| spec.preset.steps())
                                        .unwrap_or(axiom_pool_protocol::video::STEPS);
                                    ensure!(video_job && !media_sent && step <= expected_steps, "invalid video progress");
                                    if !detached && !send(&mut run.reply,&mut transcript,&mut prefix,&sink,"video_progress",
                                        json!({"step":step,"steps":expected_steps,"provisional":true})).await?
                                    {
                                        detach_now(&mut detached);
                                    }
                                }
                                Event::ToolCall(call)=> {
                                    let value=serde_json::to_value(call)?;
                                    output_bytes+=serde_json::to_vec(&value)?.len();
                                    if output_bytes > run.grant.binding.limits.output_bytes as usize {
                                        if chat_job {
                                            chat_request_error = true;
                                            engine_cancel.cancel();
                                        }
                                        anyhow::bail!("output budget");
                                    }
                                    if !detached && !send(&mut run.reply,&mut transcript,&mut prefix,&sink,"tool_call",value).await? {
                                        detach_now(&mut detached);
                                    }
                                },
                                Event::Text(text)=> {
                                    // Handled below through a typed conversion to avoid any
                                    // destination lookup based on engine response contents.
                                    output_bytes+=text.len();
                                    if output_bytes > run.grant.binding.limits.output_bytes as usize {
                                        if chat_job {
                                            chat_request_error = true;
                                            engine_cancel.cancel();
                                        }
                                        anyhow::bail!("output budget");
                                    }
                                    if !detached && !send(&mut run.reply,&mut transcript,&mut prefix,&sink,"text_delta",text_delta(&text)).await? {
                                        detach_now(&mut detached);
                                    }
                                },
                                Event::Reasoning(text)=> {
                                    output_bytes+=text.len();
                                    if output_bytes > run.grant.binding.limits.output_bytes as usize {
                                        if chat_job {
                                            chat_request_error = true;
                                            engine_cancel.cancel();
                                        }
                                        anyhow::bail!("output budget");
                                    }
                                    if !detached && !send(&mut run.reply,&mut transcript,&mut prefix,&sink,"reasoning_delta",text_delta(&text)).await? {
                                        detach_now(&mut detached);
                                    }
                                },
                                media @ (Event::Image(..) | Event::Video(_)) => {
                                    ensure!(!media_sent, "duplicate media output");
                                    media_sent=true;
                                    let id=axiom_pool_protocol::random_id();
                                    let chunk_size = axiom_pool_protocol::video::CHUNK_BYTES;
                                    let (bytes, manifest, manifest_kind, chunk_kind) = match media {
                                        Event::Image(bytes,width,height) if image_job => {
                                            let usage=Usage{image_steps:run.grant.binding.limits.image_steps,..Default::default()};
                                            if !detached && !send(&mut run.reply,&mut transcript,&mut prefix,&sink,"usage",serde_json::to_value(usage)?).await? {
                                                detach_now(&mut detached);
                                            }
                                            let manifest=ImageManifest{artifact_id:id.clone(),media_type:"image/png".into(),bytes:bytes.len(),width,height,chunks:bytes.len().div_ceil(chunk_size) as u64,sha256:axiom_pool_protocol::sha256(&bytes)};
                                            (bytes,serde_json::to_value(manifest)?,"image_manifest","image_chunk")
                                        }
                                        Event::Video(bytes) if video_job => {
                                            let spec=run.grant.binding.limits.video.context("missing video grant")?;
                                            let manifest=axiom_pool_protocol::frames::VideoManifest{artifact_id:id.clone(),media_type:"video/mp4".into(),bytes:bytes.len(),
                                                width:spec.width,height:spec.height,frames:spec.frames,fps:spec.fps,
                                                chunks:bytes.len().div_ceil(chunk_size) as u64,sha256:axiom_pool_protocol::sha256(&bytes)};
                                            (bytes,serde_json::to_value(manifest)?,"video_manifest","video_chunk")
                                        }
                                        _=>anyhow::bail!("unexpected engine output")
                                    };
                                    if !detached && !send(&mut run.reply,&mut transcript,&mut prefix,&sink,manifest_kind,manifest).await? {
                                        detach_now(&mut detached);
                                    }
                                    use base64::{Engine as _,engine::general_purpose::STANDARD};
                                    for (index,chunk) in bytes.chunks(chunk_size).enumerate() {
                                        if detached { break; }
                                        let chunk=ImageChunk{artifact_id:id.clone(),index:index as u64,bytes_base64:STANDARD.encode(chunk)};
                                        if !detached && !send(&mut run.reply,&mut transcript,&mut prefix,&sink,chunk_kind,serde_json::to_value(chunk)?).await? {
                                            detach_now(&mut detached);
                                        }
                                    }
                                }
                            }
                        } else { ended=true; }
                    },
                    result=&mut task,if ended=> {
                        engine_joined=true;
                        let result=result?;
                        match &result {
                            Ok(_) => {}
                            Err(err) if err.is::<crate::engine::DrainedRenderError>() => {
                                engine_done=true;
                            }
                            Err(err) if chat_job && err.is::<crate::engine::ChatCancelled>() => {
                                chat_cancelled=true;
                            }
                            Err(err)
                                if chat_job
                                    && (err.is::<crate::engine::EngineRequestError>()
                                        || err.is::<crate::engine::ContextBudgetExceeded>()) =>
                            {
                                chat_request_error=true;
                            }
                            Err(_) => {}
                        }
                        let result=result?;
                        engine_done=true;
                        break result;
                    },
                }
            };
            ensure!(!authorization_lost && self.authorized_for(index) && crate::now()<run.grant.binding.limits.deadline,"completion expired");
            run.grant.charge(&result.usage)?;
            Ok(result)
        }.await;
        // A valid chat delta can exceed the encoded frame budget after JSON
        // escaping. Drain it like an output limit. A closed sink instead takes
        // the detached path, and integrity failures still quarantine the lane.
        if chat_job
            && result
                .as_ref()
                .is_err_and(|e| e.is::<axiom_pool_protocol::frames::FrameLimit>())
        {
            chat_request_error = true;
            engine_cancel.cancel();
        }
        drop(receiver);
        if status_active {
            status_task.abort();
            let _ = status_task.await;
        }
        if chat_job && !engine_joined && (chat_request_error || detached) {
            engine_cancel.cancel();
            match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
                Ok(Ok(Ok(_))) => {
                    engine_joined = true;
                }
                Ok(Ok(Err(err))) => {
                    engine_joined = true;
                    if err.is::<crate::engine::ChatCancelled>() {
                        chat_cancelled = true;
                    } else if err.is::<crate::engine::EngineRequestError>()
                        || err.is::<crate::engine::ContextBudgetExceeded>()
                    {
                        chat_request_error = true;
                    } else {
                        chat_cancelled = false;
                        chat_request_error = false;
                    }
                }
                Ok(Err(_)) => {
                    engine_joined = true;
                    chat_cancelled = false;
                    chat_request_error = false;
                }
                Err(_) => {
                    task.abort();
                    let _ = (&mut task).await;
                    engine_joined = true;
                    chat_cancelled = false;
                    chat_request_error = false;
                }
            }
        }
        if chat_job
            && engine_joined
            && !engine_done
            && (chat_cancelled || chat_request_error)
            && self.engine.verify_chat_healthy().await.unwrap_or(false)
        {
            engine_done = true;
        }
        let active_key = (
            run.grant.binding.account.clone(),
            run.grant.binding.attempt_id.clone(),
        );
        if (detached || sink.is_closed())
            && !authorization_lost
            && engine_done
            && (result.is_ok() || chat_cancelled)
        {
            // Keep the original resources/namespace until the engine has
            // actually joined. A dropped customer cannot free GPU capacity
            // early or make another customer's healthy work restart.
            if admission.failed(&run.grant, "failed").await.is_err() {
                self.quarantine_controller(index);
            }
            self.active.lock().await.remove(&active_key);
            return Ok(());
        }
        let mut accounting_failed = false;
        let result = match result {
            Ok(completed) => {
                let receipt = Receipt {
                    protocol: PROTOCOL.into(),
                    binding_sha256: transcript.binding_hash.clone(),
                    request_wire_sha256: run.wire_hash.clone(),
                    response_prefix_sha256: hex::encode(prefix.clone().finalize()),
                    binding: run.grant.binding.clone(),
                    status: "succeeded".into(),
                    usage: completed.usage.clone(),
                    price_version: run.grant.price_version.clone(),
                    charge_microusd: run.grant.charge(&completed.usage)?,
                };
                match sign(&receipt, &self.key, RECEIPT_DOMAIN) {
                    Ok(signed) => match admission.finish(&signed).await {
                        Ok(()) => Ok((completed, signed)),
                        Err(error) => {
                            accounting_failed = true;
                            Err(error)
                        }
                    },
                    Err(error) => {
                        accounting_failed = true;
                        Err(error)
                    }
                }
            }
            Err(error) => Err(error),
        };
        match result {
            Ok((completed, signed)) => {
                let terminal = Terminal {
                    success: true,
                    transcript_sha256: transcript.digest(),
                    frame_count: transcript.count(),
                    finish_reason: completed.finish_reason,
                    usage: completed.usage,
                    receipt: signed,
                };
                let _ = send(
                    &mut run.reply,
                    &mut transcript,
                    &mut prefix,
                    &sink,
                    "terminal",
                    serde_json::to_value(terminal)?,
                )
                .await;
            }
            Err(_) => {
                if !engine_joined {
                    task.abort();
                    let _ = task.await;
                }
                if !engine_done {
                    if self.engine.isolated_media() {
                        self.capacity.close_lane(run.grant.binding.operation);
                    } else {
                        self.quarantine();
                    }
                } else if accounting_failed {
                    self.quarantine_controller(index);
                }
                let _ = admission
                    .failed(
                        &run.grant,
                        if engine_done && !accounting_failed {
                            "failed"
                        } else {
                            "unknown"
                        },
                    )
                    .await;
                let _ = send(
                    &mut run.reply,
                    &mut transcript,
                    &mut prefix,
                    &sink,
                    "error",
                    json!({"code":"WORKER_EXECUTION_INCOMPLETE"}),
                )
                .await;
            }
        }
        self.active.lock().await.remove(&active_key);
        Ok(())
    }
}
pub(crate) fn validate_certificate(
    cert: &AdmissionCertificate,
    identity: &WorkerIdentity,
) -> Result<()> {
    let now = crate::now();
    ensure!(
        cert.protocol == PROTOCOL
            && &cert.worker == identity
            && cert.expires_at > now
            && cert.expires_at <= now + 240
            && (1..=32).contains(&cert.max_sequences)
            && (1..=1_048_576).contains(&cert.token_budget),
        "invalid worker admission"
    );
    Ok(())
}
struct Prepared {
    controller: usize,
    grant: Grant,
    exact_binding: String,
    input: Input,
    reply: ResponseWriter,
    wire_hash: String,
    job: Job,
    cancellation: CancellationToken,
    ticket: Option<Ticket>,
    proof_jti: String,
    preflight_rejection: Option<&'static str>,
}
enum SealedInput {
    Json(SealedRequest),
    Binary(Bytes),
}
pub fn router(core: Arc<Core>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/exchange", post(exchange))
        .layer(DefaultBodyLimit::max(axiom_pool_protocol::MAX_REQUEST * 2))
        .layer(tower::limit::ConcurrencyLimitLayer::new(64))
        .with_state(core)
}
async fn health(State(core): State<Arc<Core>>) -> StatusCode {
    if core.ready_for(0) && core.live() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
async fn exchange(
    State(core): State<Arc<Core>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let is_binary = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|ct| {
            ct.trim()
                .eq_ignore_ascii_case(axiom_pool_protocol::crypto::BINARY_EXCHANGE_CONTENT_TYPE)
        });
    let request = if is_binary {
        if axiom_pool_protocol::crypto::validate_binary_frame(&body).is_err() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        SealedInput::Binary(body)
    } else {
        match strict::decode::<SealedRequest>(&body) {
            Ok(v) => SealedInput::Json(v),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    let run = match core.prepare(request).await {
        Ok(v) => v,
        Err(_) => return (StatusCode::FORBIDDEN, "pool request rejected").into_response(),
    };
    let nonce = hex::encode(run.reply.nonce);
    let (sender, receiver) = mpsc::channel(16);
    tokio::spawn(async move {
        let _ = core.execute(run, sender).await;
    });
    let stream = tokio_stream::wrappers::ReceiverStream::new(receiver);
    let mut response = Body::from_stream(stream).into_response();
    response.headers_mut().insert(
        "axiom-pool-response-nonce",
        HeaderValue::from_str(&nonce).expect("hex nonce"),
    );
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
