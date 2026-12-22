use crate::{
    admission::{Admission, AttemptEnd, AttemptRefused, ControllerUnavailable, watch_attempt},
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
        Arc, Mutex as StdMutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, Notify, Semaphore, mpsc},
    task::JoinSet,
    time::Instant,
};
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

/// Whether a controller's grants may be accepted.
#[derive(Clone, Copy)]
enum Standing {
    Open,
    /// The controller denied this worker. Its lease is gone and its work stops.
    /// Only a new registration, with fresh attestation, can reopen it.
    Suspended(Instant),
    /// The local accounting for this controller failed. Only a new boot helps.
    Quarantined,
}

struct Lease {
    expires: u64,
    standing: Standing,
    /// Counts closures. Work and registrations from before a closure stay void.
    epoch: u64,
}
impl Lease {
    fn open(&self) -> bool {
        matches!(self.standing, Standing::Open)
    }
    fn close(&mut self, standing: Standing) {
        self.standing = standing;
        self.expires = 0;
        self.epoch += 1;
    }
}

/// Lease and ledger of one controller. A grant is accepted only from the
/// controller named by its signed issuer, and is claimed and settled only with
/// that controller. A controller that denies this worker is suspended alone;
/// engine failures quarantine the boot.
struct Controller {
    issuer: String,
    issuer_key: ed25519_dalek::VerifyingKey,
    admission: Arc<dyn Admission>,
    lease: StdMutex<Lease>,
    suspended: Notify,
}
impl Controller {
    fn lease(&self) -> MutexGuard<'_, Lease> {
        // Every update is a set of plain stores, so a poisoned lock is intact.
        self.lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// How long a boot with no usable controller stays live while it registers
/// again. Afterwards the guest restarts it, as it would a failed engine.
const RECOVERY_WINDOW: Duration = Duration::from_secs(10 * 60);
/// How long a media engine may take to confirm that a job ended after its
/// deadline. A cancelled render stops at its next step and then cleans up. The
/// controller also waits this long before it gives the attempt's slot away.
const MEDIA_STOP_WAIT: Duration = Duration::from_secs(60);
/// Pauses between repeated reports of an attempt that ended without a bill.
/// The controller releases the attempt by itself soon after its deadline.
const REPORT_RETRIES: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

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
                lease: StdMutex::new(Lease {
                    expires: if index == initial { cert.expires_at } else { 0 },
                    standing: Standing::Open,
                    epoch: 0,
                }),
                suspended: Notify::new(),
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
    /// Extend an open lease. This never reopens a closed controller.
    pub fn renew_controller(&self, index: usize, certificate: &SignedDocument) -> Result<()> {
        self.extend_lease(index, certificate, None)
    }
    /// Apply the lease of a registration that this worker started itself while
    /// the controller was at `epoch`. The registration proved this exact boot
    /// again, so it also reopens a controller suspended at that epoch.
    pub fn register_controller(
        &self,
        index: usize,
        certificate: &SignedDocument,
        epoch: u64,
    ) -> Result<()> {
        self.extend_lease(index, certificate, Some(epoch))
    }
    fn extend_lease(
        &self,
        index: usize,
        certificate: &SignedDocument,
        registered: Option<u64>,
    ) -> Result<()> {
        let controller = self
            .controllers
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("unknown controller"))?;
        ensure!(
            self.live() && controller.admission.accepting(),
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
        let mut lease = controller.lease();
        ensure!(
            match lease.standing {
                Standing::Open => true,
                Standing::Suspended(_) => registered == Some(lease.epoch),
                Standing::Quarantined => false,
            },
            "quarantined worker cannot be renewed"
        );
        lease.standing = Standing::Open;
        lease.expires = lease.expires.max(cert.expires_at);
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
    /// Whether this specific controller is open and its local receipt outbox
    /// can accept work. Lease expiry alone is readiness, not a closure.
    pub fn accepting_for(&self, index: usize) -> bool {
        self.live()
            && self
                .controllers
                .get(index)
                .is_some_and(|c| c.lease().open() && c.admission.accepting())
    }
    /// Whether a registration could give this controller a usable lease.
    pub fn registrable(&self, index: usize) -> bool {
        self.live()
            && self.controllers.get(index).is_some_and(|c| {
                !matches!(c.lease().standing, Standing::Quarantined) && c.admission.accepting()
            })
    }
    /// Whether this boot can still serve, now or after registering again. A
    /// boot that cannot win back any controller stops being worth keeping.
    pub fn serviceable(&self) -> bool {
        self.live()
            && self.controllers.iter().any(|c| {
                let standing = c.lease().standing;
                c.admission.accepting()
                    && match standing {
                        Standing::Open => true,
                        Standing::Suspended(since) => since.elapsed() < RECOVERY_WINDOW,
                        Standing::Quarantined => false,
                    }
            })
    }
    /// At least one configured controller is open and its local receipt outbox
    /// can still accept new claims.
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
        self.live()
            && self.controllers.get(index).is_some_and(|c| {
                let lease = c.lease();
                lease.open() && lease.expires > crate::now()
            })
    }
    /// Whether work accepted at `epoch` may continue. A controller that was
    /// closed and reopened does not revive the work it stopped.
    fn authorized_since(&self, index: usize, epoch: u64) -> bool {
        self.authorized_for(index) && self.controller_epoch(index) == epoch
    }
    /// Read this before starting a registration; see [`Self::register_controller`].
    pub fn controller_epoch(&self, index: usize) -> u64 {
        self.controllers.get(index).map_or(0, |c| c.lease().epoch)
    }
    /// The primary controller's lease expiry.
    pub fn admission_expires_at(&self) -> u64 {
        self.controller_expires_at(0)
    }
    pub fn controller_expires_at(&self, index: usize) -> u64 {
        self.controllers.get(index).map_or(0, |c| c.lease().expires)
    }
    /// Close new dispatch while existing work finishes under its original lease.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::Release);
    }
    /// Stop the whole boot: every controller's grants are refused.
    pub fn quarantine(&self) {
        self.healthy.store(false, Ordering::Release);
    }
    /// Stop one controller for the rest of this boot. Others are unaffected.
    pub fn quarantine_controller(&self, index: usize) {
        if let Some(controller) = self.controllers.get(index) {
            controller.lease().close(Standing::Quarantined);
        }
    }
    /// Drop the lease of a controller that denied this worker. `epoch` is the
    /// one the denied work was accepted at: a late denial of work that is
    /// already void says nothing about a newer registration.
    pub fn suspend_controller(&self, index: usize, epoch: u64) {
        if let Some(controller) = self.controllers.get(index) {
            let mut lease = controller.lease();
            if lease.open() && lease.epoch == epoch {
                lease.close(Standing::Suspended(Instant::now()));
                drop(lease);
                controller.suspended.notify_one();
            }
        }
    }
    /// Resolves once this controller has been suspended.
    pub async fn controller_suspended(&self, index: usize) {
        match self.controllers.get(index) {
            Some(controller) => controller.suspended.notified().await,
            None => std::future::pending().await,
        }
    }
    /// Report an attempt that ended without a bill. An unanswered report is
    /// repeated in the background, because it says nothing about this worker.
    async fn report_failed(
        self: Arc<Self>,
        index: usize,
        epoch: u64,
        grant: Grant,
        status: &'static str,
    ) {
        let admission = self.controllers[index].admission.clone();
        match admission.failed(&grant, status).await {
            Ok(()) => {}
            Err(error) if error.is::<ControllerUnavailable>() => {
                tokio::spawn(async move {
                    for pause in REPORT_RETRIES {
                        tokio::time::sleep(pause).await;
                        match admission.failed(&grant, status).await {
                            Err(error) if error.is::<ControllerUnavailable>() => {}
                            _ => return,
                        }
                    }
                });
            }
            Err(_) => self.suspend_controller(index, epoch),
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
        let epoch = self.controller_epoch(controller);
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
                    epoch,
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
            epoch,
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
        // Every use of the deadline shares this instant. Whole seconds would let
        // one timer fire most of a second after another.
        let deadline_at = instant_at(run.grant.binding.limits.deadline);
        let mut queue_status = JoinSet::new();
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
                ensure!(self.ready_for(index) && self.authorized_since(index, run.epoch)
                    && crate::now() < run.grant.binding.limits.deadline, "worker unavailable");
                if ticket.try_start() { break; }
                if queue_status.is_empty() {
                    let (admission, grant) = (admission.clone(), run.grant.clone());
                    queue_status.spawn(async move {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        watch_attempt(admission, grant, deadline_at).await
                    });
                }
                tokio::select! {
                    biased;
                    _=sink.closed()=>anyhow::bail!("subscriber closed"),
                    _=run.cancellation.cancelled()=>anyhow::bail!("cancelled"),
                    _=&mut queue_deadline=>anyhow::bail!("QUEUE_TIMEOUT"),
                    Some(end)=queue_status.join_next()=> match end.unwrap_or(AttemptEnd::AuthorityLost) {
                        AttemptEnd::Cancelled => anyhow::bail!("CANCELLED"),
                        AttemptEnd::Expired => anyhow::bail!("QUEUE_TIMEOUT"),
                        AttemptEnd::AuthorityLost => {
                            self.suspend_controller(index, run.epoch);
                            anyhow::bail!("worker unavailable");
                        }
                    },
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
                if error.is::<ControllerUnavailable>() {
                    // The controller may have recorded this claim, but the job
                    // never reaches the engine. Say so instead of closing the
                    // controller, which would stop every other job it owns.
                    tokio::spawn(self.clone().report_failed(
                        index, run.epoch, run.grant.clone(), "failed"));
                } else if !error.is::<AttemptRefused>() {
                    self.suspend_controller(index, run.epoch);
                }
                return Err(error);
            }
            Ok(())
        }.await;
        drop(queue_status);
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
        let deadline = tokio::time::sleep_until(deadline_at);
        tokio::pin!(deadline);
        let image_job = run.grant.binding.operation == Operation::Image;
        let video_job = run.grant.binding.operation == Operation::Video;
        let mut completed_image_steps = 0;
        let mut media_sent = false;
        let mut poll = tokio::time::interval(Duration::from_secs(if image_job { 1 } else { 2 }));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Network waits must never hold up encrypted events, deadlines or local
        // lease checks.
        let mut status = JoinSet::new();
        status.spawn(watch_attempt(
            admission.clone(),
            run.grant.clone(),
            deadline_at,
        ));
        let mut heartbeat = tokio::time::Instant::now();
        let mut engine_done = false;
        let mut engine_joined = false;
        let mut detached = false;
        let mut authorization_lost = false;
        let mut chat_cancelled = false;
        let mut chat_request_error = false;
        let mut media_expired = false;
        let mut error_sent = false;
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
                        } else {
                            media_expired = true;
                        }
                        anyhow::bail!("deadline");
                    },
                    Some(end)=status.join_next()=> {
                        match end.unwrap_or(AttemptEnd::AuthorityLost) {
                            // The deadline branch ends the job at the same instant.
                            AttemptEnd::Expired => continue,
                            AttemptEnd::Cancelled => {
                                // The controller authenticated cancellation/revocation
                                // for this attempt. A closed stream alone never triggers it.
                                if image_job || video_job {
                                    engine_cancel.cancel();
                                }
                            }
                            AttemptEnd::AuthorityLost => {
                                self.suspend_controller(index, run.epoch);
                                authorization_lost=true;
                            }
                        }
                        detach_now(&mut detached);
                    },
                    _=poll.tick()=> {
                        if !self.authorized_since(index, run.epoch) {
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
                            if !self.authorized_since(index, run.epoch) {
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
                                        if detached || Instant::now() >= deadline_at { break; }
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
                            Err(err) if confirms_idle_engine(err) => engine_done=true,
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
            ensure!(!authorization_lost && self.authorized_since(index, run.epoch) && crate::now()<run.grant.binding.limits.deadline,"completion expired");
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
        drop(status);
        if media_expired && !engine_joined {
            // The client need not wait for the engine to stop.
            error_sent = true;
            let notice = send(
                &mut run.reply,
                &mut transcript,
                &mut prefix,
                &sink,
                "error",
                json!({"code":"WORKER_EXECUTION_INCOMPLETE"}),
            );
            let (_, ended) = tokio::join!(
                notice,
                tokio::time::timeout(
                    MEDIA_STOP_WAIT,
                    confirm_media_end(&mut task, &mut receiver, &engine_cancel),
                )
            );
            if let Ok(confirmed) = ended {
                engine_joined = true;
                engine_done = confirmed;
            }
        }
        drop(receiver);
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
            self.clone()
                .report_failed(index, run.epoch, run.grant.clone(), "failed")
                .await;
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
                let status = if engine_done && !accounting_failed {
                    "failed"
                } else {
                    "unknown"
                };
                self.clone()
                    .report_failed(index, run.epoch, run.grant.clone(), status)
                    .await;
                if !error_sent {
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
        }
        self.active.lock().await.remove(&active_key);
        Ok(())
    }
}
/// Whether a failed media job is known to have left its engine idle.
fn confirms_idle_engine(error: &anyhow::Error) -> bool {
    error.is::<crate::engine::DrainedRenderError>() || error.is::<crate::engine::EngineRefused>()
}
/// Wait until a media engine has ended a job that passed its deadline, and
/// return whether it is known to be idle. A job that finished in time only
/// needs to be joined. The engine may still report progress, so keep reading.
async fn confirm_media_end(
    task: &mut tokio::task::JoinHandle<Result<Completed>>,
    events: &mut mpsc::Receiver<Event>,
    cancel: &CancellationToken,
) -> bool {
    if !task.is_finished() {
        cancel.cancel();
    }
    let mut open = true;
    loop {
        tokio::select! {
            result = &mut *task => return match result {
                Ok(Ok(_)) => true,
                Ok(Err(error)) => confirms_idle_engine(&error),
                Err(_) => false,
            },
            event = events.recv(), if open => open = event.is_some(),
        }
    }
}
/// The moment a Unix time in whole seconds is reached, or now if it has passed.
fn instant_at(unix_seconds: u64) -> Instant {
    let at = std::time::UNIX_EPOCH + Duration::from_secs(unix_seconds);
    Instant::now()
        + at.duration_since(std::time::SystemTime::now())
            .unwrap_or_default()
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
    epoch: u64,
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
async fn health(State(core): State<Arc<Core>>) -> Response {
    health_report(core.ready_for(0) && core.live(), Some(&core))
}
/// The status code answers the check itself. The body names the lanes that stay
/// closed until the next boot, which the status alone does not show.
pub(crate) fn health_report(healthy: bool, core: Option<&Core>) -> Response {
    let status = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let closed = core
        .map(|core| core.capacity.closed_lanes())
        .unwrap_or_default();
    (status, axum::Json(json!({"closed_lanes": closed}))).into_response()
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
