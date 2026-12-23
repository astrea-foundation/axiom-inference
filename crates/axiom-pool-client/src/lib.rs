//! Native pool client. Recipient keys are accepted only by the installed verifier.
#![forbid(unsafe_code)]
pub mod attestation;
pub mod direct;

use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{
    GRANT_DOMAIN, PROTOCOL, SignedDocument,
    authorization::{self, ClientKey},
    crypto::RequestContext,
    frames::{Frame, FrameVerifier, Terminal},
    strict,
    types::{Envelope, Grant, Input, Limits, Payload, Ticket, WorkerEvidence},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::StreamExt;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct InsufficientCredit;

#[derive(Debug)]
pub struct AuthenticationRejected;
impl std::fmt::Display for AuthenticationRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Your Astrea AI session is no longer valid. Sign in again.")
    }
}
impl std::error::Error for AuthenticationRejected {}

impl std::fmt::Display for InsufficientCredit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Insufficient balance. Top up your Astrea AI balance to continue.")
    }
}

impl std::error::Error for InsufficientCredit {}

#[derive(Debug)]
pub struct TrialCapacity {
    pub retry_at: Option<i64>,
}

impl std::fmt::Display for TrialCapacity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Free trials are currently at capacity. Please try again later.")
    }
}

impl std::error::Error for TrialCapacity {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreeTierLimitKind {
    LifetimeImage,
    LifetimeVideo,
    ConcurrentChat,
    ConcurrentImage,
    ConcurrentVideo,
    MediaTier,
}

impl FreeTierLimitKind {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::LifetimeImage => "free_lifetime_image_limit",
            Self::LifetimeVideo => "free_lifetime_video_limit",
            Self::ConcurrentChat => "free_concurrent_chat_limit",
            Self::ConcurrentImage => "free_concurrent_image_limit",
            Self::ConcurrentVideo => "free_concurrent_video_limit",
            Self::MediaTier => "free_media_tier_required",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "free_lifetime_image_limit" | "free_daily_image_limit" => Some(Self::LifetimeImage),
            "free_lifetime_video_limit" | "free_daily_video_limit" => Some(Self::LifetimeVideo),
            "free_concurrent_chat_limit" => Some(Self::ConcurrentChat),
            "free_concurrent_image_limit" => Some(Self::ConcurrentImage),
            "free_concurrent_video_limit" => Some(Self::ConcurrentVideo),
            "free_media_tier_required" => Some(Self::MediaTier),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct FreeTierLimit {
    pub kind: FreeTierLimitKind,
    pub retry_at: Option<i64>,
}

impl std::fmt::Display for FreeTierLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self.kind {
            FreeTierLimitKind::LifetimeImage => {
                "Free plan limit reached: up to 10 images per free account. Upgrade your plan to continue."
            }
            FreeTierLimitKind::LifetimeVideo => {
                "Free plan limit reached: up to 4 videos per free account. Upgrade your plan to continue."
            }
            FreeTierLimitKind::ConcurrentChat => {
                "Free plan concurrency limit reached: up to 2 concurrent chats at a time. Wait for a chat to finish or upgrade your plan."
            }
            FreeTierLimitKind::ConcurrentImage => {
                "Free plan concurrency limit reached: up to 2 concurrent image generations at a time. Wait for one to finish or upgrade your plan."
            }
            FreeTierLimitKind::ConcurrentVideo => {
                "Free plan concurrency limit reached: up to 1 concurrent video generation at a time. Wait for it to finish or upgrade your plan."
            }
            FreeTierLimitKind::MediaTier => {
                "Free accounts are limited to Fast image generation and up to 5-second videos. Upgrade your plan to continue."
            }
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for FreeTierLimit {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConcurrencyOperation {
    Chat,
    Image,
    Video,
}

impl ConcurrencyOperation {
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "concurrent_chat_limit" | "concurrent_stream_limit" => Some(Self::Chat),
            "concurrent_image_limit" => Some(Self::Image),
            "concurrent_video_limit" => Some(Self::Video),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConcurrencyTier {
    Payg,
    Starter,
    Standard,
    Pro,
    Max,
}

impl ConcurrencyTier {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "payg" => Some(Self::Payg),
            "starter" => Some(Self::Starter),
            "standard" => Some(Self::Standard),
            "plus" => Some(Self::Pro),
            "max" => Some(Self::Max),
            _ => None,
        }
    }

    const fn prefix(self) -> &'static str {
        match self {
            Self::Payg => "Pay-as-you-go concurrency limit reached",
            Self::Starter => "Starter plan concurrency limit reached",
            Self::Standard => "Standard plan concurrency limit reached",
            Self::Pro => "Pro plan concurrency limit reached",
            Self::Max => "Max plan concurrency limit reached",
        }
    }

    const fn upgradeable(self) -> bool {
        !matches!(self, Self::Max)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AccountConcurrencyLimit {
    pub operation: ConcurrencyOperation,
    pub tier: Option<ConcurrencyTier>,
    pub limit: Option<u32>,
}

impl std::fmt::Display for AccountConcurrencyLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let (Some(tier), Some(limit)) = (self.tier, self.limit) {
            let noun = match (self.operation, limit) {
                (ConcurrencyOperation::Chat, 1) => "concurrent chat",
                (ConcurrencyOperation::Chat, _) => "concurrent chats",
                (ConcurrencyOperation::Image, 1) => "concurrent image generation",
                (ConcurrencyOperation::Image, _) => "concurrent image generations",
                (ConcurrencyOperation::Video, 1) => "concurrent video generation",
                (ConcurrencyOperation::Video, _) => "concurrent video generations",
            };
            let suffix = if tier.upgradeable() {
                "Wait for one to finish or upgrade your plan."
            } else {
                "Wait for one to finish before starting another."
            };
            return write!(
                formatter,
                "{}: up to {limit} {noun} at a time. {suffix}",
                tier.prefix()
            );
        }
        let message = match self.operation {
            ConcurrencyOperation::Chat => {
                "Too many concurrent chats are already active for this account. Wait for one to finish before starting another."
            }
            ConcurrencyOperation::Image => {
                "Too many concurrent image generations are already active for this account. Wait for one to finish before starting another."
            }
            ConcurrencyOperation::Video => {
                "Too many concurrent video generations are already active for this account. Wait for one to finish before starting another."
            }
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for AccountConcurrencyLimit {}

fn too_many_requests_error(body: &Value) -> anyhow::Error {
    if let Some(kind) = body["detail"]["code"]
        .as_str()
        .and_then(FreeTierLimitKind::from_code)
    {
        FreeTierLimit {
            kind,
            retry_at: None,
        }
        .into()
    } else if let Some(operation) = body["detail"]["code"]
        .as_str()
        .and_then(ConcurrencyOperation::from_code)
    {
        AccountConcurrencyLimit {
            operation,
            tier: body["detail"]["tier"]
                .as_str()
                .and_then(ConcurrencyTier::from_wire),
            limit: body["detail"]["limit"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (1..=64).contains(n)),
        }
        .into()
    } else {
        direct::CapacityUnavailable::Preparation.into()
    }
}

fn unavailable_error(body: &Value) -> anyhow::Error {
    if body["detail"]["code"] == "trial_capacity" {
        TrialCapacity {
            retry_at: body["detail"]["retry_at_unix_seconds"]
                .as_i64()
                .filter(|at| *at > 0),
        }
        .into()
    } else {
        anyhow::anyhow!("pool metadata request rejected")
    }
}

fn check_status(status: reqwest::StatusCode, detail: &'static str) -> Result<()> {
    if status == reqwest::StatusCode::PAYMENT_REQUIRED {
        return Err(InsufficientCredit.into());
    }
    ensure!(status.is_success(), detail);
    Ok(())
}

/// A managed account can renew its bearer without creating a new queue identity.
/// Implementations must reject a change of account or session.
pub trait AccountCredentialSource: Send + Sync {
    fn bearer<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> futures_util::future::BoxFuture<'a, Result<SecretString>>;
}

enum PoolCredential {
    Fixed(SecretString),
    Managed(Arc<dyn AccountCredentialSource>),
}

impl PoolCredential {
    async fn current(&self, cancel: &CancellationToken) -> Result<SecretString> {
        match self {
            Self::Fixed(value) => Ok(value.clone()),
            Self::Managed(source) => source.bearer(cancel).await,
        }
    }
}

pub struct PoolClient {
    http: reqwest::Client,
    origin: String,
    issuer_key: ed25519_dalek::VerifyingKey,
    credential: PoolCredential,
    client_kind: Option<String>,
    key: p256::ecdsa::SigningKey,
    verifier: attestation::VerifierConfig,
    minimum_sequence: Arc<AtomicU64>,
    fixture: bool,
    maximum_charge_microusd: u64,
}
pub struct VerifiedOutput {
    pub tool_calls: Vec<axiom_pool_protocol::tools::ToolCall>,
    pub direct_timings: Option<direct::DirectTimings>,
    pub text: String,
    pub reasoning: String,
    pub image: Option<Vec<u8>>,
    pub video: Option<Vec<u8>>,
    pub terminal: Terminal,
    pub billing: VerifiedBilling,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct VerifiedBilling {
    pub price_version: String,
    pub charge_microusd: u64,
    pub maximum_charge_microusd: u64,
    pub pricing: Option<axiom_pool_protocol::pricing::Price>,
    pub settled: bool,
}
pub struct PreparedRequest {
    grant: Grant,
    binding_bytes: String,
    input: Input,
    reservation: String,
    ticket: SignedDocument,
    worker: attestation::VerifiedWorker,
    grant_document: SignedDocument,
}
impl PoolClient {
    pub fn new(
        origin: String,
        issuer_key: &str,
        credential: SecretString,
        verifier: attestation::VerifierConfig,
    ) -> Result<Self> {
        Self::construct(origin, issuer_key, credential, verifier, false, None)
    }
    /// A trusted development caller may add a CA for an exact HTTPS loopback
    /// relay. This does not relax worker attestation or provider trust.
    pub fn new_with_local_relay_ca(
        origin: String,
        issuer_key: &str,
        credential: SecretString,
        verifier: attestation::VerifierConfig,
        ca_pem: &[u8],
    ) -> Result<Self> {
        Self::construct(
            origin,
            issuer_key,
            credential,
            verifier,
            false,
            Some(ca_pem),
        )
    }
    #[cfg(feature = "test-fixture")]
    pub fn fixture(
        origin: String,
        issuer_key: &str,
        credential: SecretString,
        verifier: attestation::VerifierConfig,
    ) -> Result<Self> {
        ensure!(
            std::env::var("AXIOM_POOL_TEST_ONLY").as_deref() == Ok("1"),
            "explicit test process required"
        );
        Self::construct(origin, issuer_key, credential, verifier, true, None)
    }
    pub(crate) fn construct(
        origin: String,
        issuer_key: &str,
        credential: SecretString,
        verifier: attestation::VerifierConfig,
        fixture: bool,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self> {
        axiom_pool_protocol::origin(&origin, fixture)?;
        let mut http = reqwest::Client::builder()
            .user_agent("axiom-native/1")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(610));
        if let Some(pem) = ca_pem {
            // Do not allow a local development root to authenticate a remote
            // service, or accept an unbounded certificate bundle.
            let url = reqwest::Url::parse(&origin)?;
            ensure!(
                pem.len() <= 64 * 1024
                    && url.scheme() == "https"
                    && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
                "local relay CA requires a loopback HTTPS origin"
            );
            let mut certificates = reqwest::Certificate::from_pem_bundle(pem)?;
            ensure!(
                certificates.len() == 1,
                "one local relay CA certificate required"
            );
            http = http.add_root_certificate(certificates.remove(0));
        }
        let public = ed25519_dalek::VerifyingKey::from_bytes(
            &axiom_pool_protocol::hex_bytes(issuer_key, 32)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("key length"))?,
        )?;
        let key = loop {
            if let Ok(k) = p256::ecdsa::SigningKey::from_bytes((&rand::random::<[u8; 32]>()).into())
            {
                break k;
            }
        };
        Ok(Self {
            http: http.build()?,
            origin,
            issuer_key: public,
            credential: PoolCredential::Fixed(credential),
            client_kind: None,
            key,
            minimum_sequence: Arc::new(AtomicU64::new(verifier.minimum_policy_sequence)),
            verifier,
            fixture,
            maximum_charge_microusd: 0,
        })
    }

    pub fn with_client_kind(mut self, client_kind: impl Into<String>) -> Result<Self> {
        let kind = client_kind.into();
        ensure!(
            matches!(kind.as_str(), "desktop" | "cli"),
            "invalid native client kind"
        );
        self.client_kind = Some(kind);
        Ok(self)
    }

    /// Native financial policy. The renderer and the worker cannot raise it.
    /// Zero retains the existing free-only behavior.
    pub fn with_maximum_charge(mut self, maximum_microusd: u64) -> Result<Self> {
        ensure!(
            maximum_microusd <= axiom_pool_protocol::pricing::MAX_MONEY,
            "invalid accepted charge limit"
        );
        self.maximum_charge_microusd = maximum_microusd;
        Ok(self)
    }
    async fn metadata(
        &self,
        route: &str,
        body: Value,
        cancel: &CancellationToken,
    ) -> Result<Value> {
        let preference = matches!(route, "image-queue" | "video-queue").then_some("wait=2");
        self.metadata_with_preference(route, body, cancel, preference)
            .await
    }

    async fn metadata_with_preference(
        &self,
        route: &str,
        body: Value,
        cancel: &CancellationToken,
        preference: Option<&str>,
    ) -> Result<Value> {
        let bearer = self.credential.current(cancel).await?;
        let mut request = self
            .http
            .post(format!("{}/api/v1/pool/{route}", self.origin))
            .bearer_auth(bearer.expose_secret())
            .json(&body);
        if let Some(kind) = &self.client_kind {
            request = request.header("X-Axiom-Client-Kind", kind);
        }
        if let Some(preference) = preference {
            request = request.header("Prefer", preference);
        }
        let response = tokio::select! {
            _ = cancel.cancelled() => anyhow::bail!("cancelled"),
            response = request.send() => response?,
        };
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(AuthenticationRejected.into());
        }
        if route == "image-queue" && response.status() == reqwest::StatusCode::NOT_FOUND {
            // An older controller has only the bounded worker queue.
            return Ok(Value::Null);
        }
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let body = tokio::select! {
                _ = cancel.cancelled() => anyhow::bail!("cancelled"),
                body = attestation::bounded_json(response, 4096) => body.unwrap_or(Value::Null),
            };
            return Err(too_many_requests_error(&body));
        }
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            let body = tokio::select! {
                _ = cancel.cancelled() => anyhow::bail!("cancelled"),
                body = attestation::bounded_json(response, 4096) => body.unwrap_or(Value::Null),
            };
            return Err(unavailable_error(&body));
        }
        check_status(response.status(), "pool metadata request rejected")?;
        attestation::bounded_json(response, 8 * 1024 * 1024).await
    }
    pub async fn prepare(
        &self,
        model: &str,
        input: Input,
        limits: Limits,
        request_id: Option<String>,
        cancel: &CancellationToken,
    ) -> Result<PreparedRequest> {
        self.prepare_pinned(model, input, limits, request_id, None, cancel)
            .await
    }
    pub async fn probe(
        &self,
        model: &str,
        cancel: &CancellationToken,
    ) -> Result<attestation::VerifiedWorker> {
        let challenge = axiom_pool_protocol::random_challenge();
        let value = self
            .metadata(
                "probe",
                json!({"model_manifest":model,"challenge":challenge}),
                cancel,
            )
            .await?;
        let expected: axiom_pool_protocol::types::WorkerIdentity =
            strict::decode(&serde_json::to_vec(&value["worker"])?)?;
        ensure!(expected.model_manifest == model, "probe model mismatch");
        let evidence: WorkerEvidence = strict::decode(&serde_json::to_vec(&value["evidence"])?)?;
        let worker = self
            .verifier
            .verify(
                &self.http,
                evidence,
                &challenge,
                &expected,
                self.minimum_sequence.load(Ordering::Acquire),
                cancel,
            )
            .await?;
        self.minimum_sequence
            .fetch_max(worker.policy_sequence(), Ordering::AcqRel);
        Ok(worker)
    }
    pub async fn prepare_pinned(
        &self,
        model: &str,
        input: Input,
        limits: Limits,
        request_id: Option<String>,
        pinned: Option<&attestation::VerifiedWorker>,
        cancel: &CancellationToken,
    ) -> Result<PreparedRequest> {
        input.validate_reasoning()?;
        input.validate_media_prompt()?;
        let operation = input.operation();
        let challenge = axiom_pool_protocol::random_challenge();
        let key = ClientKey::from_signing(&self.key);
        let jkt = key.thumbprint()?;
        let request_id = request_id.unwrap_or_else(axiom_pool_protocol::random_id);
        let value=self.metadata("reserve",json!({"request_id":request_id,"model_manifest":model,"operation":operation,"limits":limits,"client_key":key,"challenge":challenge,"preferred_worker":pinned.map(|p|p.identity())}),cancel).await?;
        let ticket: SignedDocument = strict::decode(&serde_json::to_vec(&value["ticket"])?)?;
        let route: Ticket = axiom_pool_protocol::verify(
            &ticket,
            &self.issuer_key,
            axiom_pool_protocol::TICKET_DOMAIN,
        )?;
        ensure!(
            route.protocol == PROTOCOL
                && route.expires_at > now()
                && route.binding.request_id == request_id
                && route.binding.client_jkt == jkt
                && route.binding.operation == operation
                && route.binding.limits == limits
                && route.binding.worker.model_manifest == model,
            "reservation identity mismatch"
        );
        if let Some(pinned) = pinned {
            ensure!(
                pinned.identity() == &route.binding.worker,
                "worker changed; establish a new session"
            );
        }
        let evidence: WorkerEvidence = strict::decode(&serde_json::to_vec(&value["evidence"])?)?;
        let worker = self
            .verifier
            .verify(
                &self.http,
                evidence,
                &challenge,
                &route.binding.worker,
                self.minimum_sequence.load(Ordering::Acquire),
                cancel,
            )
            .await?;
        self.minimum_sequence
            .fetch_max(worker.policy_sequence(), Ordering::AcqRel);
        let reservation = route.binding.reservation_id.clone();
        let value = self
            .metadata("grants", json!({"reservation_id":reservation}), cancel)
            .await?;
        let doc: SignedDocument = strict::decode(&serde_json::to_vec(&value["grant"])?)?;
        let grant: Grant = axiom_pool_protocol::verify(&doc, &self.issuer_key, GRANT_DOMAIN)?;
        grant.validate(&self.origin, &route.binding.worker, now(), self.fixture)?;
        ensure!(grant.binding == route.binding, "grant/reservation mismatch");
        input.validate(&grant.binding)?;
        // Prices are signed by the controller, independently of worker trust.
        // A native caller must opt into a positive per-request cost ceiling.
        if grant.max_charge_microusd > self.maximum_charge_microusd
            || (grant.pricing.is_none() && grant.price_version != "pool-free-preview-v1")
        {
            let _ = self
                .metadata(
                    "control",
                    json!({"reservation_id":reservation,"action":"cancel"}),
                    cancel,
                )
                .await;
            anyhow::bail!("unaccepted price");
        }
        let binding_bytes = serde_json::to_string(&grant.binding)?;
        Ok(PreparedRequest {
            grant,
            binding_bytes,
            input,
            reservation,
            ticket,
            worker,
            grant_document: doc,
        })
    }
    pub async fn execute(
        &self,
        prepared: PreparedRequest,
        mut provisional: impl FnMut(Frame),
        cancel: CancellationToken,
    ) -> Result<VerifiedOutput> {
        self.execute_with(
            prepared,
            move |frame| {
                provisional(frame);
                std::future::ready(Ok(()))
            },
            cancel,
        )
        .await
    }
    pub async fn execute_with<F, Fut>(
        &self,
        prepared: PreparedRequest,
        mut provisional: F,
        cancel: CancellationToken,
    ) -> Result<VerifiedOutput>
    where
        F: FnMut(Frame) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        ensure!(prepared.worker.expires_at() > now(), "worker proof expired");
        let payload = Zeroizing::new(serde_json::to_string(&Payload {
            binding: prepared.binding_bytes.clone(),
            input: prepared.input,
        })?);
        let PreparedRequest {
            grant,
            grant_document: doc,
            binding_bytes,
            ticket,
            reservation,
            mut worker,
            ..
        } = prepared;
        let token = Zeroizing::new(serde_json::to_string(&doc)?);
        let proof = authorization::proof(
            &self.key,
            &token,
            &format!("{}/v1/exchange", worker.identity().logical_origin),
            &worker.identity().encryption_key,
            &payload,
            now(),
        )?;
        let envelope = Envelope {
            protocol: PROTOCOL.into(),
            grant: token.to_string(),
            proof,
            payload: payload.to_string(),
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&envelope)?);
        let (sealed, context) =
            RequestContext::seal(&worker.identity().encryption_key, &plaintext)?;
        let wire_hash = sealed.digest()?;
        let bearer = self.credential.current(&cancel).await?;
        let response = tokio::select! {_=cancel.cancelled()=>anyhow::bail!("cancelled before dispatch"),r=self.http.post(format!("{}/api/v1/pool/exchange",self.origin)).bearer_auth(bearer.expose_secret()).json(&json!({"reservation_id":reservation,"ticket":ticket,"sealed":sealed})).send()=>r?};
        check_status(
            response.status(),
            "pool exchange rejected; status required before retry",
        )?;
        let nonce = response
            .headers()
            .get("axiom-pool-response-nonce")
            .and_then(|v| v.to_str().ok())
            .context("missing encrypted response")?;
        let mut verifier = FrameVerifier::new(
            grant.binding.clone(),
            &binding_bytes,
            &wire_hash,
            &axiom_pool_protocol::hex_bytes(nonce, 32)?,
        )?;
        let mut reader = context.response(nonce)?;
        let mut stream = response.bytes_stream();
        let mut text = String::new();
        let mut reasoning = String::new();
        let mut image = None;
        let mut image_dimensions = None;
        let mut video = None;
        loop {
            if worker.expires_at() <= now() + 30 {
                let challenge = axiom_pool_protocol::random_challenge();
                let value = self
                    .metadata(
                        "attestation",
                        json!({"reservation_id":reservation,"challenge":challenge}),
                        &cancel,
                    )
                    .await?;
                let evidence: WorkerEvidence = strict::decode(&serde_json::to_vec(&value)?)?;
                worker = self
                    .verifier
                    .verify(
                        &self.http,
                        evidence,
                        &challenge,
                        &grant.binding.worker,
                        self.minimum_sequence.load(Ordering::Acquire),
                        &cancel,
                    )
                    .await?;
                self.minimum_sequence
                    .fetch_max(worker.policy_sequence(), Ordering::AcqRel);
            }
            let next = tokio::select! {_=cancel.cancelled()=>{let _=self.metadata("control",json!({"reservation_id":reservation,"action":"cancel"}),&CancellationToken::new()).await;anyhow::bail!("cancelled")},v=stream.next()=>v};
            let Some(bytes) = next else { break };
            let bytes = bytes?;
            ensure!(
                worker.expires_at() > now(),
                "worker proof expired during stream"
            );
            for fragment in bytes.chunks(axiom_pool_protocol::MAX_FRAME) {
                for opened in reader.push(fragment)? {
                    let frame = verifier.push(&opened)?;
                    match frame.kind.as_str() {
                        "text_delta" => {
                            text.push_str(frame.data["text"].as_str().context("delta")?)
                        }
                        "reasoning_delta" => {
                            reasoning.push_str(frame.data["text"].as_str().context("delta")?)
                        }
                        "image_manifest" => {
                            image = Some(Vec::new());
                            image_dimensions = Some((
                                frame.data["width"].as_u64().context("width")?,
                                frame.data["height"].as_u64().context("height")?,
                            ));
                        }
                        "video_manifest" => video = Some(Vec::new()),
                        "video_chunk" => video.as_mut().context("video manifest missing")?.extend(
                            STANDARD.decode(
                                frame.data["bytes_base64"].as_str().context("video bytes")?,
                            )?,
                        ),
                        "image_chunk" => {
                            image
                                .as_mut()
                                .context("image missing")?
                                .extend(STANDARD.decode(
                                    frame.data["bytes_base64"].as_str().context("image bytes")?,
                                )?)
                        }
                        _ => {}
                    }
                    if frame.kind != "terminal" {
                        tokio::select! {_=cancel.cancelled()=>anyhow::bail!("cancelled"),result=provisional(frame)=>result?};
                    }
                }
            }
        }
        ensure!(
            worker.expires_at() > now(),
            "worker proof expired before response EOF"
        );
        reader.finish()?;
        let terminal = verifier.finish()?;
        let receipt: axiom_pool_protocol::types::Receipt = axiom_pool_protocol::verify(
            &terminal.receipt,
            &ed25519_dalek::VerifyingKey::from_bytes(
                &axiom_pool_protocol::hex_bytes(&grant.binding.worker.identity_key, 32)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("key length"))?,
            )?,
            axiom_pool_protocol::RECEIPT_DOMAIN,
        )?;
        ensure!(
            receipt.price_version == grant.price_version
                && receipt.charge_microusd == grant.charge(&receipt.usage)?,
            "receipt cost mismatch"
        );
        if let Some(image) = &image {
            let (w, h) = image_dimensions.context("image dimensions")?;
            ensure!(
                image.len() >= 24
                    && image[..8] == *b"\x89PNG\r\n\x1a\n"
                    && u32::from_be_bytes(image[16..20].try_into()?) as u64 == w
                    && u32::from_be_bytes(image[20..24].try_into()?) as u64 == h,
                "image dimensions mismatch"
            );
        }
        // The independently verified worker signature is sufficient for the
        // controller to reconcile accounting if its callback was interrupted.
        // This submits public receipt metadata, never a prompt or response.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            self.metadata(
                "receipts",
                serde_json::to_value(&terminal.receipt)?,
                &cancel,
            ),
        )
        .await;
        Ok(VerifiedOutput {
            tool_calls: Vec::new(),
            direct_timings: None,
            text,
            reasoning,
            image,
            video,
            terminal,
            billing: VerifiedBilling {
                price_version: receipt.price_version,
                charge_microusd: receipt.charge_microusd,
                maximum_charge_microusd: grant.max_charge_microusd,
                pricing: grant.pricing,
                settled: false,
            },
        })
    }
}
impl PreparedRequest {
    pub fn worker(&self) -> &attestation::VerifiedWorker {
        &self.worker
    }
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |v| v.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trial_capacity_retains_only_the_typed_retry_timestamp() {
        let error = unavailable_error(&json!({"detail": {"code": "trial_capacity",
            "message": "private upstream diagnostic", "retry_at_unix_seconds": 1791849600}}));
        assert_eq!(
            error.downcast_ref::<TrialCapacity>().unwrap().retry_at,
            Some(1_791_849_600)
        );
        assert!(!error.to_string().contains("private"));
        assert!(!unavailable_error(&json!({"detail":{"code":"other"}})).is::<TrialCapacity>());
        let invalid = unavailable_error(
            &json!({"detail":{"code":"trial_capacity","retry_at_unix_seconds":-1}}),
        );
        assert_eq!(
            invalid.downcast_ref::<TrialCapacity>().unwrap().retry_at,
            None
        );
    }

    #[test]
    fn free_tier_limit_parses_all_five_codes_and_ignores_untrusted_text() {
        for (code, expected, expected_fragment) in [
            (
                "free_lifetime_image_limit",
                FreeTierLimitKind::LifetimeImage,
                "up to 10 images per free account",
            ),
            (
                "free_daily_image_limit",
                FreeTierLimitKind::LifetimeImage,
                "up to 10 images per free account",
            ),
            (
                "free_lifetime_video_limit",
                FreeTierLimitKind::LifetimeVideo,
                "up to 4 videos per free account",
            ),
            (
                "free_daily_video_limit",
                FreeTierLimitKind::LifetimeVideo,
                "up to 4 videos per free account",
            ),
            (
                "free_concurrent_chat_limit",
                FreeTierLimitKind::ConcurrentChat,
                "up to 2 concurrent chats at a time",
            ),
            (
                "free_concurrent_image_limit",
                FreeTierLimitKind::ConcurrentImage,
                "up to 2 concurrent image generations at a time",
            ),
            (
                "free_concurrent_video_limit",
                FreeTierLimitKind::ConcurrentVideo,
                "up to 1 concurrent video generation at a time",
            ),
            (
                "free_media_tier_required",
                FreeTierLimitKind::MediaTier,
                "Free accounts are limited to Fast image generation",
            ),
        ] {
            let err = too_many_requests_error(&json!({
                "detail": {
                    "code": code,
                    "message": "untrusted remote diagnostic",
                    "retry_at_unix_seconds": 1_791_849_600
                }
            }));
            let limit = err.downcast_ref::<FreeTierLimit>().unwrap();
            assert_eq!(limit.kind, expected);
            assert_eq!(limit.retry_at, None);
            let text = err.to_string();
            assert!(
                text.contains(expected_fragment),
                "unexpected message: {text}"
            );
            assert!(!text.contains("per 24 hours"));
            assert!(!text.contains("untrusted"));
        }
        let busy = too_many_requests_error(&json!({"detail": {"error": "pool_busy"}}));
        assert!(busy.is::<direct::CapacityUnavailable>());
    }

    #[test]
    fn account_concurrency_limit_parses_paid_codes_tiers_and_sanitizes_untrusted_fields() {
        for (code, expected_op) in [
            ("concurrent_chat_limit", ConcurrencyOperation::Chat),
            ("concurrent_stream_limit", ConcurrencyOperation::Chat),
            ("concurrent_image_limit", ConcurrencyOperation::Image),
            ("concurrent_video_limit", ConcurrencyOperation::Video),
        ] {
            for (wire_tier, expected_tier, expected_prefix, expect_upgrade) in [
                (
                    "payg",
                    ConcurrencyTier::Payg,
                    "Pay-as-you-go concurrency limit reached",
                    true,
                ),
                (
                    "starter",
                    ConcurrencyTier::Starter,
                    "Starter plan concurrency limit reached",
                    true,
                ),
                (
                    "standard",
                    ConcurrencyTier::Standard,
                    "Standard plan concurrency limit reached",
                    true,
                ),
                (
                    "plus",
                    ConcurrencyTier::Pro,
                    "Pro plan concurrency limit reached",
                    true,
                ),
                (
                    "max",
                    ConcurrencyTier::Max,
                    "Max plan concurrency limit reached",
                    false,
                ),
            ] {
                let err = too_many_requests_error(&json!({
                    "detail": {
                        "code": code,
                        "tier": wire_tier,
                        "limit": 3,
                        "message": "untrusted remote diagnostic"
                    }
                }));
                let parsed = err.downcast_ref::<AccountConcurrencyLimit>().unwrap();
                assert_eq!(parsed.operation, expected_op);
                assert_eq!(parsed.tier, Some(expected_tier));
                assert_eq!(parsed.limit, Some(3));
                let text = err.to_string();
                assert!(text.starts_with(expected_prefix), "unexpected text: {text}");
                assert!(text.contains("up to 3"), "unexpected text: {text}");
                assert_eq!(
                    text.contains("upgrade your plan"),
                    expect_upgrade,
                    "text: {text}"
                );
                assert!(!text.contains("untrusted"));
            }
        }

        // Invalid tier or out-of-range limit must fall back safely without panic or echo.
        for bad_limit in [json!(0), json!(65), json!(-1), json!("99")] {
            let err = too_many_requests_error(&json!({
                "detail": {
                    "code": "concurrent_image_limit",
                    "tier": "enterprise_secret",
                    "limit": bad_limit,
                    "message": "untrusted leak"
                }
            }));
            let parsed = err.downcast_ref::<AccountConcurrencyLimit>().unwrap();
            assert_eq!(parsed.operation, ConcurrencyOperation::Image);
            assert_eq!(parsed.tier, None);
            assert_eq!(parsed.limit, None);
            let text = err.to_string();
            assert!(!text.contains("untrusted"));
            assert!(!text.contains("enterprise_secret"));
            assert!(text.contains("Too many concurrent image generations"));
        }
    }

    #[test]
    fn user_facing_account_errors_use_astrea_ai_branding() {
        assert_eq!(
            AuthenticationRejected.to_string(),
            "Your Astrea AI session is no longer valid. Sign in again."
        );
        assert_eq!(
            InsufficientCredit.to_string(),
            "Insufficient balance. Top up your Astrea AI balance to continue."
        );
    }

    #[test]
    fn only_payment_required_is_a_typed_balance_error() {
        let error =
            check_status(reqwest::StatusCode::PAYMENT_REQUIRED, "metadata rejected").unwrap_err();
        assert!(error.is::<InsufficientCredit>());
        assert!(error.to_string().contains("Top up your Astrea AI balance"));
        for status in [
            reqwest::StatusCode::CONFLICT,
            reqwest::StatusCode::BAD_GATEWAY,
        ] {
            let error = check_status(status, "metadata rejected").unwrap_err();
            assert!(!error.is::<InsufficientCredit>());
            assert!(!error.to_string().contains("Top up"));
        }
    }

    #[test]
    fn local_ca_cannot_authorize_remote_origins_or_empty_certificate_fallback() {
        let issuer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let issuer_key = hex::encode(issuer.verifying_key().as_bytes());
        let verifier: attestation::VerifierConfig = serde_json::from_value(json!({
            "binary": "/not-installed", "binary_sha256": "11".repeat(32),
            "publisher_key": "22".repeat(32), "minimum_policy_sequence": 1
        }))
        .unwrap();
        for origin in [
            "https://api.example",
            "https://localhost.attacker.example",
            "http://127.0.0.1:9443",
            "https://127.0.0.1:9443",
        ] {
            assert!(
                PoolClient::new_with_local_relay_ca(
                    origin.into(),
                    &issuer_key,
                    SecretString::new("test-only".into()),
                    verifier.clone(),
                    b""
                )
                .is_err()
            );
        }
    }

    #[test]
    fn with_client_kind_accepts_only_desktop_or_cli() {
        let issuer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let issuer_key = hex::encode(issuer.verifying_key().as_bytes());
        let verifier: attestation::VerifierConfig = serde_json::from_value(json!({
            "binary": "/not-installed", "binary_sha256": "11".repeat(32),
            "publisher_key": "22".repeat(32), "minimum_policy_sequence": 1
        }))
        .unwrap();
        let make = || {
            PoolClient::new(
                "https://api.example".into(),
                &issuer_key,
                SecretString::new("test-only".into()),
                verifier.clone(),
            )
            .unwrap()
        };
        assert_eq!(
            make()
                .with_client_kind("desktop")
                .unwrap()
                .client_kind
                .as_deref(),
            Some("desktop")
        );
        assert_eq!(
            make()
                .with_client_kind("cli")
                .unwrap()
                .client_kind
                .as_deref(),
            Some("cli")
        );
        for invalid in ["", "web", "api_key", "DESKTOP"] {
            assert!(make().with_client_kind(invalid).is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn metadata_preferences_set_wait_and_release_unclaimed_while_preserving_client_kind() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let expected = [
                ("/api/v1/pool/image-queue", Some("wait=2")),
                ("/api/v1/pool/control", Some("release-unclaimed")),
                ("/api/v1/pool/control", None),
            ];
            for (path, prefer) in expected {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let headers = loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0);
                    req.extend_from_slice(&buf[..n]);
                    if let Some(end) = req.windows(4).position(|v| v == b"\r\n\r\n") {
                        let headers = std::str::from_utf8(&req[..end]).unwrap().to_owned();
                        let len: usize = headers
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(|v| v.parse().unwrap())
                            })
                            .unwrap();
                        if req.len() >= end + 4 + len {
                            break headers;
                        }
                    }
                };
                assert!(headers.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
                assert!(
                    headers
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("x-axiom-client-kind: desktop"))
                );
                let found_prefer = headers.lines().find_map(|l| {
                    let lower = l.to_ascii_lowercase();
                    lower.strip_prefix("prefer: ").map(str::to_owned)
                });
                assert_eq!(found_prefer.as_deref(), prefer);
                let body = r#"{"status":"ready"}"#;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let verifier: attestation::VerifierConfig = serde_json::from_value(json!({
            "binary": "/not-installed", "binary_sha256": "11".repeat(32),
            "publisher_key": "22".repeat(32), "minimum_policy_sequence": 1
        }))
        .unwrap();
        let client = PoolClient::construct(
            origin,
            &"11".repeat(32),
            SecretString::new("test-only".into()),
            verifier,
            true,
            None,
        )
        .unwrap()
        .with_client_kind("desktop")
        .unwrap();
        let cancel = CancellationToken::new();
        client
            .metadata("image-queue", json!({}), &cancel)
            .await
            .unwrap();
        client
            .metadata_with_preference("control", json!({}), &cancel, Some("release-unclaimed"))
            .await
            .unwrap();
        client
            .metadata_with_preference("control", json!({}), &cancel, None)
            .await
            .unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn an_unusable_media_prompt_is_explained_before_anything_is_reserved() {
        use axiom_pool_protocol::types::InvalidMediaPrompt;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let verifier: attestation::VerifierConfig = serde_json::from_value(json!({
            "binary": "/not-installed", "binary_sha256": "11".repeat(32),
            "publisher_key": "22".repeat(32), "minimum_policy_sequence": 1
        }))
        .unwrap();
        let client = PoolClient::construct(
            origin,
            &"11".repeat(32),
            SecretString::new("test-only".into()),
            verifier,
            true,
            None,
        )
        .unwrap();
        let limits = Limits {
            context_tokens: 8192,
            output_tokens: 1,
            input_bytes: 1024 * 1024,
            output_bytes: 64 * 1024 * 1024,
            image_pixels: 1024 * 1024,
            image_steps: 8,
            input_image_pixels: 0,
            video: None,
            deadline: now() + 120,
        };
        for (prompt, expected) in [
            (" \n".to_owned(), InvalidMediaPrompt::Blank),
            ("a".repeat(8193), InvalidMediaPrompt::TooLong),
        ] {
            let input = Input::Image {
                prompt,
                references: vec![],
                uncensored: false,
                width: 1024,
                height: 1024,
                steps: 8,
                seed: 1,
            };
            let model = "33".repeat(32);
            let cancel = CancellationToken::new();
            // A client that contacts the service would wait here for a reply.
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.prepare(&model, input, limits.clone(), None, &cancel),
            )
            .await
            .expect("the prompt must be refused locally");
            let error = result.err().unwrap();
            assert_eq!(
                error.downcast_ref::<InvalidMediaPrompt>(),
                Some(&expected),
                "{error:#}"
            );
        }
        // The account service was never contacted.
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
