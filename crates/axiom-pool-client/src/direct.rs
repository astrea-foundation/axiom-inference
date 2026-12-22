//! Operator-controlled direct SNP/NVIDIA worker client. No fixture or unchecked recipient path.
use crate::{
    VerifiedBilling, VerifiedOutput,
    attestation::{VerifiedWorker, VerifierConfig, bounded_json},
};
use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{
    GRANT_DOMAIN, PROTOCOL, SignedDocument,
    authorization::{self, ClientKey},
    crypto::RequestContext,
    frames::FrameVerifier,
    sign, strict,
    types::{
        Binding, Envelope, Grant, Input, Limits, Operation, Payload, WorkerEvidence, WorkerIdentity,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConfig {
    pub origin: String,
    pub connect_ip: Option<IpAddr>,
    pub model_manifest: String,
    #[serde(default)]
    pub issuer_key_file: PathBuf,
    /// Installed public account authority. Never selected by worker evidence.
    #[serde(default)]
    pub account: Option<AccountAuthority>,
    pub verifier: VerifierConfig,
    #[serde(default)]
    pub vision: bool,
    #[serde(default)]
    pub tools: bool,
    #[serde(default)]
    pub image_generation: bool,
    #[serde(default = "default_chat")]
    pub chat: bool,
    #[serde(default)]
    pub video_generation: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub video_multi_aspect: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub video_presets: Vec<axiom_pool_protocol::video::VideoPreset>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reference_webp: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub binary_exchange: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub image_quality_modes: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub image_ultra_enabled: bool,
}

fn default_chat() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountAuthority {
    pub origin: String,
    pub issuer_key: String,
    pub chat_price: Option<axiom_pool_protocol::pricing::Price>,
    pub video_price: Option<axiom_pool_protocol::pricing::Price>,
    pub image_price: axiom_pool_protocol::pricing::Price,
    pub maximum_charge_microusd: u64,
}

impl DirectConfig {
    /// Verify a publisher-signed direct client config update against this
    /// installed config's pinned offline publisher key, account authority and
    /// policy sequence floor, returning the parsed document and merged config.
    pub fn effective_video_presets(&self) -> Vec<axiom_pool_protocol::video::VideoPreset> {
        axiom_pool_protocol::video::VideoPreset::effective(
            self.video_generation,
            self.video_multi_aspect,
            &self.video_presets,
        )
    }

    pub fn supports_video_preset(&self, preset: axiom_pool_protocol::video::VideoPreset) -> bool {
        self.video_generation
            && (preset == axiom_pool_protocol::video::VideoPreset::H3Ref2va768V1
                || self.effective_video_presets().contains(&preset))
    }

    pub fn apply_signed_update(
        &self,
        doc: &SignedDocument,
        minimum_sequence: u64,
        now: u64,
        permit_expired_for_rollback: bool,
    ) -> Result<(
        axiom_pool_protocol::direct_config::DirectClientConfigDocument,
        Self,
    )> {
        let installed_account = self
            .account
            .as_ref()
            .context("signed direct config updates require installed account authority")?;
        let parsed = axiom_pool_protocol::direct_config::verify_direct_client_config(
            doc,
            &self.verifier.publisher_key,
            minimum_sequence,
            now,
            permit_expired_for_rollback,
        )?;
        ensure!(
            parsed.account_origin == installed_account.origin
                && parsed.account_issuer_key == installed_account.issuer_key,
            "signed direct config cannot change installed account authority"
        );
        ensure!(
            parsed.minimum_policy_sequence >= self.verifier.minimum_policy_sequence,
            "signed direct config cannot lower minimum policy sequence"
        );
        let mut updated = self.clone();
        updated.origin = parsed.origin.clone();
        updated.connect_ip = parsed.connect_ip;
        updated.model_manifest = parsed.model_manifest.clone();
        updated.verifier.minimum_policy_sequence = self
            .verifier
            .minimum_policy_sequence
            .max(parsed.minimum_policy_sequence);
        updated.chat = parsed.chat;
        updated.vision = parsed.vision;
        updated.tools = parsed.tools;
        updated.image_generation = parsed.image_generation;
        updated.video_generation = parsed.video_generation;
        updated.video_multi_aspect = parsed.video_multi_aspect;
        updated.video_presets = parsed.video_presets.clone();
        updated.reference_webp = parsed.reference_webp;
        updated.binary_exchange = parsed.binary_exchange;
        updated.image_quality_modes = parsed.image_quality_modes;
        updated.image_ultra_enabled = parsed.image_ultra_enabled;
        updated.account = Some(AccountAuthority {
            origin: installed_account.origin.clone(),
            issuer_key: installed_account.issuer_key.clone(),
            chat_price: parsed.chat_price.clone(),
            video_price: parsed.video_price.clone(),
            image_price: parsed.image_price.clone(),
            maximum_charge_microusd: parsed.maximum_charge_microusd,
        });
        DirectClient::validate_config(&updated)?;
        Ok((parsed, updated))
    }
}

/// Caller identity is carried into the signed account grant and final receipt.
/// Omitting it preserves the standalone client's fresh random identity.
#[derive(Clone, Copy, Default)]
pub struct ExecutionOptions<'a> {
    pub pinned: Option<&'a VerifiedWorker>,
    pub request_id: Option<&'a str>,
    pub image_queue_deadline: Option<tokio::time::Instant>,
    pub video_queue_deadline: Option<tokio::time::Instant>,
}

const fn execution_deadline_limit(operation: Operation) -> u64 {
    match operation {
        Operation::Video => 480,
        Operation::Image => 300,
        Operation::Chat => 180,
    }
}

const fn is_long_media_execution(operation: Operation, deadline: u64, now_secs: u64) -> bool {
    matches!(operation, Operation::Video)
        || (matches!(operation, Operation::Image) && deadline > now_secs.saturating_add(180))
}

fn execution_proof_horizon(operation: Operation, deadline: u64, now_secs: u64) -> u64 {
    if is_long_media_execution(operation, deadline, now_secs) {
        deadline.min(now_secs.saturating_add(90))
    } else {
        deadline
    }
}
const fn exchange_proof_floor(long_media: bool, deadline: u64, now_secs: u64) -> u64 {
    if long_media {
        now_secs.saturating_add(5)
    } else {
        deadline
    }
}

fn execution_request_id(value: Option<&str>) -> Result<String> {
    match value {
        Some(value) => {
            axiom_pool_protocol::hex_bytes(value, 16).context("invalid direct request identity")?;
            Ok(value.to_owned())
        }
        None => Ok(axiom_pool_protocol::random_id()),
    }
}

pub struct DirectClient {
    config: DirectConfig,
    account: Option<crate::PoolClient>,
    connection: tokio::sync::RwLock<Option<(VerifiedWorker, Arc<reqwest::Client>)>>,
    verification_lock: tokio::sync::Mutex<()>,
    admission: tokio::sync::RwLock<Option<(WorkerIdentity, u64)>>,
    renewal_lock: tokio::sync::Mutex<()>,
    epoch: std::sync::atomic::AtomicU64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct DirectTimings {
    pub verification_ms: u64,
    pub admission_ms: u64,
    pub first_frame_ms: Option<u64>,
    pub first_reasoning_ms: Option<u64>,
    pub first_text_ms: Option<u64>,
    pub total_ms: u64,
    pub proof_reused: bool,
    pub admission_reused: bool,
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

#[derive(Debug)]
pub enum CapacityUnavailable {
    Preparation,
    QueuedImage,
    QueuedVideo,
    Exchange,
}

/// The verified worker explicitly refused `/v1/exchange` at the HTTP boundary
/// (for example while quarantined, draining, or unleased). Callers must not
/// replay automatically and must not misreport this as failed attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExchangeRejected {
    pub status: u16,
}
impl std::fmt::Display for ExchangeRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AstreaAI worker refused exchange (HTTP {})", self.status)
    }
}
impl std::error::Error for ExchangeRejected {}

/// The verified worker returned HTTP 403 after the client upload elapsed
/// past the DPoP proof or grant freshness window. Callers must not replay
/// automatically and must not claim inference was not started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadExpired {
    pub elapsed_secs: u64,
}
impl std::fmt::Display for UploadExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AstreaAI request upload expired after {}s before acceptance",
            self.elapsed_secs
        )
    }
}
impl std::error::Error for UploadExpired {}

/// A head-of-line poll already waited for capacity. Repeat the authenticated
/// check promptly, keeping the usual capacity error and admission deadline.
#[derive(Debug)]
pub struct QueueRecheck;
impl std::fmt::Display for QueueRecheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("media queue recheck requested")
    }
}
impl std::error::Error for QueueRecheck {}

#[derive(Debug, PartialEq, Eq)]
pub enum QueueStatus {
    Disabled,
    Ready,
    Waiting {
        recheck: bool,
        position: Option<u16>,
        estimated_wait_seconds: Option<u32>,
    },
}

impl QueueStatus {
    fn from_metadata(value: &serde_json::Value) -> Result<Self> {
        if value.is_null() {
            return Ok(Self::Disabled);
        }
        match value["status"].as_str() {
            Some("ready") => Ok(Self::Ready),
            Some("waiting") => Ok(Self::Waiting {
                recheck: value["recheck"].as_bool() == Some(true),
                position: value["position"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n > 0),
                estimated_wait_seconds: value["estimated_wait_seconds"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0),
            }),
            _ => anyhow::bail!("invalid media queue response"),
        }
    }

    pub fn turn(self, waiting: CapacityUnavailable) -> Result<bool> {
        match self {
            Self::Disabled => Ok(false),
            Self::Ready => Ok(true),
            Self::Waiting { recheck: true, .. } => {
                Err(anyhow::Error::new(waiting).context(QueueRecheck))
            }
            Self::Waiting { .. } => Err(waiting.into()),
        }
    }
}
impl std::fmt::Display for CapacityUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AstreaAI capacity unavailable")
    }
}
impl std::error::Error for CapacityUnavailable {}

async fn before_queue_expiry<T>(
    operation: Operation,
    deadline: Option<tokio::time::Instant>,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match deadline {
        Some(until) => tokio::time::timeout_at(until, work).await.map_err(|_| {
            if operation == Operation::Video {
                CapacityUnavailable::QueuedVideo
            } else {
                CapacityUnavailable::QueuedImage
            }
        })?,
        None => work.await,
    }
}

async fn public_challenge(
    client: &reqwest::Client,
    transport: &str,
    challenge: &str,
) -> Result<reqwest::Response> {
    // This is a public nonce lookup, before any input/grant is sent. Retry only
    // explicit backpressure, with a bounded stagger; never retry inference.
    for attempt in 0..5u32 {
        let response = client
            .post(format!("{transport}/v1/attestation"))
            .json(&json!({"challenge":challenge}))
            .send()
            .await?;
        if matches!(response.status().as_u16(), 429 | 503) {
            if attempt == 4 {
                return Err(CapacityUnavailable::Preparation.into());
            }
            drop(response);
            tokio::time::sleep(Duration::from_millis(
                (1u64 << attempt) * 1000 + u64::from(rand::random::<u16>() % 500),
            ))
            .await;
        } else {
            return Ok(response.error_for_status()?);
        }
    }
    unreachable!("bounded public preparation")
}
fn check_exchange_response_at(
    response: reqwest::Response,
    upload_elapsed: Duration,
    grant_expires_at: u64,
    now_secs: u64,
    binary_exchange: bool,
) -> Result<reqwest::Response> {
    if matches!(response.status().as_u16(), 429 | 503) {
        // Dispatch is ambiguous at the transport boundary. This error
        // never asserts that inference was not started and never retries.
        return Err(CapacityUnavailable::Exchange.into());
    }
    if response.status() == reqwest::StatusCode::FORBIDDEN {
        let proof_threshold = Duration::from_secs(if binary_exchange { 115 } else { 55 });
        if now_secs >= grant_expires_at || upload_elapsed >= proof_threshold {
            return Err(UploadExpired {
                elapsed_secs: upload_elapsed.as_secs(),
            }
            .into());
        }
        return Err(ExchangeRejected { status: 403 }.into());
    }
    Ok(response.error_for_status()?)
}

#[derive(Serialize)]
struct Lease<'a> {
    protocol: &'a str,
    worker: &'a WorkerIdentity,
    expires_at: u64,
    max_sequences: u32,
    token_budget: u32,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn route(
    builder: reqwest::ClientBuilder,
    origin: &str,
    connect_ip: Option<IpAddr>,
) -> Result<reqwest::ClientBuilder> {
    let Some(ip) = connect_ip else {
        return Ok(builder);
    };
    let url = reqwest::Url::parse(origin)?;
    let host = url
        .domain()
        .context("IP routing requires a logical DNS origin")?;
    Ok(builder.resolve(
        host,
        SocketAddr::new(ip, url.port_or_known_default().unwrap_or(443)),
    ))
}

async fn admit(
    client: &reqwest::Client,
    transport: &str,
    lease: &axiom_pool_protocol::SignedDocument,
) -> Result<()> {
    // Only the operator lease is repeated. Each attempt runs the guest's
    // full checks; no grant, prompt, or inference ciphertext is sent.
    for attempt in 0..3 {
        let response = client
            .post(format!("{transport}/v1/admission"))
            .json(lease)
            .send()
            .await?;
        let status = response.status();
        drop(response);
        if status.is_success() {
            return Ok(());
        }
        if matches!(status.as_u16(), 429 | 503) && attempt == 2 {
            return Err(CapacityUnavailable::Preparation.into());
        }
        ensure!(
            matches!(status.as_u16(), 403 | 429 | 503) && attempt < 2,
            "worker rejected local full attestation or admission"
        );
        // Guest-side full appraisal fetches AMD collateral too. Its current
        // measured verifier rejects a throttled fetch, so allow the vendor's
        // observed ten-second window before resubmitting this public lease.
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    unreachable!("bounded admission attempts return on the final response")
}

async fn submit_receipt(
    account: &crate::PoolClient,
    receipt: &axiom_pool_protocol::SignedDocument,
    cancel: &CancellationToken,
) -> bool {
    let Ok(payload) = serde_json::to_value(receipt) else {
        return false;
    };
    for attempt in 0..3u32 {
        if cancel.is_cancelled() {
            return false;
        }
        match tokio::time::timeout(
            Duration::from_secs(5),
            account.metadata("receipts", payload.clone(), cancel),
        )
        .await
        {
            Ok(Ok(value)) => return value["accepted"] == true,
            Ok(Err(error)) if error.is::<crate::AuthenticationRejected>() => return false,
            Ok(Err(_)) | Err(_) => {
                if attempt < 2 {
                    tokio::select! {
                        () = cancel.cancelled() => return false,
                        () = tokio::time::sleep(Duration::from_millis(250 * (1u64 << attempt))) => {}
                    }
                }
            }
        }
    }
    false
}

impl DirectClient {
    pub fn validate_config(config: &DirectConfig) -> Result<()> {
        axiom_pool_protocol::video::VideoPreset::validate_configured(
            config.video_generation,
            config.video_multi_aspect,
            &config.video_presets,
        )?;
        ensure!(
            !config.reference_webp || config.image_generation || config.video_generation,
            "WebP references require image or video generation"
        );
        ensure!(
            !config.image_quality_modes || config.image_generation,
            "image quality modes require image generation"
        );
        ensure!(
            !config.image_ultra_enabled || config.image_quality_modes,
            "image ultra mode requires image quality modes"
        );
        axiom_pool_protocol::origin(&config.origin, false)?;
        axiom_pool_protocol::hex_bytes(&config.model_manifest, 32)?;
        if let Some(account) = &config.account {
            axiom_pool_protocol::origin(&account.origin, false)?;
            axiom_pool_protocol::hex_bytes(&account.issuer_key, 32)?;
            if config.chat {
                account
                    .chat_price
                    .as_ref()
                    .context("chat price required")?
                    .validate()?;
            }
            if config.video_generation {
                let video_price = account
                    .video_price
                    .as_ref()
                    .context("video price required")?;
                video_price.validate_video()?;
            }
            account.image_price.validate()?;
            ensure!(
                config.issuer_key_file.as_os_str().is_empty(),
                "account mode must not hold an operator issuer key"
            );
            ensure!(
                account.maximum_charge_microusd <= axiom_pool_protocol::pricing::MAX_MONEY,
                "invalid account spending ceiling"
            );
        } else {
            ensure!(
                config.issuer_key_file.is_absolute(),
                "absolute operator key path required"
            );
        }
        Ok(())
    }
    pub fn new(config: DirectConfig) -> Result<Self> {
        ensure!(
            config.account.is_none(),
            "account mode requires an authenticated credential"
        );
        Self::construct(config, None)
    }
    pub fn new_account(config: DirectConfig, credential: secrecy::SecretString) -> Result<Self> {
        Self::validate_config(&config)?;
        let authority = config
            .account
            .as_ref()
            .context("installed account authority required")?;
        let account = crate::PoolClient::new(
            authority.origin.clone(),
            &authority.issuer_key,
            credential,
            config.verifier.clone(),
        )?
        .with_maximum_charge(authority.maximum_charge_microusd)?;
        Self::construct(config, Some(account))
    }
    /// Keep the same signing key, request and deadlines across bearer rotations.
    pub fn with_account_credential_source(
        mut self,
        source: std::sync::Arc<dyn crate::AccountCredentialSource>,
    ) -> Self {
        if let Some(account) = &mut self.account {
            account.credential = crate::PoolCredential::Managed(source);
        }
        self
    }

    /// Attach a bounded native client surface header to control-plane requests.
    pub fn with_account_client_kind(mut self, client_kind: impl Into<String>) -> Result<Self> {
        let kind = client_kind.into();
        if let Some(account) = self.account.take() {
            self.account = Some(account.with_client_kind(kind)?);
        }
        Ok(self)
    }

    fn construct(config: DirectConfig, account: Option<crate::PoolClient>) -> Result<Self> {
        Self::validate_config(&config)?;
        Ok(Self {
            config,
            account,
            connection: tokio::sync::RwLock::new(None),
            verification_lock: tokio::sync::Mutex::new(()),
            admission: tokio::sync::RwLock::new(None),
            renewal_lock: tokio::sync::Mutex::new(()),
            epoch: std::sync::atomic::AtomicU64::new(0),
        })
    }
    /// Installed or publisher-updated direct configuration bound to this client.
    pub fn config(&self) -> &DirectConfig {
        &self.config
    }
    /// Public, independently verified hardware and signed release material.
    pub async fn public_evidence(&self) -> Option<serde_json::Value> {
        self.connection
            .read()
            .await
            .as_ref()
            .and_then(|(worker, _)| worker.public_evidence())
    }
    pub async fn invalidate(&self) {
        self.invalidate_connection(None).await;
    }

    async fn invalidate_connection(&self, failed: Option<&Arc<reqwest::Client>>) {
        let mut slot = self.connection.write().await;
        if let Some(failed) = failed
            && !slot
                .as_ref()
                .is_some_and(|(_, current)| Arc::ptr_eq(current, failed))
        {
            return;
        }
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        *slot = None;
        *self.admission.write().await = None;
    }

    // Only errors from the pinned worker transport reach this boundary.
    // Account requests, HTTP statuses, caller callbacks and cancellation do not.
    async fn transport_result<T>(
        &self,
        client: &Arc<reqwest::Client>,
        result: reqwest::Result<T>,
    ) -> Result<T> {
        if result
            .as_ref()
            .is_err_and(|error| !error.is_builder() && !error.is_status())
        {
            self.invalidate_connection(Some(client)).await;
        }
        Ok(result?)
    }

    async fn verified_until(
        &self,
        deadline: u64,
        cancel: &CancellationToken,
    ) -> Result<(VerifiedWorker, Arc<reqwest::Client>, bool)> {
        // A usable proof never waits behind an independent background refresh.
        if let Some((worker, client)) = self.connection.read().await.as_ref()
            && worker.expires_at() > deadline.saturating_add(5)
        {
            return Ok((worker.clone(), client.clone(), true));
        }
        let _refresh = self.verification_lock.lock().await;
        if let Some((worker, client)) = self.connection.read().await.as_ref()
            && worker.expires_at() > deadline.saturating_add(5)
        {
            return Ok((worker.clone(), client.clone(), true));
        }
        let epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        let result = self.verify_fresh(cancel).await;
        let mut slot = self.connection.write().await;
        ensure!(
            self.epoch.load(std::sync::atomic::Ordering::Acquire) == epoch,
            "verification invalidated during refresh"
        );
        match result {
            Ok((worker, client)) => {
                ensure!(
                    worker.expires_at() > deadline,
                    "fresh proof cannot cover request deadline"
                );
                let client = Arc::new(client);
                *slot = Some((worker.clone(), client.clone()));
                Ok((worker, client, false))
            }
            Err(error) => {
                *slot = None;
                Err(error)
            }
        }
    }
    async fn verify_fresh(
        &self,
        cancel: &CancellationToken,
    ) -> Result<(VerifiedWorker, reqwest::Client)> {
        let cfg = &self.config;
        let transport = &cfg.origin;
        let challenge = axiom_pool_protocol::random_challenge();
        // This client is deliberately scoped to one public challenge request.
        // It is never used to send a grant, prompt, key, or inference ciphertext.
        let bootstrap = route(reqwest::Client::builder(), &cfg.origin, cfg.connect_ip)?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(70))
            .build()?;
        let response = public_challenge(&bootstrap, transport, &challenge).await?;
        let value = bounded_json(response, 8 * 1024 * 1024).await?;
        drop(bootstrap);
        let evidence: WorkerEvidence = strict::decode(&serde_json::to_vec(&value)?)?;
        let expected: WorkerIdentity =
            strict::decode(&serde_json::to_vec(&evidence.document["worker"])?)?;
        ensure!(
            expected.evidence_profile == "axiom-snp-nvidia-v1"
                && expected.logical_origin == cfg.origin
                && expected.model_manifest == cfg.model_manifest,
            "unexpected direct recipient"
        );
        let tls = STANDARD.decode(
            evidence.document["tls_certificate"]
                .as_str()
                .context("CPU-bound TLS certificate missing")?,
        )?;
        ensure!(
            !tls.is_empty() && tls.len() <= 16 * 1024,
            "TLS certificate limit"
        );
        let client = route(reqwest::Client::builder(), &cfg.origin, cfg.connect_ip)?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_der(&tls)?)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(600))
            .build()?;
        let public_evidence = serde_json::to_value(&evidence)?;
        let verified = cfg
            .verifier
            .verify(
                &client,
                evidence,
                &challenge,
                &expected,
                cfg.verifier.minimum_policy_sequence,
                cancel,
            )
            .await?;
        ensure!(
            !cfg.vision || verified.supports("vision"),
            "vision is not authorized by the signed workload release"
        );
        ensure!(
            !cfg.tools || verified.supports("tools"),
            "tools are not authorized by the signed workload release"
        );
        Ok((verified.with_public_evidence(public_evidence), client))
    }
    pub async fn probe(&self, cancel: &CancellationToken) -> Result<VerifiedWorker> {
        tokio::select! { _=cancel.cancelled()=>anyhow::bail!("cancelled"),
        result=self.verified_until(now()+180,cancel)=>Ok(result?.0) }
    }
    /// Prewarm the same bounded attestation and admission used by inference.
    /// This performs no inference and does not create a request grant.
    pub async fn prepare(&self, cancel: &CancellationToken) -> Result<VerifiedWorker> {
        self.prepare_until(now() + 180, cancel).await
    }
    /// Check the account controller's waiting position before obtaining an
    /// execution grant. Only routing and request identity leave the client.
    pub async fn image_queue_turn(
        &self,
        request_id: &str,
        wait_until: u64,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        self.image_queue_status(request_id, wait_until, cancel)
            .await?
            .turn(CapacityUnavailable::QueuedImage)
    }

    pub async fn image_queue_status(
        &self,
        request_id: &str,
        wait_until: u64,
        cancel: &CancellationToken,
    ) -> Result<QueueStatus> {
        self.media_queue_status("image-queue", request_id, wait_until, cancel)
            .await
    }

    pub async fn video_queue_turn(
        &self,
        request_id: &str,
        wait_until: u64,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        self.video_queue_status(request_id, wait_until, cancel)
            .await?
            .turn(CapacityUnavailable::QueuedVideo)
    }
    pub async fn video_queue_status(
        &self,
        request_id: &str,
        wait_until: u64,
        cancel: &CancellationToken,
    ) -> Result<QueueStatus> {
        self.media_queue_status("video-queue", request_id, wait_until, cancel)
            .await
    }
    async fn media_queue_status(
        &self,
        route: &str,
        request_id: &str,
        wait_until: u64,
        cancel: &CancellationToken,
    ) -> Result<QueueStatus> {
        let Some(account) = &self.account else {
            return Ok(QueueStatus::Disabled);
        };
        let value = tokio::time::timeout(
            Duration::from_secs(10),
            account.metadata(
                route,
                json!({
                    "request_id": request_id,
                    "model_manifest": self.config.model_manifest,
                    "logical_origin": self.config.origin,
                    "client_key": ClientKey::from_signing(&account.key),
                    "wait_until": wait_until,
                }),
                cancel,
            ),
        )
        .await
        .map_err(|_| CapacityUnavailable::Preparation)??;
        QueueStatus::from_metadata(&value)
    }
    pub async fn cancel_image_queue(&self, request_id: &str) {
        self.cancel_media_queue("image-queue/cancel", request_id)
            .await;
    }
    pub async fn cancel_video_queue(&self, request_id: &str) {
        self.cancel_media_queue("video-queue/cancel", request_id)
            .await;
    }
    async fn cancel_media_queue(&self, route: &str, request_id: &str) {
        if let Some(account) = &self.account {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                account.metadata(
                    route,
                    json!({"request_id": request_id}),
                    &CancellationToken::new(),
                ),
            )
            .await;
        }
    }
    /// Renew with thirty seconds of extra headroom before a foreground request
    /// would have to wait. This sends only public evidence and admission.
    pub async fn prewarm(&self, cancel: &CancellationToken) -> Result<VerifiedWorker> {
        self.prepare_until(now() + 210, cancel).await
    }
    async fn prepare_until(
        &self,
        deadline: u64,
        cancel: &CancellationToken,
    ) -> Result<VerifiedWorker> {
        tokio::select! {_=cancel.cancelled()=>anyhow::bail!("cancelled"),result=async{
            let (worker,client,_)=self.verified_until(deadline,cancel).await?;
            if self.account.is_none() { self.ensure_admitted(&worker,&client,deadline).await?; } Ok(worker)
        }=>result}
    }
    fn issuer(&self) -> Result<ed25519_dalek::SigningKey> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                self.config.issuer_key_file.metadata()?.permissions().mode() & 0o077 == 0,
                "private operator issuer key permissions required"
            );
        }
        #[cfg(not(unix))]
        anyhow::bail!("direct operator mode requires protected Unix key storage");
        let pem = Zeroizing::new(std::fs::read_to_string(&self.config.issuer_key_file)?);
        Ok(ed25519_dalek::SigningKey::from_pkcs8_pem(&pem)?)
    }
    async fn ensure_admitted(
        &self,
        worker: &VerifiedWorker,
        client: &Arc<reqwest::Client>,
        deadline: u64,
    ) -> Result<bool> {
        let covers = |value: &Option<(WorkerIdentity, u64)>| {
            value.as_ref().is_some_and(|(identity, expiry)| {
                identity == worker.identity() && *expiry > deadline.saturating_add(5)
            })
        };
        if covers(&*self.admission.read().await) {
            return Ok(true);
        }
        let _renew = self.renewal_lock.lock().await;
        if covers(&*self.admission.read().await) {
            return Ok(true);
        }
        let epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        let maximum = worker.expires_at().min(now() + 240);
        // Align public lease expiries so the worker can coalesce self appraisal
        // across customers. Never shorten coverage below the request deadline.
        let rounded = maximum - maximum % 10;
        let expiry = if rounded > deadline.saturating_add(5) {
            rounded
        } else {
            maximum
        };
        let lease = sign(
            &Lease {
                protocol: PROTOCOL,
                worker: worker.identity(),
                expires_at: expiry,
                max_sequences: if worker.supports("video") && !worker.supports("chat") {
                    2
                } else {
                    4
                },
                token_budget: 65536,
            },
            &self.issuer()?,
            "axiom-pool-admission-v1",
        )?;
        let result = admit(client, &self.config.origin, &lease).await;
        if result.as_ref().is_err_and(|error| {
            error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(|error| !error.is_builder() && !error.is_status())
        }) {
            self.invalidate_connection(Some(client)).await;
            return result.map(|()| false);
        }
        let mut slot = self.admission.write().await;
        ensure!(
            self.epoch.load(std::sync::atomic::Ordering::Acquire) == epoch,
            "admission invalidated during renewal"
        );
        if let Err(error) = result {
            *slot = None;
            return Err(error);
        }
        ensure!(expiry > deadline, "admission cannot cover request deadline");
        *slot = Some((worker.identity().clone(), expiry));
        Ok(false)
    }
    pub async fn execute_with<F, Fut>(
        &self,
        input: Input,
        limits: Limits,
        pinned: Option<&VerifiedWorker>,
        on_frame: F,
        cancel: CancellationToken,
    ) -> Result<(VerifiedWorker, VerifiedOutput)>
    where
        F: FnMut(axiom_pool_protocol::frames::Frame) -> Fut + Send,
        Fut: std::future::Future<Output = Result<()>> + Send,
    {
        self.execute_with_options(
            input,
            limits,
            ExecutionOptions {
                pinned,
                ..ExecutionOptions::default()
            },
            on_frame,
            cancel,
        )
        .await
    }

    pub async fn execute_with_options<F, Fut>(
        &self,
        input: Input,
        limits: Limits,
        options: ExecutionOptions<'_>,
        on_frame: F,
        cancel: CancellationToken,
    ) -> Result<(VerifiedWorker, VerifiedOutput)>
    where
        F: FnMut(axiom_pool_protocol::frames::Frame) -> Fut + Send,
        Fut: std::future::Future<Output = Result<()>> + Send,
    {
        let media = matches!(input.operation(), Operation::Image | Operation::Video);
        let reservation = tokio::sync::Mutex::new(None::<String>);
        let result = tokio::select! { _=cancel.cancelled()=>Err(anyhow::anyhow!("cancelled")),
        result=self.execute_inner(input,limits,options,on_frame,&cancel,&reservation)=>result };
        if result.is_err()
            && let (Some(account), Some(id)) = (&self.account, reservation.lock().await.as_ref())
        {
            // On a failed exchange, release an unclaimed media hold without
            // requesting a sampler stop. Only Stop should fence a claimed render.
            // Older controllers ignore Prefer and retain their previous behavior.
            let preference = (media && !cancel.is_cancelled()).then_some("release-unclaimed");
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                account.metadata_with_preference(
                    "control",
                    json!({"reservation_id":id,"action":"cancel"}),
                    &CancellationToken::new(),
                    preference,
                ),
            )
            .await;
        }
        result
    }
    async fn execute_inner<F, Fut>(
        &self,
        input: Input,
        limits: Limits,
        options: ExecutionOptions<'_>,
        mut on_frame: F,
        cancel: &CancellationToken,
        reservation: &tokio::sync::Mutex<Option<String>>,
    ) -> Result<(VerifiedWorker, VerifiedOutput)>
    where
        F: FnMut(axiom_pool_protocol::frames::Frame) -> Fut + Send,
        Fut: std::future::Future<Output = Result<()>> + Send,
    {
        let started = Instant::now();
        let mut timings = DirectTimings::default();
        limits.validate(now())?;
        let request_id = execution_request_id(options.request_id)?;
        input.validate_reasoning()?;
        input.validate_media_prompt()?;
        let operation = input.operation();
        let video_operation = operation == Operation::Video;
        if let Input::Video { preset, .. } = &input {
            ensure!(
                self.config.supports_video_preset(*preset),
                "requested video preset unavailable on this worker"
            );
        }
        let image_operation = operation == Operation::Image;
        let started_secs = now();
        ensure!(
            limits.deadline <= started_secs.saturating_add(execution_deadline_limit(operation)),
            "direct execution deadline exceeds limit"
        );
        let long_media = is_long_media_execution(operation, limits.deadline, started_secs);
        let proof_horizon = execution_proof_horizon(operation, limits.deadline, started_secs);
        ensure!(
            options.image_queue_deadline.is_none() || image_operation && self.account.is_some(),
            "invalid image queue offer"
        );
        ensure!(
            options.video_queue_deadline.is_none() || video_operation && self.account.is_some(),
            "invalid video queue offer"
        );
        let queue_deadline = options
            .image_queue_deadline
            .or(options.video_queue_deadline);
        let (mut verified, client, reused) = before_queue_expiry(
            operation,
            queue_deadline,
            self.verified_until(proof_horizon, cancel),
        )
        .await?;
        ensure!(
            !video_operation || self.config.video_generation && verified.supports("video"),
            "video capability required"
        );
        ensure!(
            operation != Operation::Chat || self.config.chat && verified.supports("chat"),
            "chat capability required"
        );
        timings.verification_ms = elapsed_ms(started);
        timings.proof_reused = reused;
        ensure!(
            !image_operation || (self.config.image_generation && verified.supports("image")),
            "image generation requires installed and signed authorization"
        );
        let has_images = matches!(&input, Input::Chat { messages, .. }
            if messages.iter().any(|message| !message.images.is_empty()));
        ensure!(
            !has_images || (self.config.vision && verified.supports("vision")),
            "vision requires installed capability and fresh signed workload authorization"
        );
        let tool_names = match &input {
            Input::Chat { tools, .. } => axiom_pool_protocol::tools::definitions(tools)?,
            _ => Default::default(),
        };
        let has_tools = matches!(&input,Input::Chat{messages,..} if messages.iter().any(|m| !m.tool_calls.is_empty() || m.tool_call_id.is_some()))
            || !tool_names.is_empty();
        ensure!(
            !has_tools || (self.config.tools && verified.supports("tools")),
            "tools require installed and signed authorization"
        );
        let expected = verified.identity().clone();
        if let Some(previous) = options.pinned {
            ensure!(
                previous.identity() == &expected,
                "direct worker changed; fresh session required"
            );
        }
        let cfg = &self.config;
        let transport = &cfg.origin;
        let admission_started = Instant::now();
        if self.account.is_none() {
            timings.admission_reused = self
                .ensure_admitted(&verified, &client, proof_horizon)
                .await?;
        }
        let key = if let Some(account) = &self.account {
            account.key.clone()
        } else {
            loop {
                if let Ok(k) =
                    p256::ecdsa::SigningKey::from_bytes((&rand::random::<[u8; 32]>()).into())
                {
                    break k;
                }
            }
        };
        let (grant, grant_doc) = if let Some(account) = &self.account {
            let key = ClientKey::from_signing(&key);
            let mut request = json!({
                "request_id":request_id,"model_manifest":cfg.model_manifest,
                "operation":operation,"limits":limits,
                "client_key":key,"challenge":axiom_pool_protocol::random_challenge(),
                "preferred_worker":expected,"include_evidence":false
            });
            if queue_deadline.is_some() {
                request[if video_operation {
                    "require_video_queue"
                } else {
                    "require_image_queue"
                }] = json!(true);
            }
            let value = before_queue_expiry(
                operation,
                queue_deadline,
                account.metadata("reserve", request, cancel),
            )
            .await?;
            let ticket: axiom_pool_protocol::types::Ticket = axiom_pool_protocol::verify(
                &serde_json::from_value::<SignedDocument>(value["ticket"].clone())?,
                &account.issuer_key,
                axiom_pool_protocol::TICKET_DOMAIN,
            )?;
            *reservation.lock().await = Some(ticket.binding.reservation_id.clone());
            ensure!(
                ticket.protocol == PROTOCOL
                    && ticket.expires_at > now()
                    && ticket.binding.worker == expected
                    && ticket.binding.request_id == request_id
                    && ticket.binding.client_jkt == key.thumbprint()?
                    && ticket.binding.limits == limits
                    && ticket.binding.operation == operation,
                "account reservation binding differs from the verified request"
            );
            let value = account
                .metadata(
                    "grants",
                    json!({"reservation_id":ticket.binding.reservation_id}),
                    cancel,
                )
                .await?;
            let doc: SignedDocument = serde_json::from_value(value["grant"].clone())?;
            let grant: Grant =
                axiom_pool_protocol::verify(&doc, &account.issuer_key, GRANT_DOMAIN)?;
            grant.validate(&account.origin, &expected, now(), false)?;
            let authority = cfg.account.as_ref().context("account authority missing")?;
            let price = match operation {
                Operation::Chat => authority.chat_price.as_ref(),
                Operation::Image => Some(&authority.image_price),
                Operation::Video => authority.video_price.as_ref(),
            }
            .context("installed price required")?;
            ensure!(
                grant.binding == ticket.binding
                    && grant.pricing.as_ref() == Some(price)
                    && grant.max_charge_microusd <= authority.maximum_charge_microusd,
                "unaccepted account price or grant binding"
            );
            (grant, doc)
        } else {
            let binding = Binding {
                account: axiom_pool_protocol::random_id(),
                account_session: axiom_pool_protocol::random_id(),
                client_jkt: ClientKey::from_signing(&key).thumbprint()?,
                request_id,
                attempt_id: axiom_pool_protocol::random_id(),
                reservation_id: axiom_pool_protocol::random_id(),
                fencing: 1,
                worker: expected.clone(),
                grant_jti: axiom_pool_protocol::random_id(),
                operation,
                limits,
            };
            let grant = Grant {
                protocol: PROTOCOL.into(),
                issuer: cfg.origin.clone(),
                audience: axiom_pool_protocol::AUDIENCE.into(),
                issued_at: now(),
                expires_at: now() + 120,
                binding: binding.clone(),
                price_version: "pool-free-preview-v1".into(),
                max_charge_microusd: 0,
                pricing: None,
            };
            grant.validate(&cfg.origin, &expected, now(), false)?;
            let doc = sign(&grant, &self.issuer()?, GRANT_DOMAIN)?;
            (grant, doc)
        };
        timings.admission_ms = elapsed_ms(admission_started);
        let binding = grant.binding.clone();
        input.validate(&binding)?;
        let expected_input_pixels: u64 = match &input {
            Input::Chat { messages, .. } => messages
                .iter()
                .flat_map(|message| &message.images)
                .map(|image| image.pixels())
                .sum(),
            Input::Image { references, .. } | Input::Video { references, .. } => {
                references.iter().map(|image| image.pixels()).sum()
            }
        };
        let token = Zeroizing::new(serde_json::to_string(&grant_doc)?);
        let exact_binding = serde_json::to_string(&binding)?;
        let payload = Zeroizing::new(serde_json::to_string(&Payload {
            binding: exact_binding.clone(),
            input,
        })?);
        let proof_issued_at = Instant::now();
        let proof = authorization::proof(
            &key,
            &token,
            &format!("{}/v1/exchange", cfg.origin),
            &expected.encryption_key,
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
        ensure!(
            verified.expires_at()
                > exchange_proof_floor(long_media, grant.binding.limits.deadline, now()),
            "fresh evidence required for the complete bounded request"
        );
        let (wire, context, response) = if cfg.binary_exchange {
            let (wire_body, wire, context) =
                RequestContext::seal_binary(&expected.encryption_key, &plaintext)?;
            let response = client
                .post(format!("{transport}/v1/exchange"))
                .header(
                    reqwest::header::CONTENT_TYPE,
                    axiom_pool_protocol::crypto::BINARY_EXCHANGE_CONTENT_TYPE,
                )
                .body(wire_body)
                .send()
                .await;
            let response = self.transport_result(&client, response).await?;
            (wire, context, response)
        } else {
            let (sealed, context) = RequestContext::seal(&expected.encryption_key, &plaintext)?;
            let wire = sealed.digest()?;
            let response = client
                .post(format!("{transport}/v1/exchange"))
                .json(&sealed)
                .send()
                .await;
            let response = self.transport_result(&client, response).await?;
            (wire, context, response)
        };
        let response = check_exchange_response_at(
            response,
            proof_issued_at.elapsed(),
            grant.expires_at,
            now(),
            cfg.binary_exchange,
        )?;
        let nonce = response
            .headers()
            .get("axiom-pool-response-nonce")
            .and_then(|v| v.to_str().ok())
            .context("response nonce missing")?;
        let mut frames = FrameVerifier::new(
            binding,
            &exact_binding,
            &wire,
            &axiom_pool_protocol::hex_bytes(nonce, 32)?,
        )?;
        let mut reader = context.response(nonce)?;
        let mut stream = response.bytes_stream();
        let (mut text, mut reasoning, mut image) = (String::new(), String::new(), Vec::new());
        let mut video = Vec::new();
        let mut tool_calls = Vec::new();
        loop {
            let deadline = grant.binding.limits.deadline;
            ensure!(deadline > now(), "execution expired");
            if long_media {
                let required_capability = if video_operation { "video" } else { "image" };
                if verified.expires_at() <= now() + 60 {
                    let (fresh, _, _) = self.verified_until(now() + 90, cancel).await?;
                    ensure!(
                        fresh.identity() == &expected
                            && fresh.policy_sequence() >= verified.policy_sequence()
                            && fresh.supports(required_capability),
                        "worker changed during media execution"
                    );
                    verified = fresh;
                }
                if self.account.is_none() {
                    self.ensure_admitted(&verified, &client, deadline.min(now() + 45))
                        .await?;
                }
            }
            let next = tokio::select! {
                next = stream.next() => next,
                _ = tokio::time::sleep(Duration::from_secs(5)), if long_media => continue,
            };
            let Some(bytes) = next else { break };
            ensure!(verified.expires_at() > now(), "proof expired during stream");
            let bytes = self.transport_result(&client, bytes).await?;
            for fragment in bytes.chunks(axiom_pool_protocol::MAX_FRAME) {
                for opened in reader.push(fragment)? {
                    let frame = frames.push(&opened)?;
                    timings
                        .first_frame_ms
                        .get_or_insert_with(|| elapsed_ms(started));
                    match frame.kind.as_str() {
                        "tool_call" => {
                            tool_calls.push(strict::decode::<axiom_pool_protocol::tools::ToolCall>(
                                &serde_json::to_vec(&frame.data)?,
                            )?)
                        }
                        "text_delta" => {
                            timings
                                .first_text_ms
                                .get_or_insert_with(|| elapsed_ms(started));
                            text.push_str(frame.data["text"].as_str().context("text delta")?)
                        }
                        "reasoning_delta" => {
                            timings
                                .first_reasoning_ms
                                .get_or_insert_with(|| elapsed_ms(started));
                            reasoning
                                .push_str(frame.data["text"].as_str().context("reasoning delta")?);
                        }
                        "video_chunk" => {
                            video.extend(STANDARD.decode(
                                frame.data["bytes_base64"].as_str().context("video bytes")?,
                            )?)
                        }
                        "image_chunk" => {
                            image.extend(STANDARD.decode(
                                frame.data["bytes_base64"].as_str().context("image bytes")?,
                            )?)
                        }
                        _ => {}
                    }
                    on_frame(frame).await?;
                }
            }
        }
        reader.finish()?;
        if let Some(refusal) = frames.rejection()? {
            return Err(refusal.clone().into());
        }
        let terminal = frames.finish()?;
        ensure!(
            terminal.usage.input_image_pixels == expected_input_pixels,
            "authenticated input image accounting differs from the originating request"
        );
        ensure!(
            terminal.success && verified.expires_at() > now(),
            "authenticated inference did not complete"
        );
        let receipt: axiom_pool_protocol::types::Receipt = axiom_pool_protocol::verify(
            &terminal.receipt,
            &ed25519_dalek::VerifyingKey::from_bytes(
                &axiom_pool_protocol::hex_bytes(&expected.identity_key, 32)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("identity key size"))?,
            )?,
            axiom_pool_protocol::RECEIPT_DOMAIN,
        )?;
        ensure!(
            receipt.price_version == grant.price_version
                && receipt.charge_microusd == grant.charge(&receipt.usage)?,
            "receipt price differs"
        );
        if video_operation {
            ensure!(!video.is_empty(), "video result missing");
        } else if image_operation {
            ensure!(
                image.len() >= 24 && image[..8] == *b"\x89PNG\r\n\x1a\n",
                "PNG result missing"
            );
        } else {
            ensure!(
                !text.is_empty() || !reasoning.is_empty() || !tool_calls.is_empty(),
                "text response missing"
            );
        }
        ensure!(
            tool_calls
                .iter()
                .all(|call| tool_names.contains(&call.function.name)),
            "worker returned an unadvertised tool call"
        );
        timings.total_ms = elapsed_ms(started);
        let settled = if let Some(account) = &self.account {
            submit_receipt(account, &terminal.receipt, cancel).await
        } else {
            true
        };
        Ok((
            verified,
            VerifiedOutput {
                text,
                reasoning,
                image: image_operation.then_some(image),
                video: video_operation.then_some(video),
                terminal,
                tool_calls,
                direct_timings: Some(timings),
                billing: VerifiedBilling {
                    price_version: grant.price_version,
                    charge_microusd: receipt.charge_microusd,
                    maximum_charge_microusd: grant.max_charge_microusd,
                    pricing: grant.pricing,
                    settled,
                },
            },
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn queue_metadata_preserves_older_replies_and_keeps_estimates_advisory() {
        let status = |value: serde_json::Value| QueueStatus::from_metadata(&value).unwrap();
        assert_eq!(status(serde_json::Value::Null), QueueStatus::Disabled);
        assert_eq!(status(json!({"status":"ready"})), QueueStatus::Ready);
        for value in [
            json!({"status":"waiting"}),
            json!({"status":"waiting","position":0,"estimated_wait_seconds":0}),
            json!({"status":"waiting","position":-1,"estimated_wait_seconds":"bad"}),
        ] {
            assert_eq!(
                status(value),
                QueueStatus::Waiting {
                    recheck: false,
                    position: None,
                    estimated_wait_seconds: None
                }
            );
        }
        assert_eq!(
            status(json!({"status":"waiting","position":2,"estimated_wait_seconds":55})),
            QueueStatus::Waiting {
                recheck: false,
                position: Some(2),
                estimated_wait_seconds: Some(55)
            }
        );
        assert_eq!(
            status(json!({"status":"waiting","estimated_wait_seconds":165})),
            QueueStatus::Waiting {
                recheck: false,
                position: None,
                estimated_wait_seconds: Some(165)
            }
        );
        let hint = status(json!({"status":"waiting","recheck":true}))
            .turn(CapacityUnavailable::QueuedVideo)
            .unwrap_err();
        assert!(hint.is::<QueueRecheck>());
        assert!(matches!(
            hint.downcast_ref(),
            Some(CapacityUnavailable::QueuedVideo)
        ));
        assert!(QueueStatus::from_metadata(&json!({"status":"other"})).is_err());
    }

    #[test]
    fn caller_identity_is_preserved_and_standalone_calls_receive_fresh_canonical_ids() {
        let expected = "0123456789abcdef0123456789abcdef";
        assert_eq!(execution_request_id(Some(expected)).unwrap(), expected);
        let first = execution_request_id(None).unwrap();
        let second = execution_request_id(None).unwrap();
        assert_ne!(first, second);
        assert!(axiom_pool_protocol::hex_bytes(&first, 16).is_ok());
        assert!(axiom_pool_protocol::hex_bytes(&second, 16).is_ok());
        for invalid in [
            "",
            "invalid",
            "01234567-89ab-cdef-0123-456789abcdef",
            "0123456789ABCDEF0123456789ABCDEF",
        ] {
            assert!(execution_request_id(Some(invalid)).is_err());
        }
    }

    fn account_test_config() -> DirectConfig {
        let price = serde_json::json!({"version":"staging-1","currency":"USD",
            "input_microusd_per_million":250000,"cached_input_microusd_per_million":50000,
            "output_microusd_per_million":1500000,"image_microusd_per_megapixel_step":0,"request_microusd":0});
        let public = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        serde_json::from_value(serde_json::json!({
            "origin":"https://worker.example:8443","connect_ip":null,"model_manifest":"11".repeat(32),
            "verifier":{"binary":"/not-executed","binary_sha256":"22".repeat(32),
                "publisher_key":"33".repeat(32),"minimum_policy_sequence":19},
            "account":{"origin":"https://api-staging.example","issuer_key":hex::encode(public.as_bytes()),
                "chat_price":price,"image_price":price,"maximum_charge_microusd":100000}
        })).unwrap()
    }

    #[test]
    fn account_installations_use_public_pins_without_an_operator_key_or_fallback() {
        let cfg = account_test_config();
        assert!(cfg.issuer_key_file.as_os_str().is_empty());
        assert!(DirectClient::new(cfg.clone()).is_err());
        assert!(
            DirectClient::new_account(
                cfg.clone(),
                secrecy::SecretString::from("synthetic".to_owned())
            )
            .is_ok()
        );
        let mut private = cfg.clone();
        private.issuer_key_file = "/must-never-be-read/operator.pem".into();
        assert!(
            DirectClient::new_account(private, secrecy::SecretString::from("synthetic".to_owned()))
                .is_err()
        );
        let mut insecure = cfg;
        insecure.account.as_mut().unwrap().origin = "http://api-staging.example".into();
        assert!(
            DirectClient::new_account(
                insecure,
                secrecy::SecretString::from("synthetic".to_owned())
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn verified_cache_covers_the_entire_deadline_and_never_falls_back_after_refresh_failure()
    {
        // Cache behavior needs only an identity, not feature-gated signing fixtures.
        let expected_worker = WorkerIdentity {
            worker_id: "11".repeat(16),
            boot_id: "12".repeat(32),
            encryption_key: "13".repeat(32),
            identity_key: "14".repeat(32),
            model_manifest: "15".repeat(32),
            logical_origin: "https://worker.example".into(),
            evidence_profile: "axiom-snp-nvidia-v1".into(),
            deployment_digest: "16".repeat(32),
        };
        let cfg:DirectConfig=serde_json::from_value(json!({"origin":"https://worker.invalid:9","connect_ip":"127.0.0.1",
            "model_manifest":"11".repeat(32),"issuer_key_file":"/not-read-by-probe.pem","verifier":{"binary":"/not-run","binary_sha256":"22".repeat(32),"publisher_key":"33".repeat(32),"minimum_policy_sequence":1}})).unwrap();
        let client = DirectClient::new(cfg).unwrap();
        let expiry = now() + 240;
        *client.connection.write().await = Some((
            VerifiedWorker::for_cache_test(expected_worker.clone(), expiry),
            Arc::new(reqwest::Client::new()),
        ));
        let old = client.connection.read().await.as_ref().unwrap().1.clone();
        let replacement = Arc::new(reqwest::Client::builder().no_proxy().build().unwrap());
        client.connection.write().await.as_mut().unwrap().1 = replacement.clone();
        client.invalidate_connection(Some(&old)).await;
        assert!(client.connection.read().await.is_some());
        #[cfg(feature = "test-fixture")]
        {
            let invalid = Input::Chat {
                messages: vec![],
                max_tokens: 1,
                reasoning_effort: "high".into(),
                tools: vec![],
            };
            let limits = axiom_pool_protocol::test_support::Fixture::new()
                .grant("test", now())
                .binding
                .limits;
            let error = client
                .execute_with(
                    invalid,
                    limits,
                    None,
                    |_| async { Ok(()) },
                    CancellationToken::new(),
                )
                .await
                .err()
                .unwrap();
            assert_eq!(error.to_string(), "unsupported reasoning effort");
            assert!(Arc::ptr_eq(
                &client.connection.read().await.as_ref().unwrap().1,
                &replacement
            ));
        }
        let pending_refresh = client.verification_lock.lock().await;
        let (worker, _, reused) = tokio::time::timeout(
            Duration::from_millis(100),
            client.verified_until(now() + 180, &CancellationToken::new()),
        )
        .await
        .unwrap()
        .unwrap();
        drop(pending_refresh);
        assert!(reused);
        assert_eq!(worker.identity(), &expected_worker);
        assert_eq!(worker.expires_at(), expiry);
        assert!(
            client
                .verified_until(expiry, &CancellationToken::new())
                .await
                .is_err()
        );
        assert!(client.connection.write().await.is_none());
        *client.connection.write().await = Some((worker, replacement.clone()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let failed = replacement.get(format!("http://{address}")).send().await;
        assert!(client.transport_result(&replacement, failed).await.is_err());
        assert!(client.connection.read().await.is_none());
        let epoch = client.epoch.load(std::sync::atomic::Ordering::Acquire);
        client.invalidate_connection(Some(&replacement)).await;
        assert_eq!(
            client.epoch.load(std::sync::atomic::Ordering::Acquire),
            epoch
        );
        *client.admission.write().await = Some((expected_worker, expiry));
        client.invalidate().await;
        assert!(client.admission.write().await.is_none());
        assert!(client.public_evidence().await.is_none());
    }

    fn read_post(stream: &mut std::net::TcpStream, path: &str) -> (String, Vec<u8>) {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let count = stream.read(&mut buffer).unwrap();
            assert!(count > 0);
            request.extend_from_slice(&buffer[..count]);
            if let Some(end) = request.windows(4).position(|v| v == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&request[..end]).unwrap();
                assert!(headers.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|value| value.parse().unwrap())
                    })
                    .unwrap();
                if request.len() >= end + 4 + length {
                    return (
                        headers.to_owned(),
                        request[end + 4..end + 4 + length].to_vec(),
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn rotating_bearer_preserves_the_video_queue_request_and_signing_key() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct RotatingSource(AtomicUsize);
        impl crate::AccountCredentialSource for RotatingSource {
            fn bearer<'a>(
                &'a self,
                _: &'a CancellationToken,
            ) -> futures_util::future::BoxFuture<'a, Result<secrecy::SecretString>> {
                let n = self.0.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move { Ok(secrecy::SecretString::from(format!("fixture-{n}"))) })
            }
        }

        let source = Arc::new(RotatingSource(AtomicUsize::new(0)));
        let mut client = DirectClient::new_account(
            account_test_config(),
            secrecy::SecretString::from("expired".to_owned()),
        )
        .unwrap()
        .with_account_credential_source(source.clone());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        client.account.as_mut().unwrap().origin =
            format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut polls = Vec::new();
            for n in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (headers, body) = read_post(&mut stream, "/api/v1/pool/video-queue");
                assert!(headers.lines().any(|line| {
                    line.eq_ignore_ascii_case(&format!("authorization: Bearer fixture-{n}"))
                }));
                assert!(
                    headers
                        .lines()
                        .any(|line| line.eq_ignore_ascii_case("prefer: wait=2"))
                );
                polls.push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
                let body = r#"{"status":"waiting","position":3}"#;
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
            assert_eq!(polls[0], polls[1]);
            assert!(polls[0]["client_key"].is_object());
            assert_eq!(polls[0]["request_id"], "ab".repeat(16));
            assert_eq!(polls[0]["wait_until"], 1800);
        });
        for _ in 0..2 {
            let status = client
                .video_queue_status(&"ab".repeat(16), 1800, &CancellationToken::new())
                .await
                .unwrap();
            assert!(matches!(
                status,
                QueueStatus::Waiting {
                    position: Some(3),
                    ..
                }
            ));
        }
        server.join().unwrap();
        assert_eq!(source.0.load(Ordering::Relaxed), 2);
    }

    fn preparation_server(
        path: &'static str,
        statuses: &'static [u16],
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = std::thread::spawn(move || {
            for status in statuses {
                let (mut stream, _) = listener.accept().unwrap();
                read_post(&mut stream, path);
                write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        (origin, task)
    }

    async fn check_admission(statuses: &'static [u16], success: bool) {
        let (origin, server) = preparation_server("/v1/admission", statuses);
        let lease = axiom_pool_protocol::SignedDocument {
            payload: "test-only-lease".into(),
            signature: "test-only-signature".into(),
        };
        let result = admit(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &origin,
            &lease,
        )
        .await;
        assert_eq!(result.is_ok(), success);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn public_challenge_backpressure_is_bounded_and_never_sends_inference() {
        let (origin, server) = preparation_server("/v1/attestation", &[429, 503, 200]);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = public_challenge(&client, &origin, &"aa".repeat(32))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        server.join().unwrap();
    }
    #[tokio::test]
    async fn exhausted_public_backpressure_is_typed_but_authentication_errors_are_not_retried() {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (origin, server) = preparation_server("/v1/attestation", &[429, 429, 429, 429, 429]);
        let error = public_challenge(&client, &origin, &"aa".repeat(32))
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<CapacityUnavailable>(),
            Some(CapacityUnavailable::Preparation)
        ));
        server.join().unwrap();
        let (origin, server) = preparation_server("/v1/attestation", &[401]);
        let error = public_challenge(&client, &origin, &"aa".repeat(32))
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<CapacityUnavailable>().is_none());
        server.join().unwrap();
    }
    #[tokio::test]
    async fn exchange_http_403_classifies_fresh_rejection_vs_upload_expiry_and_backpressure() {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (origin, server) =
            preparation_server("/v1/exchange", &[403, 403, 403, 403, 403, 503, 500]);

        let post = || {
            let client = &client;
            let origin = &origin;
            async move {
                client
                    .post(format!("{origin}/v1/exchange"))
                    .body("{}")
                    .send()
                    .await
                    .unwrap()
            }
        };

        let err403 = check_exchange_response_at(
            post().await,
            Duration::from_secs(10),
            2_000_000_120,
            2_000_000_010,
            false,
        )
        .unwrap_err();
        assert_eq!(
            err403.downcast_ref::<ExchangeRejected>(),
            Some(&ExchangeRejected { status: 403 })
        );

        let err_expired_legacy = check_exchange_response_at(
            post().await,
            Duration::from_secs(56),
            2_000_000_120,
            2_000_000_056,
            false,
        )
        .unwrap_err();
        assert_eq!(
            err_expired_legacy.downcast_ref::<UploadExpired>(),
            Some(&UploadExpired { elapsed_secs: 56 })
        );

        let err_binary_at_60 = check_exchange_response_at(
            post().await,
            Duration::from_secs(60),
            2_000_000_120,
            2_000_000_060,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err_binary_at_60.downcast_ref::<ExchangeRejected>(),
            Some(&ExchangeRejected { status: 403 })
        );

        let err_expired_binary = check_exchange_response_at(
            post().await,
            Duration::from_secs(116),
            2_000_000_120,
            2_000_000_116,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err_expired_binary.downcast_ref::<UploadExpired>(),
            Some(&UploadExpired { elapsed_secs: 116 })
        );

        let err_grant_expired = check_exchange_response_at(
            post().await,
            Duration::from_secs(5),
            2_000_000_120,
            2_000_000_120,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err_grant_expired.downcast_ref::<UploadExpired>(),
            Some(&UploadExpired { elapsed_secs: 5 })
        );

        let err503 = check_exchange_response_at(
            post().await,
            Duration::from_secs(5),
            2_000_000_120,
            2_000_000_005,
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err503.downcast_ref::<CapacityUnavailable>(),
            Some(CapacityUnavailable::Exchange)
        ));

        let err500 = check_exchange_response_at(
            post().await,
            Duration::from_secs(5),
            2_000_000_120,
            2_000_000_005,
            false,
        )
        .unwrap_err();
        assert!(err500.downcast_ref::<ExchangeRejected>().is_none());
        assert!(err500.downcast_ref::<UploadExpired>().is_none());
        assert!(err500.downcast_ref::<CapacityUnavailable>().is_none());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn explicit_admission_backpressure_can_recover_before_dispatch() {
        check_admission(&[429, 200], true).await;
    }

    #[tokio::test]
    async fn rejected_admission_can_recover_before_dispatch() {
        check_admission(&[403, 200], true).await;
    }

    #[tokio::test]
    async fn persistent_admission_rejection_is_bounded() {
        check_admission(&[403, 403, 403], false).await;
    }

    #[tokio::test]
    async fn other_errors_are_not_retried() {
        check_admission(&[400], false).await;
    }

    #[test]
    fn signed_direct_config_update_switches_worker_and_preserves_pinned_roots() {
        use axiom_pool_protocol::{
            DIRECT_CONFIG_DOMAIN, direct_config::DirectClientConfigDocument, pricing::Price, sign,
        };
        let signing = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let publisher_key = hex::encode(signing.verifying_key().as_bytes());
        let base: DirectConfig = serde_json::from_value(json!({
            "origin": "https://worker.ai.astrea.systems:8443",
            "connect_ip": "95.133.254.84",
            "model_manifest": "70".repeat(32),
            "verifier": {
                "binary": "/usr/local/bin/axiom-direct-verify",
                "binary_sha256": "aa".repeat(32),
                "publisher_key": publisher_key,
                "minimum_policy_sequence": 23
            },
            "account": {
                "origin": "https://api.ai.astrea.systems",
                "issuer_key": "17".repeat(32),
                "chat_price": {
                    "version": "astreaai-chat-v1", "currency": "USD",
                    "input_microusd_per_million": 250000, "cached_input_microusd_per_million": 50000,
                    "output_microusd_per_million": 1500000, "image_microusd_per_megapixel_step": 0,
                    "request_microusd": 0
                },
                "image_price": {
                    "version": "astreaai-image-v1", "currency": "USD",
                    "input_microusd_per_million": 0, "cached_input_microusd_per_million": 0,
                    "output_microusd_per_million": 0, "image_microusd_per_megapixel_step": 0,
                    "request_microusd": 8000
                },
                "maximum_charge_microusd": 100000
            },
            "vision": true,
            "tools": true,
            "image_generation": true
        }))
        .unwrap();
        let now = 1_800_000_000;
        let doc = DirectClientConfigDocument {
            schema: DIRECT_CONFIG_DOMAIN.into(),
            sequence: 1,
            issued_at: now - 5,
            expires_at: None,
            origin: "https://media.ai.astrea.systems:8443".into(),
            connect_ip: None,
            model_manifest: "98".repeat(32),
            minimum_policy_sequence: 24,
            account_origin: "https://api.ai.astrea.systems".into(),
            account_issuer_key: "17".repeat(32),
            chat_price: None,
            image_price: Price {
                version: "astreaai-image-v2".into(),
                currency: "USD".into(),
                input_microusd_per_million: 0,
                cached_input_microusd_per_million: 0,
                output_microusd_per_million: 0,
                image_microusd_per_megapixel_step: 0,
                request_microusd: 8000,
                video_microusd_per_second: 0,
            },
            video_price: Some(Price {
                version: "astreaai-video-v1".into(),
                currency: "USD".into(),
                input_microusd_per_million: 0,
                cached_input_microusd_per_million: 0,
                output_microusd_per_million: 0,
                image_microusd_per_megapixel_step: 0,
                request_microusd: 25000,
                video_microusd_per_second: 0,
            }),
            maximum_charge_microusd: 150_000,
            chat: false,
            vision: false,
            tools: false,
            image_generation: true,
            video_generation: true,
            video_multi_aspect: true,
            video_presets: axiom_pool_protocol::video::VideoPreset::ALL_FIVE_SECOND.to_vec(),
            reference_webp: true,
            binary_exchange: true,
            image_quality_modes: false,
            image_ultra_enabled: false,
        };
        let signed = sign(&doc, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        let (parsed, updated) = base.apply_signed_update(&signed, 1, now, false).unwrap();
        assert_eq!(parsed, doc);
        assert_eq!(updated.origin, "https://media.ai.astrea.systems:8443");
        assert_eq!(updated.connect_ip, None);
        assert_eq!(updated.model_manifest, "98".repeat(32));
        assert!(!updated.chat && !updated.vision && !updated.tools);
        assert!(
            updated.image_generation
                && updated.video_generation
                && updated.video_multi_aspect
                && updated.video_presets
                    == axiom_pool_protocol::video::VideoPreset::ALL_FIVE_SECOND
                && updated.reference_webp
                && updated.binary_exchange
        );
        assert_eq!(updated.verifier.binary, base.verifier.binary);
        assert_eq!(updated.verifier.binary_sha256, base.verifier.binary_sha256);
        assert_eq!(updated.verifier.publisher_key, base.verifier.publisher_key);
        assert_eq!(updated.verifier.minimum_policy_sequence, 24);
        let restarted: DirectConfig =
            serde_json::from_slice(&serde_json::to_vec(&updated).unwrap()).unwrap();
        assert_eq!(restarted.verifier.minimum_policy_sequence, 24);
        assert_eq!(base.verifier.minimum_policy_sequence, 23);
        assert_eq!(
            updated.account.as_ref().unwrap().origin,
            "https://api.ai.astrea.systems"
        );
        assert_eq!(
            updated
                .account
                .as_ref()
                .unwrap()
                .video_price
                .as_ref()
                .unwrap()
                .request_microusd,
            25000
        );

        // Downgrading minimum_policy_sequence below installed floor fails.
        let mut downgraded = doc.clone();
        downgraded.minimum_policy_sequence = 22;
        let downgraded_signed = sign(&downgraded, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(
            base.apply_signed_update(&downgraded_signed, 1, now, false)
                .is_err()
        );

        // Changing account origin or issuer key fails.
        let mut wrong_origin = doc.clone();
        wrong_origin.account_origin = "https://evil.example".into();
        let wrong_origin_signed = sign(&wrong_origin, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(
            base.apply_signed_update(&wrong_origin_signed, 1, now, false)
                .is_err()
        );
        let mut wrong_issuer = doc;
        wrong_issuer.account_issuer_key = "18".repeat(32);
        let wrong_issuer_signed = sign(&wrong_issuer, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(
            base.apply_signed_update(&wrong_issuer_signed, 1, now, false)
                .is_err()
        );
    }

    #[test]
    fn dual_origin_migration_matrix_enforces_exact_account_authority_and_pins() {
        use axiom_pool_protocol::{
            DIRECT_CONFIG_DOMAIN, direct_config::DirectClientConfigDocument, pricing::Price, sign,
        };
        let signing = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let publisher_key = hex::encode(signing.verifying_key().as_bytes());
        let now = 1_800_000_000;
        let chat_price = Price {
            version: "astreaai-chat-v1".into(),
            currency: "USD".into(),
            input_microusd_per_million: 250_000,
            cached_input_microusd_per_million: 50_000,
            output_microusd_per_million: 1_500_000,
            image_microusd_per_megapixel_step: 0,
            request_microusd: 0,
            video_microusd_per_second: 0,
        };
        let image_price = Price {
            version: "astreaai-image-v2".into(),
            currency: "USD".into(),
            input_microusd_per_million: 0,
            cached_input_microusd_per_million: 0,
            output_microusd_per_million: 0,
            image_microusd_per_megapixel_step: 0,
            request_microusd: 8_000,
            video_microusd_per_second: 0,
        };
        let video_price = Price {
            version: "astreaai-video-v1".into(),
            currency: "USD".into(),
            input_microusd_per_million: 0,
            cached_input_microusd_per_million: 0,
            output_microusd_per_million: 0,
            image_microusd_per_megapixel_step: 0,
            request_microusd: 25_000,
            video_microusd_per_second: 0,
        };

        let installed = |worker_origin: &str, account_origin: &str| -> DirectConfig {
            serde_json::from_value(json!({
                "origin": worker_origin,
                "model_manifest": "70".repeat(32),
                "verifier": {
                    "binary": "/usr/local/bin/axiom-direct-verify",
                    "binary_sha256": "aa".repeat(32),
                    "publisher_key": publisher_key,
                    "minimum_policy_sequence": 23
                },
                "account": {
                    "origin": account_origin,
                    "issuer_key": "17".repeat(32),
                    "chat_price": chat_price,
                    "image_price": image_price,
                    "maximum_charge_microusd": 100_000
                },
                "vision": true,
                "tools": true,
                "image_generation": true
            }))
            .unwrap()
        };

        let build_doc = |worker_origin: &str,
                         account_origin: &str,
                         media: bool|
         -> DirectClientConfigDocument {
            DirectClientConfigDocument {
                schema: DIRECT_CONFIG_DOMAIN.into(),
                sequence: 2,
                issued_at: now - 5,
                expires_at: None,
                origin: worker_origin.into(),
                connect_ip: None,
                model_manifest: "98".repeat(32),
                minimum_policy_sequence: 24,
                account_origin: account_origin.into(),
                account_issuer_key: "17".repeat(32),
                chat_price: (!media).then(|| chat_price.clone()),
                image_price: image_price.clone(),
                video_price: media.then(|| video_price.clone()),
                maximum_charge_microusd: if media { 150_000 } else { 100_000 },
                chat: !media,
                vision: !media,
                tools: !media,
                image_generation: true,
                video_generation: media,
                video_multi_aspect: media,
                video_presets: if media {
                    axiom_pool_protocol::video::VideoPreset::ALL_FIVE_SECOND.to_vec()
                } else {
                    Vec::new()
                },
                reference_webp: media,
                binary_exchange: true,
                image_quality_modes: true,
                image_ultra_enabled: false,
            }
        };

        let legacy_api = "https://api.axiom.stream";
        let astrea_api = "https://api.ai.astrea.systems";
        let legacy_worker = "https://worker.axiom.stream:8443";
        let astrea_worker = "https://worker.ai.astrea.systems:8443";
        let astrea_media = "https://media.ai.astrea.systems:8443";

        // Matching installed authority migrates both legacy and canonical clients to *.ai.astrea.systems.
        for (installed_worker, account_origin, new_worker, media) in [
            (legacy_worker, legacy_api, astrea_worker, false),
            (legacy_worker, legacy_api, astrea_media, true),
            (astrea_worker, astrea_api, astrea_worker, false),
            (astrea_worker, astrea_api, astrea_media, true),
        ] {
            let base = installed(installed_worker, account_origin);
            let doc = build_doc(new_worker, account_origin, media);
            let signed = sign(&doc, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
            let (parsed, updated) = base.apply_signed_update(&signed, 2, now, false).unwrap();
            assert_eq!(parsed, doc);
            assert_eq!(updated.origin, new_worker);
            assert_eq!(updated.account.as_ref().unwrap().origin, account_origin);
            assert_eq!(updated.verifier.minimum_policy_sequence, 24);
        }

        // Cross-authority switches, changed issuer keys, and lowered policy floors are always rejected.
        for (installed_worker, installed_api, doc_api) in [
            (legacy_worker, legacy_api, astrea_api),
            (astrea_worker, astrea_api, legacy_api),
        ] {
            let base = installed(installed_worker, installed_api);
            for (new_worker, media) in [(astrea_worker, false), (astrea_media, true)] {
                let cross_origin = sign(
                    &build_doc(new_worker, doc_api, media),
                    &signing,
                    DIRECT_CONFIG_DOMAIN,
                )
                .unwrap();
                assert!(
                    base.apply_signed_update(&cross_origin, 2, now, false)
                        .is_err()
                );

                let mut changed_issuer = build_doc(new_worker, installed_api, media);
                changed_issuer.account_issuer_key = "18".repeat(32);
                let bad_issuer = sign(&changed_issuer, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
                assert!(
                    base.apply_signed_update(&bad_issuer, 2, now, false)
                        .is_err()
                );

                let mut lowered_floor = build_doc(new_worker, installed_api, media);
                lowered_floor.minimum_policy_sequence = 22;
                let bad_floor = sign(&lowered_floor, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
                assert!(base.apply_signed_update(&bad_floor, 2, now, false).is_err());
            }
        }
    }

    #[tokio::test]
    async fn submit_receipt_retries_transient_errors_and_stops_on_401() {
        fn receipt_server(
            responses: &'static [(u16, &'static str)],
        ) -> (String, std::thread::JoinHandle<()>) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let task = std::thread::spawn(move || {
                for &(status, body) in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut buf).unwrap();
                        assert!(n > 0);
                        req.extend_from_slice(&buf[..n]);
                        if let Some(end) = req.windows(4).position(|v| v == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&req[..end]).unwrap();
                            let len: usize = headers
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length: ")
                                        .map(|v| v.parse().unwrap())
                                })
                                .unwrap();
                            if req.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    write!(
                        stream,
                        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                }
            });
            (origin, task)
        }

        let verifier: crate::attestation::VerifierConfig = serde_json::from_value(json!({
            "binary": "/unused",
            "binary_sha256": "22".repeat(32),
            "publisher_key": "33".repeat(32),
            "minimum_policy_sequence": 1
        }))
        .unwrap();
        let issuer_key = "11".repeat(32);
        let receipt = axiom_pool_protocol::SignedDocument {
            payload: "payload".into(),
            signature: "sig".into(),
        };

        // Recovers from 503 + 429 on 3rd attempt.
        let (origin, server) =
            receipt_server(&[(503, "{}"), (429, "{}"), (200, r#"{"accepted":true}"#)]);
        let client = crate::PoolClient::construct(
            origin,
            &issuer_key,
            secrecy::SecretString::from("token".to_owned()),
            verifier.clone(),
            true,
            None,
        )
        .unwrap();
        assert!(submit_receipt(&client, &receipt, &CancellationToken::new()).await);
        server.join().unwrap();

        // 401 never retries.
        let (origin, server) = receipt_server(&[(401, "{}")]);
        let client = crate::PoolClient::construct(
            origin,
            &issuer_key,
            secrecy::SecretString::from("token".to_owned()),
            verifier,
            true,
            None,
        )
        .unwrap();
        assert!(!submit_receipt(&client, &receipt, &CancellationToken::new()).await);
        server.join().unwrap();
    }

    #[test]
    fn quality_image_deadline_and_proof_horizon_allow_300s_within_240s_proof() {
        let t = 1_800_000_000;
        assert_eq!(execution_deadline_limit(Operation::Chat), 180);
        assert_eq!(execution_deadline_limit(Operation::Image), 300);
        assert_eq!(execution_deadline_limit(Operation::Video), 480);

        // Fast 8-step image (180s) keeps full-deadline proof coverage.
        assert!(!is_long_media_execution(Operation::Image, t + 180, t));
        assert_eq!(
            execution_proof_horizon(Operation::Image, t + 180, t),
            t + 180
        );
        assert_eq!(exchange_proof_floor(false, t + 180, t), t + 180);

        // Quality / Ultra 25-step image (300s) exceeds a 240s attestation proof,
        // so it uses the 90s horizon and 5s pre-exchange floor with mid-stream
        // proof renewal just like video.
        assert!(is_long_media_execution(Operation::Image, t + 300, t));
        assert_eq!(
            execution_proof_horizon(Operation::Image, t + 300, t),
            t + 90
        );
        assert_eq!(exchange_proof_floor(true, t + 300, t), t + 5);

        // Video (480s) continues using the 90s horizon and 5s pre-exchange floor.
        assert!(is_long_media_execution(Operation::Video, t + 480, t));
        assert_eq!(
            execution_proof_horizon(Operation::Video, t + 480, t),
            t + 90
        );
        assert_eq!(exchange_proof_floor(true, t + 480, t), t + 5);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn quality_image_300s_reaches_exchange_with_240s_worker_proof() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let reached_exchange = Arc::new(AtomicBool::new(false));
        let reached_flag = Arc::clone(&reached_exchange);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut hello = [0u8; 16];
            if stream.read(&mut hello).unwrap_or(0) > 0 {
                reached_flag.store(true, Ordering::SeqCst);
            }
        });

        let mut pkcs8_der = hex::decode("302e020100300506032b657004220420").unwrap();
        pkcs8_der.extend_from_slice(&[7u8; 32]);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(&pkcs8_der)
        );
        let key_path = std::env::temp_dir().join(format!(
            "axiom-quality-image-test-{}.pem",
            axiom_pool_protocol::random_id()
        ));
        std::fs::write(&key_path, pem.as_bytes()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let worker_enc = axiom_pool_protocol::crypto::Identity::from_bytes(&[9u8; 32]).unwrap();
        let worker_id_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let worker_origin = format!("https://127.0.0.1:{}", addr.port());
        let expected_worker = WorkerIdentity {
            worker_id: "11".repeat(16),
            boot_id: "12".repeat(32),
            encryption_key: worker_enc.public_key,
            identity_key: hex::encode(worker_id_key.verifying_key().as_bytes()),
            model_manifest: "15".repeat(32),
            logical_origin: worker_origin.clone(),
            evidence_profile: "axiom-snp-nvidia-v1".into(),
            deployment_digest: "16".repeat(32),
        };

        let cfg: DirectConfig = serde_json::from_value(json!({
            "origin": worker_origin,
            "connect_ip": "127.0.0.1",
            "model_manifest": "15".repeat(32),
            "issuer_key_file": key_path.to_str().unwrap(),
            "image_generation": true,
            "binary_exchange": true,
            "verifier": {
                "binary": "/not-run",
                "binary_sha256": "22".repeat(32),
                "publisher_key": "33".repeat(32),
                "minimum_policy_sequence": 1
            }
        }))
        .unwrap();
        let client = DirectClient::new(cfg).unwrap();
        let expiry = now() + 240;
        *client.connection.write().await = Some((
            VerifiedWorker::for_cache_test_with_capabilities(
                expected_worker.clone(),
                expiry,
                vec!["image".into()],
            ),
            Arc::new(reqwest::Client::new()),
        ));
        *client.admission.write().await = Some((expected_worker, expiry));

        let result = client
            .execute_with_options(
                Input::Image {
                    prompt: "a detailed architectural blueprint".into(),
                    references: Vec::new(),
                    uncensored: false,
                    width: 1280,
                    height: 1280,
                    steps: 25,
                    seed: 42,
                },
                Limits {
                    context_tokens: 8192,
                    output_tokens: 1,
                    input_bytes: 1024 * 1024,
                    output_bytes: 64 * 1024 * 1024,
                    image_pixels: 1280 * 1280,
                    image_steps: 25,
                    input_image_pixels: 0,
                    video: None,
                    deadline: now() + 300,
                },
                ExecutionOptions::default(),
                |_| async { Ok(()) },
                CancellationToken::new(),
            )
            .await;
        let _ = std::fs::remove_file(&key_path);
        server.join().unwrap();
        let Err(err) = result else {
            panic!("expected mock worker 503 after reaching /v1/exchange");
        };
        assert!(
            reached_exchange.load(Ordering::SeqCst),
            "300s quality image failed before /v1/exchange: {err:#}"
        );
    }
}
