use crate::accounting::ReceiptOutbox;
use anyhow::{Result, ensure};
use async_trait::async_trait;
use axiom_pool_protocol::{
    CONTROL_DOMAIN, SignedDocument, sign, strict,
    types::{Grant, Receipt, WorkerIdentity},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The controller refused this one attempt, for example because its customer
/// cancelled it. The worker's own authority was accepted and is unaffected.
#[derive(Debug)]
pub struct AttemptRefused;
impl std::fmt::Display for AttemptRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("controller refused this attempt")
    }
}
impl std::error::Error for AttemptRefused {}

/// The controller did not answer: a transport failure, 5xx or 429. This
/// establishes neither approval nor denial. The local signed lease and the
/// job's deadline still bound execution.
#[derive(Debug)]
pub struct ControllerUnavailable;
impl std::fmt::Display for ControllerUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("controller temporarily unavailable")
    }
}
impl std::error::Error for ControllerUnavailable {}

/// How watching one attempt at its controller ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AttemptEnd {
    /// The controller cancelled or refused this attempt.
    Cancelled,
    /// The attempt reached its own deadline. The controller denied nothing.
    Expired,
    /// The controller no longer accepts this worker, or its answer is invalid.
    AuthorityLost,
}

/// Poll the controller until the attempt ends. An unanswered poll is not an
/// answer, including one that the deadline interrupts.
pub(crate) async fn watch_attempt(
    admission: Arc<dyn Admission>,
    grant: Grant,
    deadline: tokio::time::Instant,
) -> AttemptEnd {
    use tokio::time::{Instant, sleep_until, timeout_at};
    loop {
        let poll = Instant::now() + Duration::from_secs(5);
        match timeout_at(poll.min(deadline), admission.cancelled(&grant)).await {
            Ok(Ok(true)) => return AttemptEnd::Cancelled,
            Ok(Err(error)) if !error.is::<ControllerUnavailable>() => {
                return AttemptEnd::AuthorityLost;
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return AttemptEnd::Expired;
        }
        sleep_until((Instant::now() + Duration::from_secs(2)).min(deadline)).await;
    }
}
use std::{path::PathBuf, sync::Arc, time::Duration};

/// Errors are typed. [`AttemptRefused`] and [`ControllerUnavailable`] leave the
/// controller usable. Any other error means it denied this worker.
#[async_trait]
pub trait Admission: Send + Sync {
    fn accepting(&self) -> bool {
        true
    }
    async fn claim(
        &self,
        grant: &Grant,
        proof_jti: &str,
        wire_hash: &str,
        job_id: &str,
    ) -> Result<()>;
    async fn finish(&self, receipt: &SignedDocument) -> Result<()>;
    async fn failed(&self, grant: &Grant, status: &str) -> Result<()>;
    async fn cancelled(&self, grant: &Grant) -> Result<bool>;
}

pub struct HttpAdmission {
    http: reqwest::Client,
    origin: String,
    identity: WorkerIdentity,
    key: ed25519_dalek::SigningKey,
    outbox: Arc<ReceiptOutbox>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerCall {
    pub worker_id: String,
    pub boot_id: String,
    pub issued_at: u64,
    pub nonce: String,
    pub operation: String,
    pub payload: Value,
}
impl HttpAdmission {
    pub fn new(
        origin: String,
        identity: WorkerIdentity,
        key: ed25519_dalek::SigningKey,
        fixture: bool,
        receipt_directory: PathBuf,
    ) -> Result<Self> {
        axiom_pool_protocol::origin(&origin, fixture)?;
        let http = reqwest::Client::builder()
            .user_agent("axiom-worker/1")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        let outbox = Arc::new(ReceiptOutbox::open(receipt_directory)?);
        let (retry_outbox, retry_http, retry_origin) =
            (outbox.clone(), http.clone(), origin.clone());
        tokio::spawn(async move {
            loop {
                let _ = retry_outbox.flush(&retry_http, &retry_origin).await;
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        });
        Ok(Self {
            http,
            origin,
            identity,
            key,
            outbox,
        })
    }
    async fn call(&self, operation: &str, payload: Value) -> Result<Value> {
        let call = WorkerCall {
            worker_id: self.identity.worker_id.clone(),
            boot_id: self.identity.boot_id.clone(),
            issued_at: crate::now(),
            nonce: axiom_pool_protocol::random_id(),
            operation: operation.into(),
            payload,
        };
        let doc = sign(&call, &self.key, CONTROL_DOMAIN)?;
        let response = self
            .http
            .post(format!("{}/api/v1/pool/internal/{operation}", self.origin))
            .json(&doc)
            .send()
            .await
            .map_err(|_| ControllerUnavailable)?;
        let status = response.status();
        if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(ControllerUnavailable.into());
        }
        if operation == "claim" && status == reqwest::StatusCode::PAYMENT_REQUIRED {
            // The account cannot pay. The claim was not committed.
            return Err(AttemptRefused.into());
        }
        if status == reqwest::StatusCode::CONFLICT {
            let body = crate::engine::bounded_json(response, 4096).await;
            if body.is_ok_and(|value| value["detail"]["code"] == "attempt_refused") {
                return Err(AttemptRefused.into());
            }
            anyhow::bail!("controller denied this worker");
        }
        crate::engine::bounded_json(response.error_for_status()?, 64 * 1024)
            .await
            .map_err(|error| {
                // The headers arrived but the answer did not.
                if error.is::<reqwest::Error>() {
                    ControllerUnavailable.into()
                } else {
                    error
                }
            })
    }
}
#[async_trait]
impl Admission for HttpAdmission {
    fn accepting(&self) -> bool {
        self.outbox.ensure_capacity().is_ok()
    }
    async fn claim(
        &self,
        grant: &Grant,
        proof_jti: &str,
        wire_hash: &str,
        job_id: &str,
    ) -> Result<()> {
        self.outbox.ensure_capacity()?;
        let value=self.call("claim",json!({"binding":grant.binding,"proof_jti":proof_jti,"request_wire_sha256":wire_hash,"job_id":job_id})).await?;
        if value["claimed"] == false && value["cancelled"] == true {
            return Err(AttemptRefused.into());
        }
        ensure!(value["claimed"] == true, "claim rejected");
        Ok(())
    }
    async fn finish(&self, receipt: &SignedDocument) -> Result<()> {
        let _: Receipt = strict::decode(&base64_payload(receipt)?)?;
        let path = self.outbox.enqueue(receipt)?;
        // Once the signed bill is durable, a transient API failure remains
        // pending for the retry loop; it never causes another GPU execution.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.outbox.deliver(&self.http, &self.origin, &path),
        )
        .await;
        Ok(())
    }
    async fn failed(&self, grant: &Grant, status: &str) -> Result<()> {
        let reported = self
            .call("failed", json!({"binding":grant.binding,"status":status}))
            .await;
        match reported {
            // The controller has nothing left to release for this attempt.
            Err(error) if error.is::<AttemptRefused>() => Ok(()),
            other => other.map(|_| ()),
        }
    }
    async fn cancelled(&self, grant: &Grant) -> Result<bool> {
        let value = match self.call("status", json!({"binding":grant.binding})).await {
            Err(error) if error.is::<AttemptRefused>() => return Ok(true),
            other => other?,
        };
        ensure!(
            value["admission_expires_at"]
                .as_u64()
                .is_some_and(|v| v > crate::now()),
            "worker admission expired"
        );
        value["cancelled"]
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("invalid status"))
    }
}
fn base64_payload(doc: &SignedDocument) -> Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    Ok(URL_SAFE_NO_PAD.decode(&doc.payload)?)
}
