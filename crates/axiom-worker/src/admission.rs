use crate::accounting::ReceiptOutbox;
use anyhow::{Result, ensure};
use async_trait::async_trait;
use axiom_pool_protocol::{
    CONTROL_DOMAIN, SignedDocument, sign, strict,
    types::{Grant, Receipt, WorkerIdentity},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The controller definitively fenced an unclaimed request. GPU execution
/// never began; this is a customer cancellation, not an uncertain claim.
#[derive(Debug)]
pub struct ClaimRefused;

/// Transport/5xx/429 failure during an observational poll. The local signed
/// lease still bounds execution; this does not establish cancellation or denial.
#[derive(Debug)]
pub struct ControllerPollUnavailable;
impl std::fmt::Display for ControllerPollUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("controller status temporarily unavailable")
    }
}
impl std::error::Error for ControllerPollUnavailable {}

impl std::fmt::Display for ClaimRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request cancelled before execution claim")
    }
}
impl std::error::Error for ClaimRefused {}
use std::{path::PathBuf, sync::Arc, time::Duration};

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
            .map_err(|error| {
                if operation == "status" {
                    anyhow::Error::new(ControllerPollUnavailable)
                } else {
                    error.into()
                }
            })?;
        if operation == "claim" && response.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
            // Account balance/credit refusal before claim commit is a definitive
            // per-request refusal, never an uncertain controller failure.
            return Err(ClaimRefused.into());
        }
        if operation == "status"
            && (response.status().is_server_error()
                || response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS)
        {
            return Err(ControllerPollUnavailable.into());
        }
        let response = response.error_for_status()?;
        crate::engine::bounded_json(response, 64 * 1024).await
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
            return Err(ClaimRefused.into());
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
        self.call("failed", json!({"binding":grant.binding,"status":status}))
            .await?;
        Ok(())
    }
    async fn cancelled(&self, grant: &Grant) -> Result<bool> {
        let value = self
            .call("status", json!({"binding":grant.binding}))
            .await?;
        ensure!(
            value["admission_expires_at"]
                .as_u64()
                .is_some_and(|v| v > crate::now()),
            "worker admission expired"
        );
        Ok(value["cancelled"]
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("invalid status"))?)
    }
}
fn base64_payload(doc: &SignedDocument) -> Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    Ok(URL_SAFE_NO_PAD.decode(&doc.payload)?)
}
