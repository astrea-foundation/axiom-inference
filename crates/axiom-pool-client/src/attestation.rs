use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{
    PROTOCOL, strict,
    types::{WorkerEvidence, WorkerIdentity},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierConfig {
    pub binary: PathBuf,
    pub binary_sha256: String,
    pub publisher_key: String,
    pub minimum_policy_sequence: u64,
    #[cfg(feature = "test-fixture")]
    #[serde(skip)]
    fixture_key: Option<ed25519_dalek::VerifyingKey>,
}

fn verifier_command(binary: &Path) -> Result<Command> {
    let mut command = Command::new(binary);
    command.env_clear();
    #[cfg(windows)]
    {
        // Winsock expands %SystemRoot% to load its DNS providers. Ask Windows
        // for the installation directory instead of inheriting the parent env.
        let root = known_folders::get_known_folder_path(known_folders::KnownFolder::Windows)
            .context("Windows installation directory unavailable for verifier")?;
        command.env("SystemRoot", root);
    }
    Ok(command)
}

async fn run_verifier(
    mut command: Command,
    raw: Vec<u8>,
    cancel: &CancellationToken,
    budget: Duration,
) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + budget;
    let stop = cancel.child_token();
    // An outer select may drop verification without polling it again. Keep
    // ownership in a supervisor which reaps the child on that path as well.
    let _guard = stop.clone().drop_guard();
    let supervisor = tokio::spawn(async move {
        ensure!(!stop.is_cancelled(), "verification cancelled");
        ensure!(
            tokio::time::Instant::now() < deadline,
            "verification deadline"
        );
        // OS process creation can block. A timed-out caller can leave while
        // this owner waits for startup and reaps even a late-starting child.
        let mut child = tokio::task::spawn_blocking(move || {
            command
                .kill_on_drop(true)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
        })
        .await??;
        let exchange = async {
            let mut input = child.stdin.take().context("verifier input")?;
            let mut output = child
                .stdout
                .take()
                .context("verifier output")?
                .take(64 * 1024 + 1);
            let mut bytes = Vec::new();
            tokio::try_join!(async move { input.write_all(&raw).await }, async {
                output.read_to_end(&mut bytes).await.map(|_| ())
            })?;
            ensure!(bytes.len() <= 64 * 1024, "verifier output limit");
            ensure!(child.wait().await?.success(), "worker attestation rejected");
            Ok(bytes)
        };
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => Err(anyhow::anyhow!("verification cancelled")),
            _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("verification deadline")),
            result = exchange => result,
        };
        if child.id().is_some() {
            let _ = child.start_kill();
            child.wait().await?;
        }
        result
    });
    tokio::select! {
        biased;
        result = supervisor => result?,
        _ = cancel.cancelled() => anyhow::bail!("verification cancelled"),
        _ = tokio::time::sleep_until(deadline) => anyhow::bail!("verification deadline"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn verifier_deadline_and_cancellation_cover_blocked_input() {
        for cancelled in [false, true] {
            let cancel = CancellationToken::new();
            let signal = cancel.clone();
            if cancelled {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    signal.cancel();
                });
            }
            let mut slow = Command::new("/bin/sleep");
            slow.arg("10");
            let error = tokio::time::timeout(
                Duration::from_secs(2),
                run_verifier(
                    slow,
                    vec![0; 8 * 1024 * 1024],
                    &cancel,
                    Duration::from_millis(250),
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                if cancelled {
                    "verification cancelled"
                } else {
                    "verification deadline"
                }
            );
        }
        let result = run_verifier(
            Command::new("/bin/cat"),
            b"ok".to_vec(),
            &CancellationToken::new(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(result, b"ok");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn isolated_windows_verifier_can_resolve_localhost() {
        let root =
            known_folders::get_known_folder_path(known_folders::KnownFolder::Windows).unwrap();
        let powershell = root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let probe = r#"
            $ErrorActionPreference = 'Stop'
            if (!$env:SystemRoot -or $env:USERPROFILE) { exit 1 }
            if (![Net.Dns]::GetHostAddresses('localhost').Length) { exit 2 }
        "#;
        let output = verifier_command(&powershell)
            .unwrap()
            .args(["-NoProfile", "-NonInteractive", "-Command", probe])
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    async fn unqualified_evidence_profiles_cannot_become_verified_pool_workers() {
        let config: VerifierConfig = serde_json::from_value(json!({
            "binary": "/does-not-exist",
            "binary_sha256": "77".repeat(32),
            "publisher_key": "88".repeat(32),
            "minimum_policy_sequence": 1
        }))
        .unwrap();
        let empty = axiom_pool_protocol::SignedDocument {
            payload: String::new(),
            signature: String::new(),
        };
        // "chutes-gpu-v1" is a retired profile; it must be rejected like any
        // other unknown profile, even with provider-supplied `verified` flags.
        for profile in ["chutes-gpu-v1", "test-fixture-only", "ordinary-tls"] {
            let worker = WorkerIdentity {
                worker_id: "11".repeat(16),
                boot_id: "22".repeat(32),
                encryption_key: "33".repeat(32),
                identity_key: "44".repeat(32),
                model_manifest: "55".repeat(32),
                logical_origin: "https://worker.example".into(),
                evidence_profile: profile.into(),
                deployment_digest: "66".repeat(32),
            };
            assert!(worker.validate(false).is_err());
            let evidence = WorkerEvidence {
                protocol: PROTOCOL.into(),
                challenge: "99".repeat(32),
                identity: empty.clone(),
                document: json!({"verified": true, "workload_binding_verified": true}),
                manifest: empty.clone(),
                policy: empty.clone(),
            };
            let result = config
                .verify(
                    &reqwest::Client::new(),
                    evidence,
                    &"99".repeat(32),
                    &worker,
                    1,
                    &CancellationToken::new(),
                )
                .await;
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("unsupported worker evidence profile")
            );
        }
    }
}
/// No public constructor or Deserialize: keys enter through the verifier only.
#[derive(Clone)]
pub struct VerifiedWorker {
    worker: WorkerIdentity,
    verified_at: u64,
    expires_at: u64,
    policy_sequence: u64,
    generation: u64,
    capabilities: Vec<String>,
    public_evidence: Option<std::sync::Arc<Value>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Appraisal {
    worker: WorkerIdentity,
    expires_at: u64,
    policy_sequence: u64,
    generation: u64,
    #[serde(default)]
    capabilities: Vec<String>,
}
impl VerifiedWorker {
    pub fn public_evidence(&self) -> Option<Value> {
        self.public_evidence
            .as_ref()
            .map(|value| value.as_ref().clone())
    }
    pub(crate) fn with_public_evidence(mut self, value: Value) -> Self {
        self.public_evidence = Some(std::sync::Arc::new(value));
        self
    }
    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }
    #[cfg(test)]
    pub(crate) fn for_cache_test(worker: WorkerIdentity, expires_at: u64) -> Self {
        Self::for_cache_test_with_capabilities(worker, expires_at, vec!["chat".into()])
    }
    #[cfg(test)]
    pub(crate) fn for_cache_test_with_capabilities(
        worker: WorkerIdentity,
        expires_at: u64,
        capabilities: Vec<String>,
    ) -> Self {
        Self {
            worker,
            verified_at: super::now(),
            expires_at,
            policy_sequence: 1,
            generation: 1,
            capabilities,
            public_evidence: None,
        }
    }
    pub fn identity(&self) -> &WorkerIdentity {
        &self.worker
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn policy_sequence(&self) -> u64 {
        self.policy_sequence
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn supports(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|value| value == capability)
    }
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }
}
pub async fn bounded_json(mut response: reqwest::Response, limit: usize) -> Result<Value> {
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            raw.len() + chunk.len() <= limit,
            "verification/metadata response limit"
        );
        raw.extend_from_slice(&chunk);
    }
    strict::decode(&raw)
}
impl VerifierConfig {
    #[cfg(feature = "test-fixture")]
    pub fn fixture(identity_key: &str) -> Result<Self> {
        ensure!(
            std::env::var("AXIOM_POOL_TEST_ONLY").as_deref() == Ok("1"),
            "explicit test process required"
        );
        let key = ed25519_dalek::VerifyingKey::from_bytes(
            &axiom_pool_protocol::hex_bytes(identity_key, 32)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("key length"))?,
        )?;
        Ok(Self {
            binary: PathBuf::new(),
            binary_sha256: String::new(),
            publisher_key: String::new(),
            minimum_policy_sequence: 0,
            fixture_key: Some(key),
        })
    }
    pub async fn verify(
        &self,
        http: &reqwest::Client,
        evidence: WorkerEvidence,
        challenge: &str,
        expected: &WorkerIdentity,
        minimum_sequence: u64,
        cancel: &CancellationToken,
    ) -> Result<VerifiedWorker> {
        #[cfg(feature = "test-fixture")]
        if let Some(key) = &self.fixture_key {
            ensure!(
                std::env::var("AXIOM_POOL_TEST_ONLY").as_deref() == Ok("1"),
                "explicit test process required"
            );
            expected.validate(true)?;
            let statement: axiom_pool_protocol::types::IdentityStatement =
                axiom_pool_protocol::verify(
                    &evidence.identity,
                    key,
                    axiom_pool_protocol::IDENTITY_DOMAIN,
                )?;
            ensure!(
                expected.evidence_profile == "test-fixture-only"
                    && expected.identity_key == hex::encode(key.as_bytes())
                    && statement.worker == *expected
                    && statement.challenge == challenge
                    && evidence.challenge == challenge
                    && evidence.document == json!({"test_fixture_only":true})
                    && statement.expires_at > super::now()
                    && statement.expires_at <= super::now() + 240,
                "invalid test fixture proof"
            );
            return Ok(VerifiedWorker {
                worker: expected.clone(),
                verified_at: super::now(),
                expires_at: statement.expires_at,
                policy_sequence: 0,
                generation: 0,
                capabilities: Vec::new(),
                public_evidence: None,
            });
        }
        expected.validate(false)?;
        // Structural recognition is not a trust decision. Only profiles whose
        // evidence binds this worker's HPKE/identity keys and signed model
        // release are admitted; a provider's `verified` flag is never an Axiom
        // workload appraisal.
        ensure!(
            matches!(
                expected.evidence_profile.as_str(),
                "tinfoil-gpu-v3" | "axiom-snp-nvidia-v1"
            ),
            "worker evidence profile is not qualified for pool admission"
        );
        ensure!(
            evidence.protocol == PROTOCOL && evidence.challenge == challenge,
            "attestation nonce/protocol mismatch"
        );
        axiom_pool_protocol::hex_bytes(challenge, 32)?;
        axiom_pool_protocol::hex_bytes(&self.publisher_key, 32)?;
        ensure!(
            self.binary.is_absolute()
                && axiom_pool_protocol::sha256(tokio::fs::read(&self.binary).await?)
                    == self.binary_sha256,
            "installed verifier digest mismatch"
        );
        let nvidia = if expected.evidence_profile == "axiom-snp-nvidia-v1" {
            // The pinned direct verifier validates AMD collateral and performs
            // strict NVIDIA v4/claims-v3 appraisal itself. Never route SNP
            // evidence through the Tinfoil/TDX parser or learn a trust root.
            Vec::<Value>::new()
        } else {
            let encoded = evidence.document["device_evidence"]
                .as_str()
                .context("missing GPU evidence")?;
            ensure!(encoded.len() <= 4 * 1024 * 1024, "GPU evidence limit");
            let devices: Value = strict::decode(&STANDARD.decode(encoded)?)?;
            let devices = devices["items"]
                .as_array()
                .context("GPU evidence items missing")?;
            ensure!(devices.len() == 1, "one confidential GPU required");
            let response = http
                .get("https://nras.attestation.nvidia.com/.well-known/jwks.json")
                .timeout(Duration::from_secs(20))
                .send()
                .await?
                .error_for_status()?;
            let jwks = bounded_json(response, 2 * 1024 * 1024).await?;
            let mut nvidia = Vec::new();
            for device in devices {
                ensure!(
                    device["kind"] == "gpu"
                        && device["vendor"] == "nvidia"
                        && device["format"] == "https://tinfoil.sh/format/nvidia-gpu-evidence/v1",
                    "unsupported GPU evidence"
                );
                let payload = match &device["evidence"] {
                    Value::String(s) => strict::decode(s.as_bytes())?,
                    other => other.clone(),
                };
                ensure!(payload["nonce"] == challenge, "GPU nonce mismatch");
                let response = http
                    .post("https://nras.attestation.nvidia.com/v3/attest/gpu")
                    .timeout(Duration::from_secs(20))
                    .json(&payload)
                    .send()
                    .await?
                    .error_for_status()?;
                let value = bounded_json(response, 2 * 1024 * 1024).await?;
                ensure!(
                    value.as_array().is_some_and(|v| v.len() == 2)
                        && value[0][0] == "JWT"
                        && value[1].as_object().is_some_and(|v| v.len() == 1),
                    "complete NVIDIA detached EAT bundle required"
                );
                let jwt = value[0][1].as_str().context("NVIDIA overall JWT missing")?;
                nvidia.push(
                    json!({"device_id":device["id"],"jwt":jwt,"jwks":jwks,"detached":value[1]}),
                );
            }
            nvidia
        };
        let current = super::now();
        let input = json!({"evidence":evidence,"context":{"challenge":challenge,"origin":expected.logical_origin,"publisher_key":self.publisher_key,"model_manifest":expected.model_manifest,"now":current,"minimum_policy_sequence":minimum_sequence.max(self.minimum_policy_sequence)},"nvidia":nvidia});
        let raw = serde_json::to_vec(&input)?;
        ensure!(raw.len() <= 8 * 1024 * 1024, "verifier input limit");
        let output = run_verifier(
            verifier_command(&self.binary)?,
            raw,
            cancel,
            Duration::from_secs(60),
        )
        .await?;
        let appraisal: Appraisal = strict::decode(&output)?;
        ensure!(
            &appraisal.worker == expected
                && appraisal.expires_at > super::now()
                && appraisal.expires_at <= current + 240
                && appraisal.policy_sequence >= minimum_sequence
                && appraisal.generation > 0,
            "worker appraisal mismatch"
        );
        Ok(VerifiedWorker {
            worker: appraisal.worker,
            verified_at: super::now(),
            expires_at: appraisal.expires_at,
            policy_sequence: appraisal.policy_sequence,
            generation: appraisal.generation,
            capabilities: appraisal.capabilities,
            public_evidence: None,
        })
    }
}
