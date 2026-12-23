//! Offline AMD appraisal for NEAR's dstack worker group. Gateway, peer set,
//! GPU verdicts and request receipts remain mandatory in the NEAR client.
use crate::{json, now, snp, strict::sha256};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MODEL: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated";
// dstack OS 0.6.8, unified sha256sum.txt hash. The app identity stays
// stable across compatible changes to the measured deployment manifest.
const OS_IMAGE: &str = "c85866a6d545383b7dfd3d8b87196b441a6db420074e7d63ba67bf1b8025785b";
const APP_ID: &str = "284c9a1e083a2e66f8472366e34e0d19b79b5ddd";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Worker {
    pub model: String,
    pub nonce: String,
    pub signing_public_key: String,
    pub tls_fingerprint: String,
    pub app_compose: String,
    pub dstack_attestation: String,
    pub amd_collateral: Value,
}

#[derive(Debug, Serialize)]
pub struct Measurements {
    pub measurement: String,
    pub os_image_hash: String,
    pub app_id: String,
    pub compose_hash: String,
    pub expires_at: u64,
}

// The NEAR profile only emits canonical two-byte SCALE lengths for these
// strings. Reject other envelope versions, embedded certs, events or suffixes.
fn document<'a>(input: &mut &'a [u8]) -> Result<&'a str> {
    let n = u16::from_le_bytes(input.split_off(..2).context("missing length")?.try_into()?);
    ensure!(n & 3 == 1 && n >> 2 >= 64, "invalid SCALE length");
    Ok(std::str::from_utf8(
        input
            .split_off(..usize::from(n >> 2))
            .context("truncated document")?,
    )?)
}

fn envelope<'a>(raw: &'a [u8], expected: &[u8; 64]) -> Result<(&'a [u8], &'a str)> {
    let mut rest = raw
        .strip_prefix(&[0, 3, 0x81, 0x12])
        .context("dstack V0 SNP required")?;
    let report = rest.split_off(..1184).context("missing report")?;
    ensure!(rest.split_off_first() == Some(&0), "embedded certificates");
    let mr = document(&mut rest)?;
    ensure!(
        rest.split_off_first() == Some(&0) && rest.split_off(..64) == Some(expected),
        "unexpected events or report data"
    );
    let vm = document(&mut rest)?;
    ensure!(rest.is_empty(), "trailing dstack evidence");
    let config: Value = json::decode(vm.as_bytes())?;
    ensure!(config["mr_config"] == mr, "inconsistent mr_config");
    json::decode::<Value>(mr.as_bytes())?;
    Ok((report, vm))
}

#[derive(Deserialize)]
struct Compose {
    services: Services,
}
#[derive(Deserialize)]
struct Services {
    #[serde(rename = "proxy-dsv41-abliterated")]
    proxy: Proxy,
}
#[derive(Deserialize)]
struct Proxy {
    environment: Vec<String>,
}

fn verify_model(manifest: &str) -> Result<()> {
    let app: Value = json::decode(manifest.as_bytes())?;
    ensure!(app["runner"] == "docker-compose", "unexpected runner");
    let compose: Compose = serde_saphyr::from_str(
        app["docker_compose_file"]
            .as_str()
            .context("compose required")?,
    )?;
    let mut models = compose
        .services
        .proxy
        .environment
        .iter()
        .filter_map(|v| v.strip_prefix("MODEL_NAME="));
    ensure!(
        models.next() == Some(MODEL) && models.next().is_none(),
        "worker model mismatch"
    );
    Ok(())
}

pub fn verify(worker: &Worker) -> Result<Measurements> {
    ensure!(
        worker.model == MODEL
            && worker.dstack_attestation.len() <= 65536
            && worker.app_compose.len() <= 1024 * 1024,
        "invalid NEAR worker"
    );
    let mut expected = [0; 64];
    hex::decode_to_slice(&worker.nonce, &mut expected[32..])?;
    let mut identity = [0; 64];
    hex::decode_to_slice(&worker.signing_public_key, &mut identity[..32])?;
    hex::decode_to_slice(&worker.tls_fingerprint, &mut identity[32..])?;
    expected[..32].copy_from_slice(&Sha256::digest(identity));
    let raw = hex::decode(&worker.dstack_attestation)?;
    let (report, vm) = envelope(&raw, &expected)?;
    // Same installed Turin policy as deploy/direct/vendor-roots.json.
    let policy = json!({
        "product": "Turin",
        "root_sha256": "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a",
        "minimum_tcb": {"fmc": 1, "bootloader": 3, "tee": 2, "snp": 6, "microcode": 98}
    });
    let (measurement, expires_at) =
        snp::verify(report, &expected, &policy, &worker.amd_collateral, now()?)?;
    let launch = crate::dstack_sev::verify_sev_launch(
        (&report[144..192]).try_into()?,
        (&report[192..224]).try_into()?,
        vm,
    )?;
    let os_image_hash = hex::encode(launch.os_image_hash);
    let app_id = hex::encode(launch.mr_config.app_id.context("missing app id")?);
    let compose_hash = hex::encode(launch.mr_config.compose_hash);
    ensure!(
        os_image_hash == OS_IMAGE
            && app_id == APP_ID
            && compose_hash == sha256(&worker.app_compose),
        "unexpected dstack deployment"
    );
    verify_model(&worker.app_compose)?;
    ensure!(expires_at > now()?, "AMD collateral expired");
    Ok(Measurements {
        measurement,
        os_image_hash,
        app_id,
        compose_hash,
        expires_at,
    })
}

pub fn verify_input(raw: &[u8]) -> Result<Value> {
    ensure!(raw.len() <= crate::MAX_INPUT, "verifier input bound");
    Ok(serde_json::to_value(verify(&json::decode(raw)?)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_correct_service_can_declare_the_model() {
        let app = |service: &str, entries: &str| {
            json!({
            "runner":"docker-compose",
            "docker_compose_file":format!("services:\n  {service}:\n    environment:\n{entries}")
        }).to_string()
        };
        let declaration = format!("      - MODEL_NAME={MODEL}\n");
        let service = "proxy-dsv41-abliterated";
        verify_model(&app(service, &declaration)).unwrap();
        assert!(verify_model(&app("other", &declaration)).is_err());
        assert!(verify_model(&app(service, &declaration.replace("1214", "1017"))).is_err());
        assert!(verify_model(&app(service, &declaration.repeat(2))).is_err());
    }

    #[test]
    fn only_canonical_snp_envelopes_with_the_exact_challenge() {
        fn append(raw: &mut Vec<u8>, document: &str) {
            raw.extend_from_slice(&((document.len() as u16) << 2 | 1).to_le_bytes());
            raw.extend_from_slice(document.as_bytes());
        }
        let mr = json!({"value": "a".repeat(70)}).to_string();
        let mut raw = vec![0, 3, 0x81, 0x12];
        raw.resize(1189, 0);
        append(&mut raw, &mr);
        raw.push(0);
        raw.extend([7; 64]);
        append(&mut raw, &json!({"mr_config":mr}).to_string());
        envelope(&raw, &[7; 64]).unwrap();
        for n in 0..raw.len() {
            assert!(envelope(&raw[..n], &[7; 64]).is_err());
        }
        assert!(envelope(&raw, &[8; 64]).is_err());
        for n in [0, 1, 2, 1188, 1189, 1200] {
            let mut changed = raw.clone();
            changed[n] ^= 1;
            assert!(envelope(&changed, &[7; 64]).is_err());
        }
        raw.push(0);
        assert!(envelope(&raw, &[7; 64]).is_err());
    }
}
