use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::{crypto::Identity, strict, types::WorkerIdentity};
use axiom_worker::{
    admission::HttpAdmission,
    bootstrap::{Collector, Config, Provider, check_models},
    engine::PrivateEngines,
    runtime::{ControllerSpec, Core},
};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use std::{path::Path, sync::Arc, time::Duration};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    if run().await.is_err() {
        eprintln!("worker startup or execution boundary failed");
        std::process::exit(1)
    }
}
async fn run() -> Result<()> {
    let mut arguments = std::env::args().skip(1);
    let path = arguments
        .next()
        .context("worker configuration path required")?;
    if path == "--capabilities" {
        ensure!(arguments.next().is_none(), "invalid capability arguments");
        println!("{}", serde_json::to_string(axiom_worker::CAPABILITIES)?);
        return Ok(());
    }
    let direct = match (arguments.next(), arguments.next()) {
        (None, None) => false,
        (Some(mode), None) if mode == "--direct" => true,
        _ => anyhow::bail!("invalid worker arguments"),
    };
    let raw = std::fs::read(&path)?;
    ensure!(raw.len() <= 64 * 1024, "configuration limit");
    let mut cfg: Config = strict::decode(&raw)?;
    #[cfg(feature = "media-only")]
    ensure!(
        direct
            && cfg.provider == Provider::Direct
            && !cfg.fixture
            && cfg.llm_origin.is_none()
            && cfg.llm_model.is_none()
            && cfg.image_origin.as_deref() == Some("http://127.0.0.1:8080")
            && cfg.video_origin.as_deref() == Some("http://127.0.0.1:8081"),
        "media-only binary requires the measured image and video engines"
    );
    if direct {
        return axiom_worker::direct::run(cfg).await;
    }
    ensure!(
        cfg.additional_controllers.is_empty(),
        "additional controllers are supported only by the direct worker"
    );
    ensure!(
        !cfg.fixture
            || (cfg!(feature = "test-fixture")
                && std::env::var("AXIOM_POOL_TEST_ONLY").as_deref() == Ok("1")),
        "test fixture not enabled"
    );
    axiom_pool_protocol::origin(&cfg.public_origin, cfg.fixture)?;
    axiom_pool_protocol::origin(&cfg.controller_origin, cfg.fixture)?;
    axiom_pool_protocol::origin(&cfg.issuer, cfg.fixture)?;
    axiom_pool_protocol::hex_bytes(&cfg.worker_id, 16)?;
    if cfg.provider == Provider::Direct {
        ensure!(
            !cfg.fixture
                && cfg.listen == "127.0.0.1:8005".parse()?
                && cfg.encryption_key_file.as_os_str().is_empty()
                && cfg.identity_key_file.as_os_str().is_empty(),
            "direct workers require loopback ingress and in-process boot keys"
        );
    }
    if !cfg.fixture {
        let discovered = axiom_worker::bootstrap::discover_deployment(&cfg).await?;
        ensure!(
            cfg.deployment_digest.is_empty() || cfg.deployment_digest == discovered,
            "configured deployment mismatch"
        );
        cfg.deployment_digest = discovered;
    }
    axiom_pool_protocol::hex_bytes(&cfg.deployment_digest, 32)?;
    // A frontend restart cannot assume old GPU jobs stopped. This marker is
    // retained in VM-private state; replace the complete VM to clear it.
    let parent = cfg
        .boot_state_file
        .parent()
        .context("boot marker directory")?;
    ensure!(parent.is_dir(), "private boot state directory required");
    let _boot = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&cfg.boot_state_file)?;
    let (crypto, key) = if cfg.provider == Provider::Direct {
        let encryption = Zeroizing::new(rand::random::<[u8; 32]>());
        let signing = Zeroizing::new(rand::random::<[u8; 32]>());
        (
            Identity::from_bytes(encryption.as_ref())?,
            ed25519_dalek::SigningKey::from_bytes(&signing),
        )
    } else {
        private(&cfg.encryption_key_file)?;
        private(&cfg.identity_key_file)?;
        let encryption = Zeroizing::new(std::fs::read_to_string(&cfg.encryption_key_file)?);
        let signing = Zeroizing::new(std::fs::read_to_string(&cfg.identity_key_file)?);
        if cfg.fixture {
            (
                Identity::from_bytes(&axiom_pool_protocol::hex_bytes(encryption.trim(), 32)?)?,
                ed25519_dalek::SigningKey::from_bytes(
                    &axiom_pool_protocol::hex_bytes(signing.trim(), 32)?
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("key length"))?,
                ),
            )
        } else {
            (
                Identity::from_pkcs8_pem(&encryption)?,
                ed25519_dalek::SigningKey::from_pkcs8_pem(&signing)?,
            )
        }
    };
    let root = cfg.model_root.clone();
    let manifest = cfg.model_manifest_file.clone();
    let model_manifest =
        tokio::task::spawn_blocking(move || check_models(&root, &manifest)).await??;
    let identity = WorkerIdentity {
        worker_id: cfg.worker_id.clone(),
        boot_id: axiom_pool_protocol::random_challenge(),
        encryption_key: crypto.public_key.clone(),
        identity_key: hex::encode(key.verifying_key().as_bytes()),
        model_manifest,
        logical_origin: cfg.public_origin.clone(),
        evidence_profile: if cfg.fixture {
            "test-fixture-only"
        } else if cfg.provider == Provider::Direct {
            "axiom-snp-nvidia-v1"
        } else {
            "tinfoil-gpu-v3"
        }
        .into(),
        deployment_digest: cfg.deployment_digest.clone(),
    };
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(90))
        .build()?;
    let collector = Collector::new(identity.clone(), key.clone(), cfg.clone());
    let certificate = collector.register(&http).await?;
    let issuer_key = ed25519_dalek::VerifyingKey::from_bytes(
        &axiom_pool_protocol::hex_bytes(&cfg.issuer_key, 32)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("key length"))?,
    )?;
    let admission = Arc::new(HttpAdmission::new(
        cfg.controller_origin.clone(),
        identity.clone(),
        key.clone(),
        cfg.fixture,
        parent.join("receipts"),
    )?);
    let engine = Arc::new(PrivateEngines::new(
        cfg.llm_origin.clone(),
        cfg.image_origin.clone(),
        cfg.llm_model.clone(),
        cfg.video_origin.clone(),
    )?);
    #[cfg(feature = "test-fixture")]
    let core = if cfg.fixture {
        Core::fixture(
            identity,
            crypto,
            key,
            ControllerSpec {
                issuer: cfg.issuer.clone(),
                issuer_key,
                admission,
            },
            certificate,
            engine,
        )?
    } else {
        Core::new(
            identity,
            crypto,
            key,
            ControllerSpec {
                issuer: cfg.issuer.clone(),
                issuer_key,
                admission,
            },
            certificate,
            engine,
        )?
    };
    #[cfg(not(feature = "test-fixture"))]
    let core = Core::new(
        identity,
        crypto,
        key,
        ControllerSpec {
            issuer: cfg.issuer.clone(),
            issuer_key,
            admission,
        },
        certificate,
        engine,
    )?;
    let renewal = core.clone();
    let renewal_collector = collector.clone();
    tokio::spawn(async move {
        loop {
            let remaining = renewal
                .admission_expires_at()
                .saturating_sub(axiom_worker::now());
            tokio::time::sleep(Duration::from_secs(
                remaining.saturating_sub(90).clamp(1, 120),
            ))
            .await;
            match renewal_collector
                .register(&http)
                .await
                .and_then(|cert| renewal.renew(&cert))
            {
                Ok(()) => {}
                Err(_) => {
                    // An outage does not diagnose engine failure. Existing
                    // authorization expires locally; later valid renewal can
                    // restore readiness, never bypass a ledger quarantine.
                    eprintln!("controller lease renewal unavailable");
                    tokio::time::sleep(Duration::from_secs(20)).await;
                }
            }
        }
    });
    let evidence = collector.clone();
    let router = axiom_worker::runtime::router(core.clone()).route(
        "/v1/attestation",
        axum::routing::post(move |body: axum::body::Bytes| {
            axiom_worker::bootstrap::challenge_handler(evidence.clone(), body)
        }),
    );
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    eprintln!("worker encrypted ingress ready");
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            core.quarantine();
        })
        .await?;
    Ok(())
}
fn private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            path.metadata()?.permissions().mode() & 0o077 == 0,
            "boot key permissions must be private"
        );
    }
    Ok(())
}
