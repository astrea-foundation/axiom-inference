//! Run a single operator-authorized, attested Ref2VA staging request.
use anyhow::{Context, Result, ensure};
use axiom_pool_client::direct::{DirectClient, DirectConfig};
use axiom_pool_protocol::{
    strict,
    types::{Input, Limits},
    video::VideoPreset,
    vision::InlineImage,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    prompt: String,
    preset: Option<VideoPreset>,
    references: Vec<PathBuf>,
    opening_reference_index: Option<u32>,
    seed: u32,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: direct-video CLIENT.json REQUEST.json OUTPUT.mp4"
    );
    let cfg: DirectConfig = strict::decode(&std::fs::read(&args[0])?)?;
    let job: Request = strict::decode(&std::fs::read(&args[1])?)?;
    ensure!(
        (1..=2).contains(&job.references.len()),
        "one or two PNG references required"
    );
    ensure!(
        !std::path::Path::new(&args[2]).try_exists()?,
        "choose a new output path"
    );
    let format = if cfg.reference_webp {
        axiom_pool_protocol::vision::ReferenceFormat::Webp
    } else {
        axiom_pool_protocol::vision::ReferenceFormat::Png
    };
    let references = job
        .references
        .into_iter()
        .map(|path| {
            ensure!(
                std::fs::metadata(&path)?.len()
                    <= axiom_pool_protocol::vision::MAX_REFERENCE_BYTES as u64,
                "reference byte limit"
            );
            InlineImage::from_video_reference_upload(
                "image/png",
                &STANDARD.encode(std::fs::read(path)?),
                format,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let preset = job.preset.unwrap_or(if cfg.video_multi_aspect {
        VideoPreset::Square5s
    } else {
        VideoPreset::H3Ref2va768V1
    });
    let limits = Limits {
        context_tokens: 1,
        output_tokens: 1,
        input_bytes: axiom_pool_protocol::MAX_REQUEST as u64,
        output_bytes: axiom_pool_protocol::MAX_RESPONSE as u64,
        image_pixels: 0,
        image_steps: 0,
        input_image_pixels: references.iter().map(InlineImage::pixels).sum(),
        video: Some(preset.spec()),
        deadline: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 480,
    };
    let client = DirectClient::new(cfg)?;
    let (worker, result) = client
        .execute_with(
            Input::Video {
                prompt: job.prompt,
                references,
                preset,
                opening_reference_index: job.opening_reference_index,
                seed: job.seed,
            },
            limits,
            None,
            |frame| async move {
                if frame.kind == "video_progress" {
                    eprintln!("Sampling step {} of 8", frame.data["step"]);
                }
                Ok(())
            },
            CancellationToken::new(),
        )
        .await?;
    let bytes = result.video.context("missing authenticated video")?;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&args[2])?
        .write_all(&bytes)?;
    println!(
        "{}",
        serde_json::json!({"worker":worker.identity(), "sha256":axiom_pool_protocol::sha256(&bytes),
        "bytes":bytes.len(), "receipt":result.terminal.receipt})
    );
    Ok(())
}
