//! Independent full-stream decode of the private engine's MP4, before signing.
use anyhow::{Context, Result, ensure};
use axiom_pool_protocol::video;
use serde_json::Value;
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

async fn diagnostic(pipe: impl AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    pipe.take(8193).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() <= 8192, "decoder output limit");
    Ok(bytes)
}

pub(crate) async fn validate_mp4(raw: &[u8], spec: video::VideoSpec) -> Result<()> {
    spec.validate()?;
    ensure!(
        (12..=video::MAX_BYTES).contains(&raw.len()) && &raw[4..8] == b"ftyp",
        "invalid MP4"
    );
    let mut child = tokio::process::Command::new("ffprobe")
        .args(["-v", "error", "-protocol_whitelist", "pipe", "-max_streams", "2",
            "-threads", "2", "-err_detect", "explode", "-f", "mov", "-count_frames",
            "-show_entries", "stream=codec_name,codec_type,width,height,sample_aspect_ratio,avg_frame_rate,nb_read_frames,sample_rate,channels,channel_layout,duration",
            "-of", "json", "-i", "pipe:0"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn()?;
    let mut input = child.stdin.take().context("decoder stdin")?;
    let output = child.stdout.take().context("decoder stdout")?;
    let errors = child.stderr.take().context("decoder stderr")?;
    let ((), stdout, stderr, status) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(
            async {
                input.write_all(raw).await?;
                drop(input);
                Ok(())
            },
            diagnostic(output),
            diagnostic(errors),
            async { Ok(child.wait().await?) },
        )
    })
    .await??;
    ensure!(status.success() && stderr.is_empty(), "MP4 decode failed");
    let info: Value = serde_json::from_slice(&stdout)?;
    let streams = info["streams"].as_array().context("missing MP4 streams")?;
    ensure!(streams.len() == 2, "unexpected MP4 streams");
    let v = streams
        .iter()
        .find(|s| s["codec_type"] == "video")
        .context("missing H.264 stream")?;
    let a = streams
        .iter()
        .find(|s| s["codec_type"] == "audio")
        .context("missing AAC stream")?;
    let duration = a["duration"]
        .as_str()
        .context("missing audio duration")?
        .parse::<f64>()?;
    let seconds = f64::from(spec.frames) / f64::from(spec.fps);
    let audio_frames = (spec.frames * 32_000).div_ceil(spec.fps * 1024);
    let exact_duration = spec.preset.is_exact_duration();
    ensure!(
        v["codec_name"] == "h264"
            && v["width"] == spec.width
            && v["height"] == spec.height
            && (v["sample_aspect_ratio"].is_null() || v["sample_aspect_ratio"] == "1:1")
            && v["avg_frame_rate"] == "24/1"
            && v["nb_read_frames"]
                .as_str()
                .and_then(|n| n.parse::<u32>().ok())
                == Some(spec.frames)
            && (!exact_duration
                || v["duration"].as_str().and_then(|n| n.parse::<f64>().ok()) == Some(seconds))
            && a["codec_name"] == "aac"
            && a["channels"] == 2
            && a["channel_layout"] == "stereo"
            && a["sample_rate"] == "32000"
            && a["nb_read_frames"]
                .as_str()
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|n| n.abs_diff(audio_frames) <= 1)
            && (duration - seconds).abs()
                <= if exact_duration {
                    1.0 / 32000.0
                } else {
                    1024.0 / 32000.0
                },
        "decoded streams differ from H3 preset"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn five_second_av_fixtures_match_only_their_requested_canvas() {
        use video::VideoPreset::{Landscape5s, Portrait5s, Square5s};
        // Encoded by the production mux from synthetic decoded RGB and stereo tensors.
        let clips: &[(&[u8], video::VideoPreset)] = &[
            (
                include_bytes!("../tests/fixtures/h3-square-5s.mp4"),
                Square5s,
            ),
            (
                include_bytes!("../tests/fixtures/h3-landscape-5s.mp4"),
                Landscape5s,
            ),
            (
                include_bytes!("../tests/fixtures/h3-portrait-5s.mp4"),
                Portrait5s,
            ),
        ];
        for &(bytes, preset) in clips {
            for expected in [Square5s, Landscape5s, Portrait5s] {
                assert_eq!(
                    validate_mp4(bytes, expected.spec()).await.is_ok(),
                    preset == expected
                );
            }
        }
    }

    #[tokio::test]
    async fn independent_decoder_reads_both_tracks_and_rejects_truncated_media() {
        let mp4 = include_bytes!("../tests/fixtures/h3-synthetic.mp4");
        let spec = video::VideoPreset::H3Ref2va768V1.spec();
        validate_mp4(mp4, spec).await.unwrap();
        assert!(
            validate_mp4(mp4, video::VideoPreset::Square5s.spec())
                .await
                .is_err()
        );
        assert!(validate_mp4(&mp4[..mp4.len() / 2], spec).await.is_err());
        assert!(
            validate_mp4(include_bytes!("../tests/fixtures/blue-256.png"), spec)
                .await
                .is_err()
        );
    }
}
