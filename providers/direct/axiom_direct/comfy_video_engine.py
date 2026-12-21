"""Memory-only, single-job 2-pass H3 Ref2VA renderer for the measured media profile."""
import base64
import gc
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import re
import resource
import sys
import tempfile

from .media_runtime import stage
from .comfy_engine import EngineService, MAX_PNG, MAX_REFERENCE_PIXELS, configure_cuda

REVISION = "5ed33eab17f850482deb13e58f15949d65bdbe5c"
PRESET = "h3-ref2va-768-v1"
RENDER_FRAMES, FPS, RATE = 124, 24, 32000
PASS1_STEPS, PASS2_STEPS, PASS2_DENOISE = 8, 3, 0.30
STEPS = PASS1_STEPS
STEPS_V3 = PASS1_STEPS + PASS2_STEPS

# Pass 1 runs at ~0.3 MP on MiniMax-H3's 32px grid before 3D latent upscaling to Pass 2.
PASS1_BY_ASPECT = {
    "1x1": (544, 544),
    "16x9": (736, 416),
    "9x16": (416, 736),
    "4x3": (640, 480),
    "3x4": (480, 640),
    "3x2": (672, 448),
    "2x3": (448, 672),
}

V3_DIMENSIONS_BY_ASPECT = {
    "1x1": (1024, 1024),
    "16x9": (1376, 768),
    "9x16": (768, 1376),
    "4x3": (1184, 896),
    "3x4": (896, 1184),
    "3x2": (1248, 832),
    "2x3": (832, 1248),
}

# H3 decodes on a 17k+5 frame grid. Keep its native window and trim both
# tracks together when encoding exact-duration outputs.
PRESETS = {
    PRESET: (768, 768, RENDER_FRAMES),
    "h3-ref2va-1x1-5s-v2": (768, 768, 5 * FPS),
    "h3-ref2va-16x9-5s-v2": (1024, 576, 5 * FPS),
    "h3-ref2va-9x16-5s-v2": (576, 1024, 5 * FPS),
    "h3-ref2va-4x3-5s-v2": (896, 672, 5 * FPS),
    "h3-ref2va-3x4-5s-v2": (672, 896, 5 * FPS),
    "h3-ref2va-3x2-5s-v2": (960, 640, 5 * FPS),
    "h3-ref2va-2x3-5s-v2": (640, 960, 5 * FPS),
}
for _aspect, (_w, _h) in V3_DIMENSIONS_BY_ASPECT.items():
    for _secs in (3, 5, 8, 10):
        PRESETS[f"h3-ref2va-{_aspect}-{_secs}s-v3"] = (_w, _h, _secs * FPS)

MAX_MP4 = 40 * 1024**2
DIFFUSION = "video_dit.safetensors"
ENCODER = "video_text_encoder.safetensors"
VIDEO_VAE = "video_vae.safetensors"
AUDIO_VAE = "audio_vae.safetensors"
UPSCALER = "video_latent_upscaler.safetensors"


def is_v3_preset(preset):
    return preset.endswith("-v3")


def render_frames_for(output_frames):
    """Snap output frame count up onto MiniMax-H3's native 17k+5 frame grid."""
    base = max(5, int(output_frames))
    return base + (5 - (base % 17)) % 17


def pass1_dimensions(preset):
    if preset == PRESET:
        return PASS1_BY_ASPECT["1x1"]
    parts = preset.split("-")
    if len(parts) >= 3 and parts[2] in PASS1_BY_ASPECT:
        return PASS1_BY_ASPECT[parts[2]]
    raise ValueError("unknown video preset aspect")


def expected_progress_steps(preset):
    return STEPS_V3 if is_v3_preset(preset) else STEPS


def engine_input(value):
    fields = {"prompt", "references", "opening_reference_index", "seed", "preset"}
    if not isinstance(value, dict) or set(value) != fields | {"job_id", "request_sha256"}:
        raise ValueError("invalid video request")
    refs, index = value["references"], value["opening_reference_index"]
    if (not isinstance(value["preset"], str) or value["preset"] not in PRESETS
            or type(value["seed"]) is not int or not 0 <= value["seed"] <= 0xffffffff
            or not isinstance(value["prompt"], str) or not value["prompt"].strip()
            or len(value["prompt"].encode()) > 8192 or not isinstance(refs, list) or not 1 <= len(refs) <= 2
            or any(not isinstance(r, str) or not 0 < len(r) <= 4 * ((MAX_PNG + 2) // 3) for r in refs)
            or index is not None and (type(index) is not int or not 0 <= index < len(refs))
            or not isinstance(value["job_id"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["job_id"])):
        raise ValueError("invalid video preset or inputs")
    raw = json.dumps({k: value[k] for k in fields}, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    if value["request_sha256"] != hashlib.sha256(raw).hexdigest():
        raise ValueError("video request digest mismatch")
    return value


def mux(frames, waveform, preset):
    """Mux the actual decoded VAE outputs into a streamable A/V MP4 in RAM."""
    import av
    import numpy as np
    from fractions import Fraction
    width, height, output_frames = PRESETS[preset]
    render_frames = render_frames_for(output_frames)
    samples = round(output_frames * RATE / FPS)
    if tuple(frames.shape) != (render_frames, height, width, 3) or waveform.shape[0:2] != (1, 2):
        raise ValueError("unexpected H3 output shape")
    # The H3 audio latent is rounded on the model's 40 Hz grid.
    if abs(waveform.shape[2] - round(render_frames * RATE / FPS)) > RATE // FPS:
        raise ValueError("unexpected audio duration")
    audio = np.zeros((2, samples), dtype=np.float32)
    count = min(samples, waveform.shape[2])
    audio[:, :count] = waveform[0, :, :count].float().cpu().numpy()
    # faststart needs a seekable, reopenable file for its second pass.
    with os.fdopen(os.memfd_create("axiom-mp4", os.MFD_CLOEXEC), "w+b") as output:
        with av.open(f"/proc/self/fd/{output.fileno()}", "w", format="mp4", options={"movflags":"+faststart"}) as container:
            video = container.add_stream("libx264", rate=FPS)
            video.width, video.height, video.pix_fmt = width, height, "yuv420p"
            video.options = {"crf":"18", "preset":"veryfast", "bf":"0"}
            sound = container.add_stream("aac", rate=RATE)
            sound.layout = "stereo"
            sound.bit_rate = 128000
            for i, pixels in enumerate(frames[:output_frames]):
                rgb = pixels.clamp(0, 1).mul(255).round().byte().cpu().numpy()
                frame = av.VideoFrame.from_ndarray(rgb, format="rgb24")
                frame.pts, frame.time_base = i, Fraction(1, FPS)
                for packet in video.encode(frame):
                    container.mux(packet)
                start, end = round(i * RATE / FPS), round((i + 1) * RATE / FPS)
                frame = av.AudioFrame.from_ndarray(np.ascontiguousarray(audio[:, start:end]), format="fltp", layout="stereo")
                frame.pts, frame.sample_rate, frame.time_base = start, RATE, Fraction(1, RATE)
                for packet in sound.encode(frame):
                    container.mux(packet)
            for stream in (video, sound):
                for packet in stream.encode(None):
                    container.mux(packet)
        if os.fstat(output.fileno()).st_size > MAX_MP4:
            raise ValueError("MP4 byte limit")
        output.seek(0)
        return output.read()


class VideoRecipe:
    preset = PRESET

    def __init__(self):
        root = Path("/opt/ComfyUI-video")
        if (root / "AXIOM_REVISION").read_text().strip() != REVISION:
            raise RuntimeError("video engine revision differs")
        # runtime.load already authenticated every model into the read-only tmpfs.
        models = Path("/models/video")
        self.workspace = tempfile.TemporaryDirectory(prefix="axiom-comfy-video-")
        sys.path.insert(0, str(root))
        import comfy.options
        comfy.options.enable_args_parsing()
        sys.argv = [str(root / "main.py"), "--base-directory", self.workspace.name,
                    "--preview-method", "none", "--disable-all-custom-nodes", "--disable-partner-nodes",
                    "--disable-assets", "--disable-metadata"]
        import torch
        configure_cuda(torch, sys.argv)
        import folder_paths
        import nodes
        from comfy import model_management, utils
        from comfy_extras import (
            nodes_audio,
            nodes_custom_sampler,
            nodes_hunyuan,
            nodes_minimax_h3,
            nodes_model_advanced,
            nodes_sparse_attention,
        )
        for kind in ("diffusion_models", "text_encoders", "vae", "loras", "latent_upscale_models"):
            folder_paths.folder_names_and_paths[kind] = ([str(models / kind)], {".safetensors"})
        folder_paths.folder_names_and_paths["embeddings"] = ([], {".safetensors"})
        torch.set_num_threads(4)
        torch.set_num_interop_threads(1)
        self.torch, self.nodes, self.management, self.utils = torch, nodes, model_management, utils
        self.audio, self.sampling, self.h3 = nodes_audio, nodes_custom_sampler, nodes_minimax_h3
        base = nodes.UNETLoader().load_unet(DIFFUSION, "default")[0]
        shifted = self.h3.MiniMaxH3SigmaShift.execute(base, 12.0, 3.0)[0]
        sparse = nodes_sparse_attention.BlockSparseAttention.execute(
            shifted,
            selection={"selection": "sla", "keep_percent": 13.0},
            start_percent=0.2,
            end_percent=1.0,
            dense_blocks="",
            min_tokens=12288,
            extra_tokens=256,
            sink_conditioning="exact_kv_and_rows",
            verbose=False,
        )[0]
        self.model = nodes_model_advanced.ModelAttentionBackend.execute(
            sparse, "comfy kitchen attention"
        )[0]
        self.upscaler = nodes_hunyuan.LatentUpscaleModelLoader.execute(UPSCALER)[0]
        self.clip = nodes.CLIPLoader().load_clip(ENCODER, "minimax", "default")[0]
        self.video_vae = nodes.VAELoader().load_vae(VIDEO_VAE)[0]
        self.audio_vae = nodes.VAELoader().load_vae(AUDIO_VAE)[0]

    def generate(self, value, report):
        import numpy as np
        from PIL import Image
        with stage("references"):
            refs = {}
            for i, encoded in enumerate(value["references"], 1):
                raw = base64.b64decode(encoded, validate=True)
                if len(raw) > MAX_PNG:
                    raise ValueError("reference byte limit")
                with Image.open(io.BytesIO(raw)) as image:
                    if (image.format not in ("PNG", "WEBP") or getattr(image, "n_frames", 1) != 1 or max(image.size) > 8192
                            or image.width * image.height > MAX_REFERENCE_PIXELS):
                        raise ValueError("invalid normalized reference")
                    # Match the Qwen vision matte for both the reference and the guide.
                    # Dropping alpha directly exposes arbitrary hidden RGB to H3.
                    if "A" in image.getbands() or "transparency" in image.info:
                        rgba = image.convert("RGBA")
                        rgb = Image.new("RGB", image.size, "white")
                        rgb.paste(rgba, mask=rgba.getchannel("A"))
                    else:
                        rgb = image.convert("RGB")
                    refs[f"ref_image_{i}"] = self.torch.from_numpy(np.asarray(rgb, dtype=np.float32) / 255).unsqueeze(0)
        with self.torch.no_grad():
            preset = value["preset"]
            width, height, output_frames = PRESETS[preset]
            pass1_w, pass1_h = pass1_dimensions(preset)
            render_frames = render_frames_for(output_frames)
            with stage("conditioning"):
                base_positive, latent = self.h3.MiniMaxH3ReferenceToVideo.execute(
                    self.clip.clone(), value["prompt"], pass1_w, pass1_h, render_frames,
                    ref_image_size="match", vae=self.video_vae, audio_vae=self.audio_vae, ref_images=refs).result
                opening = value["opening_reference_index"]
                positive_pass1 = base_positive
                if opening is not None:
                    positive_pass1 = self.h3.MiniMaxH3AddGuide.execute(base_positive, latent, 0, vae=self.video_vae,
                                                                       image=refs[f"ref_image_{opening + 1}"])[0]
            guider_pass1 = self.sampling.BasicGuider.execute(self.model, positive_pass1)[0]
            noise = self.sampling.RandomNoise.execute(value["seed"])[0]
            sampler = self.sampling.KSamplerSelect.execute("lcm")[0]
            sigmas_pass1 = self.sampling.BasicScheduler.execute(self.model, "simple", PASS1_STEPS, 1.0)[0]
            sigmas_pass2 = self.sampling.BasicScheduler.execute(
                self.model, "linear_quadratic", PASS2_STEPS, PASS2_DENOISE
            )[0]

            total_reported = expected_progress_steps(preset)
            last_reported = 0

            def emit_progress(combined_step):
                nonlocal last_reported
                if is_v3_preset(preset):
                    scaled = combined_step
                else:
                    # Legacy v1/v2 FrameVerifier expects exact 0..=8 step scale.
                    scaled = (combined_step * STEPS) // STEPS_V3
                if scaled > last_reported or (combined_step == 0 and last_reported == 0):
                    last_reported = scaled
                    report({"kind": "progress", "value": scaled, "max": total_reported})

            def progress_pass1(current, total, preview=None, **kwargs):
                if total != PASS1_STEPS or not 0 <= current <= PASS1_STEPS:
                    raise RuntimeError("unexpected H3 pass-1 step")
                emit_progress(current)

            def progress_pass2(current, total, preview=None, **kwargs):
                if total != PASS2_STEPS or not 0 <= current <= PASS2_STEPS:
                    raise RuntimeError("unexpected H3 pass-2 step")
                emit_progress(PASS1_STEPS + current)

            self.utils.set_progress_bar_global_hook(progress_pass1)
            try:
                with stage("sampling"):
                    pass1_samples = self.sampling.SamplerCustomAdvanced.execute(
                        noise, guider_pass1, sampler, sigmas_pass1, latent
                    )[0]
            finally:
                self.utils.set_progress_bar_global_hook(None)

            # Decode audio from Pass 1 so Pass 2's 3-step visual refine never degrades audio.
            with stage("decode"):
                audio = self.audio.VAEDecodeAudio.execute(self.audio_vae, pass1_samples)[0]
            if audio["sample_rate"] != RATE:
                raise RuntimeError("unexpected audio sample rate")

            with stage("upscale"):
                upscaled = self.h3.MiniMaxH3LatentUpscaleWithModel.execute(
                    self.upscaler, pass1_samples, width, height
                )[0]
            if opening is not None:
                # MiniMax H3 keyframes share the target latent's spatial grid, so Pass 2
                # must re-anchor the opening guide against the upscaled canvas rather than
                # reusing Pass 1's ~0.3 MP keyframe latent.
                with stage("conditioning"):
                    positive_pass2 = self.h3.MiniMaxH3AddGuide.execute(base_positive, upscaled, 0, vae=self.video_vae,
                                                                       image=refs[f"ref_image_{opening + 1}"])[0]
                guider_pass2 = self.sampling.BasicGuider.execute(self.model, positive_pass2)[0]
            else:
                guider_pass2 = guider_pass1
            self.utils.set_progress_bar_global_hook(progress_pass2)
            try:
                with stage("sampling"):
                    pass2_samples = self.sampling.SamplerCustomAdvanced.execute(
                        noise, guider_pass2, sampler, sigmas_pass2, upscaled
                    )[0]
            finally:
                self.utils.set_progress_bar_global_hook(None)

            with stage("decode"):
                frames = self.nodes.VAEDecode().decode(self.video_vae, pass2_samples)[0]
            with stage("encode"):
                return mux(frames, audio["waveform"], preset)

    def cleanup(self):
        self.utils.set_progress_bar_global_hook(None)
        gc.collect()
        self.management.cleanup_models()
        self.torch.cuda.synchronize()
        self.torch.cuda.empty_cache()


def main():
    from aiohttp import web
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    logging.disable(logging.CRITICAL)
    service = EngineService(VideoRecipe(), os.environ["AXIOM_VIDEO_ENGINE_TOKEN"], validate=engine_input, media="video", isolated=True)
    web.run_app(service.application(), host="127.0.0.1", port=8081, access_log=None, print=None, handler_cancellation=False)


if __name__ == "__main__":
    main()
