"""Private, memory-only ComfyUI execution of the pinned Qwen 2.1 recipe.

No PromptServer, graph executor, history, uploads, output files or custom nodes
are started. The Axiom scheduler owns admission; this process admits one job
and drains its GPU task even if its IPC reader disconnects.
"""
import asyncio
import base64
import contextlib
import gc
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
from time import perf_counter_ns

from .media_runtime import RenderStats, count, plan_prefix, stage
from .image_policy import (UNCENSORED_LORA_FILE, UNCENSORED_LORA_BYTES,
                           UNCENSORED_LORA_SHA256)
from .runtime_policy import default_runtime, validate_runtime, runtime_digest, selected_image_policy

COMFY_REVISION = "19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab"
MEDIA_COMFY_REVISION = "5ed33eab17f850482deb13e58f15949d65bdbe5c"
MEDIA_IMAGE_DIFFUSION = "image_dit.safetensors"
MEDIA_IMAGE_TEXT_ENCODER = "image_text_encoder.safetensors"
MEDIA_IMAGE_VAE = "image_vae.safetensors"
MEDIA_IMAGE_TURBO_LORA = "image_turbo_lora.safetensors"
MEDIA_V3_NEGATIVE_PROMPT = (
    "artifacts, gpt-image, washed-out colors, low quality, low resolution, "
    "AI slop, blurry, missing fingers, badly drawn hands"
)
MODEL_FILES = {
    "diffusion_models/qwen_image_2.1_turbo_int8_convrot.safetensors": (7256787829, "8144a0182964aa8403ad6dbc011db837304167d235161b9aabaa8532e967314c"),
    "text_encoders/qwen3vl_8b_int8_convrot.safetensors": (9350798360, "8bfd0f6e12abf2d2d697ecc888e5e90b0d6741d6708f05799f53afa560452e8f"),
    "vae/qwen_image_2.1_vae_bf16.safetensors": (675509688, "bb21f7473051e1ac368515dd3f2e15cd44d7a11748ee8823e1ddca3e4876b7c9"),
    UNCENSORED_LORA_FILE: (UNCENSORED_LORA_BYTES, UNCENSORED_LORA_SHA256),
}
MEDIA_MODEL_FILES = {
    f"diffusion_models/{MEDIA_IMAGE_DIFFUSION}": (7256784368, "4d92d5538253ab36e6a73b056cce5f697950f4303cb9e6686a3198d0ea13f9e8"),
    f"text_encoders/{MEDIA_IMAGE_TEXT_ENCODER}": (9350798360, "8bfd0f6e12abf2d2d697ecc888e5e90b0d6741d6708f05799f53afa560452e8f"),
    f"vae/{MEDIA_IMAGE_VAE}": (675509688, "bb21f7473051e1ac368515dd3f2e15cd44d7a11748ee8823e1ddca3e4876b7c9"),
    f"loras/{MEDIA_IMAGE_TURBO_LORA}": (913314512, "208dd43250e1e01467ba190572ae2e7107a7870ec1ff026bc65f791fa1e80e95"),
}
SIGMAS = "1,0.978453,0.95418,0.926626,0.89508,0.845148,0.704534,0.414568,0"
FAST_STEPS = 8
QUALITY_STEPS = 25
QUALITY_CFG = 3.0
MAX_REQUEST = 144 * 1024 * 1024
MAX_PNG = 20 * 1024 * 1024
MAX_REFERENCE_PIXELS = 2048 ** 2


def image_reference_pixel_budget(reference_count):
    """Per-reference pixel cap matching axiom_pool_protocol::vision (~1.35 MP total)."""
    if reference_count <= 1:
        return 1024 * 1024
    if reference_count == 2:
        return 768 * 768
    if reference_count == 3:
        return 640 * 640
    if reference_count == 4:
        return 576 * 576
    return 512 * 512


def target_reference_dimensions(width, height, max_pixels):
    """Aspect-preserving downscale target on Comfy's 32-pixel grid."""
    import math
    if width <= 0 or height <= 0:
        raise ValueError("invalid reference dimensions")
    area = width * height
    if area <= max_pixels and width % 32 == 0 and height % 32 == 0:
        return width, height
    scale = min(1.0, math.sqrt(max_pixels / area))
    target_w = max(32, int(math.floor((width * scale / 32.0) + 1e-9)) * 32)
    target_h = max(32, int(math.floor((height * scale / 32.0) + 1e-9)) * 32)
    while target_w * target_h > max_pixels and (target_w > 32 or target_h > 32):
        if target_w >= target_h and target_w > 32:
            target_w -= 32
        elif target_h > 32:
            target_h -= 32
        else:
            break
    return target_w, target_h


def resize_reference_lanczos_linear(rgba_u8, target_w, target_h):
    """Resize an HxWx4 uint8 sRGB image in linear light with premultiplied alpha + Lanczos3.

    Matches axiom_pool_protocol::vision::resize_rgba so multi-reference downscaling
    never suffers sRGB darkening or alpha fringe halos. Returns HxWx4 float32 in [0, 1].
    """
    import numpy as np
    from PIL import Image
    height, width = rgba_u8.shape[0], rgba_u8.shape[1]
    if (width, height) == (target_w, target_h):
        return rgba_u8.astype(np.float32) / 255.0
    srgb = rgba_u8.astype(np.float32) / 255.0
    rgb = srgb[:, :, :3]
    alpha = srgb[:, :, 3:4]
    linear = np.where(rgb <= 0.04045, rgb / 12.92, np.power((rgb + 0.055) / 1.055, 2.4))
    premul = np.concatenate([linear * alpha, alpha], axis=-1).astype(np.float32, copy=False)
    resampling = getattr(Image, "Resampling", Image).LANCZOS
    channels = [
        np.asarray(Image.fromarray(premul[:, :, c], mode="F").resize((target_w, target_h), resampling), dtype=np.float32)
        for c in range(4)
    ]
    resized = np.stack(channels, axis=-1)
    out_alpha = np.clip(resized[:, :, 3:4], 0.0, 1.0)
    safe_alpha = np.where(out_alpha > 1e-6, out_alpha, 1.0)
    unpremul = np.where(out_alpha > 1e-6, np.clip(resized[:, :, :3] / safe_alpha, 0.0, 1.0), 0.0)
    out_rgb = np.where(
        unpremul <= 0.0031308,
        unpremul * 12.92,
        1.055 * np.power(np.maximum(unpremul, 0.0), 1.0 / 2.4) - 0.055,
    )
    out_rgb = np.clip(out_rgb, 0.0, 1.0)
    return np.concatenate([out_rgb, out_alpha], axis=-1).astype(np.float32, copy=False)


def engine_input(value):
    if (not isinstance(value, dict) or set(value) - {"uncensored", "steps", "runtime", "runtime_policy_sha256"} != {"job_id", "request_sha256", "prompt", "seed", "width", "height", "references"}
            or type(value.get("uncensored", False)) is not bool
            or type(value.get("steps", FAST_STEPS)) is not int
            or value.get("steps", FAST_STEPS) not in (FAST_STEPS, QUALITY_STEPS)
            or any(not isinstance(value[k], str) or not re.fullmatch(r"[0-9a-f]{64}", value[k]) for k in ("job_id", "request_sha256"))
            or not isinstance(value["prompt"], str) or not value["prompt"].strip() or len(value["prompt"].encode()) > 8192
            or type(value["seed"]) is not int or not 0 <= value["seed"] <= 0xffffffff
            or any(type(value[k]) is not int or not 256 <= value[k] <= 8192 or value[k] % 32 for k in ("width", "height"))
            or value["width"] * value["height"] > 2048 ** 2
            or not isinstance(value["references"], list) or len(value["references"]) > 5
            or any(not isinstance(r, str) or len(r) > 28 * 1024 * 1024 for r in value["references"])):
        raise ValueError("invalid private engine request")
    if "runtime" in value or "runtime_policy_sha256" in value:
        runtime = validate_runtime(value.get("runtime"))
        if value.get("runtime_policy_sha256") != runtime_digest(runtime):
            raise ValueError("private runtime policy binding differs")
        if len(value["references"]) > runtime["image"]["max_references"] or value["width"] * value["height"] > runtime["image"]["max_pixels"]:
            raise ValueError("private runtime resource limit")
    return value


def configure_cuda(torch, argv):
    fraction = os.environ.get("AXIOM_CUDA_MEMORY_FRACTION")
    if fraction is not None:
        fraction = float(fraction)
        if not 0 < fraction < 1:
            raise ValueError("invalid CUDA memory fraction")
        # DynamicVRAM can allocate outside the PyTorch caching allocator.
        argv.append("--disable-dynamic-vram")
        torch.cuda.set_per_process_memory_fraction(fraction, device=0)
        return fraction


def _on_readonly_mount(path, mountinfo_path=Path("/proc/self/mountinfo")):
    """Return True only when path resolves inside a read-only mount point."""
    try:
        resolved = path.resolve(strict=True)
        lines = mountinfo_path.read_text().splitlines()
    except OSError:
        return False
    best_mount = None
    best_ro = False
    for line in lines:
        fields = line.split()
        if len(fields) < 6:
            continue
        mount_point = Path(fields[4])
        if resolved == mount_point or mount_point in resolved.parents:
            depth = len(mount_point.parts)
            if best_mount is None or depth > best_mount:
                best_mount = depth
                best_ro = "ro" in fields[5].split(",")
    return best_mount is not None and best_ro


class ComfyRecipe:
    def __init__(self):
        # Comfy dependencies live in a separate, locked interpreter environment.
        self.model_profile = os.environ.get("AXIOM_IMAGE_MODEL_PROFILE", "legacy")
        if self.model_profile not in ("legacy", "media-v3"):
            raise RuntimeError("unsupported image model profile")
        root = Path(os.environ.get("AXIOM_COMFY_ROOT", "/opt/ComfyUI"))
        model_root = Path(os.environ.get("AXIOM_COMFY_MODEL_ROOT", "/models/image"))
        expected_revision = MEDIA_COMFY_REVISION if self.model_profile == "media-v3" else COMFY_REVISION
        expected_models = MEDIA_MODEL_FILES if self.model_profile == "media-v3" else MODEL_FILES
        marker = root / "AXIOM_REVISION"
        if marker.is_file():
            revision = marker.read_text().strip()
        else:
            import subprocess
            revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        if revision != expected_revision:
            raise RuntimeError("Comfy source revision differs")
        # runtime.load already authenticated every model into read-only tmpfs.
        # Skip the redundant re-hash only when explicitly signaled and the
        # model directory is verified read-only.
        preverified = (os.environ.get("AXIOM_MODELS_PREVERIFIED") == "1"
                       and _on_readonly_mount(model_root))
        for name, (size, digest) in expected_models.items():
            p = model_root / name
            if p.is_symlink() or p.stat().st_size != size:
                raise RuntimeError("Comfy model inventory differs")
            if not preverified:
                with p.open("rb") as source:
                    if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                        raise RuntimeError("Comfy model hash differs")
        self.workspace = tempfile.TemporaryDirectory(prefix="axiom-comfy-")
        sys.path.insert(0, str(root))
        import comfy.options
        comfy.options.enable_args_parsing()
        sys.argv = [str(root / "main.py"), "--base-directory", self.workspace.name,
                    "--preview-method", "none", "--reserve-vram", "2",
                    "--disable-all-custom-nodes", "--disable-partner-nodes", "--disable-metadata", "--disable-assets"]
        import torch
        self.fraction = configure_cuda(torch, sys.argv)
        import nodes
        import folder_paths
        import comfy.model_management
        import comfy.utils
        from comfy_extras import nodes_custom_sampler, nodes_qwen
        for kind in ("diffusion_models", "text_encoders", "vae", "loras"):
            folder_paths.folder_names_and_paths[kind] = ([str(model_root / kind)], {".safetensors"})
        folder_paths.folder_names_and_paths["embeddings"] = ([], {".safetensors"})
        torch.set_num_threads(4)
        torch.set_num_interop_threads(1)
        self.torch, self.nodes = torch, nodes
        self.model_root = model_root
        self.sampling, self.qwen = nodes_custom_sampler, nodes_qwen
        self.utils, self.management = comfy.utils, comfy.model_management
        # Only weights survive a request. No graph/node/conditioning cache exists.
        if self.model_profile == "media-v3":
            self.model = nodes.UNETLoader().load_unet(MEDIA_IMAGE_DIFFUSION, "default")[0]
            self.turbo_model = nodes.LoraLoaderModelOnly().load_lora_model_only(
                self.model, MEDIA_IMAGE_TURBO_LORA, 1.0)[0]
            if self.model.patches or not self.turbo_model.patches:
                raise RuntimeError("Turbo adapter did not patch media-v3 image base weights")
            self.uncensored_model = self.model
            self.runtime = default_runtime()
            self.clip = nodes.CLIPLoader().load_clip(MEDIA_IMAGE_TEXT_ENCODER, "qwen_image", "default")[0]
            self.vae = nodes.VAELoader().load_vae(MEDIA_IMAGE_VAE)[0]
        else:
            self.model = nodes.UNETLoader().load_unet("qwen_image_2.1_turbo_int8_convrot.safetensors", "default")[0]
            self.turbo_model = self.model
            self.runtime = default_runtime()
            self.uncensored_model = self.model
            spec = self.runtime["image"]["lora"]
            if spec is not None:
                self.uncensored_model = nodes.LoraLoaderModelOnly().load_lora_model_only(
                    self.model, spec["name"], spec["strength"])[0]
                if self.model.patches or len(self.uncensored_model.patches) != spec["patches"]:
                    raise RuntimeError("uncensored adapter did not match the pinned image model")
            self.clip = nodes.CLIPLoader().load_clip("qwen3vl_8b_int8_convrot.safetensors", "qwen_image", "default")[0]
            self.vae = nodes.VAELoader().load_vae("qwen_image_2.1_vae_bf16.safetensors")[0]
        self.runtime_key = runtime_digest(self.runtime)

    def configure_runtime(self, runtime):
        """Only EngineService's exclusively owned job may replace this patcher."""
        runtime = validate_runtime(runtime)
        digest = runtime_digest(runtime)
        if digest == self.runtime_key:
            return
        spec = runtime["image"]["lora"]
        if spec == self.runtime["image"]["lora"]:
            self.runtime, self.runtime_key = runtime, digest
            return
        model = self.model
        if spec is not None:
            path = self.model_root / "loras" / spec["name"]
            if path.is_symlink() or not path.is_file():
                raise ValueError("configured adapter is not installed")
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != spec["sha256"]:
                    raise ValueError("configured adapter hash differs")
            if spec["strength"] != 0:
                try:
                    model = self.nodes.LoraLoaderModelOnly().load_lora_model_only(self.model, spec["name"], spec["strength"])[0]
                except Exception:
                    raise ValueError("configured adapter could not be loaded") from None
            if self.model.patches or spec["strength"] != 0 and len(model.patches) != spec["patches"]:
                raise ValueError("configured adapter does not match the model")
        # Commit only after validation. Base weights and the GPU process survive.
        self.uncensored_model, self.runtime, self.runtime_key = model, runtime, digest

    def generate(self, value, report):
        # Library prints must not put prompt fragments in supervisor diagnostics.
        with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            return self._generate(value, report)

    def _generate(self, value, report):
        import numpy as np
        from PIL import Image
        with stage("references"):
            images = {}
            ref_count = len(value["references"])
            ref_budget = image_reference_pixel_budget(ref_count) if getattr(self, "model_profile", "legacy") == "media-v3" else MAX_REFERENCE_PIXELS
            for i, encoded in enumerate(value["references"], 1):
                raw = base64.b64decode(encoded, validate=True)
                if len(raw) > MAX_PNG:
                    raise DrainedRenderError("reference byte limit")
                with Image.open(io.BytesIO(raw)) as image:
                    if (image.format not in ("PNG", "WEBP") or getattr(image, "n_frames", 1) != 1
                            or max(image.size) > 8192 or image.width * image.height > MAX_REFERENCE_PIXELS):
                        raise DrainedRenderError("normalized PNG or WebP reference required")
                    rgba = image.convert("RGBA")
                    if getattr(self, "model_profile", "legacy") == "media-v3":
                        target_w, target_h = target_reference_dimensions(image.width, image.height, ref_budget)
                        if (target_w, target_h) != (image.width, image.height):
                            arr = resize_reference_lanczos_linear(np.asarray(rgba, dtype=np.uint8), target_w, target_h)
                        else:
                            arr = np.array(rgba, dtype=np.float32) / 255.0
                    else:
                        arr = np.array(rgba, dtype=np.float32) / 255.0
                    images[f"image_{i}"] = self.torch.from_numpy(arr).unsqueeze(0)
        # LoRA switching restores parameter backups on the next request. Those
        # tensors need version counters; inference_mode makes them unrestorable.
        with self.torch.no_grad():
            return self._sample(value, images, report)

    def _positive(self, clip, prompt, images):
        """Positive half of pinned TextEncodeQwenImage21 at resolution=0.

        Inputs are ordered by _generate. The vision tower sees alpha over white,
        while the VAE receives the original RGBA tensor at the prepared size.
        """
        import node_helpers
        vision, latents = [], []
        for image in images.values():
            rgba = image[:1]
            alpha = rgba[..., 3:]
            vision.append(rgba[..., :3] * alpha + (1.0 - alpha))
            latents.append(self.vae.encode(rgba))
        tokens = clip.tokenize(prompt, images=vision, keep_vision=not latents, prevent_empty_text=True)
        positive = clip.encode_from_tokens_scheduled(tokens)
        if latents:
            positive = node_helpers.conditioning_set_values(positive, {"reference_latents": latents}, append=True)
        return positive

    def _sample(self, value, images, report):
        import numpy as np
        from PIL import Image
        profile = getattr(self, "model_profile", "legacy")
        requested_steps = value.get("steps", FAST_STEPS)
        if profile == "media-v3":
            quality_mode = requested_steps == QUALITY_STEPS
            selected = self.model if quality_mode else self.turbo_model
            negative_prompt = MEDIA_V3_NEGATIVE_PROMPT if quality_mode else ""
            cfg = QUALITY_CFG if quality_mode else 1.0
            sampler_name = "euler"
            steps = QUALITY_STEPS if quality_mode else FAST_STEPS
        else:
            if requested_steps != FAST_STEPS:
                raise DrainedRenderError("legacy image engine supports only 8 steps")
            # Each job selects an immutable patcher. Never append adapters to a
            # previously patched model or carry the previous request's mode forward.
            selected = self.uncensored_model if value.get("uncensored", False) and self.runtime["image"]["lora"] is not None else self.model
            settings = self.runtime["image"]
            negative_prompt = ""
            cfg = settings["cfg"]
            sampler_name = settings["sampler"]
            steps = len(settings["sigmas"]) - 1
        clip = self.clip.clone()
        # Only use this path for the pinned, unmodified CFG 1 sampler. Preserve
        # upstream rounding for old, unaligned clients and all custom guidance.
        options = selected.model_options
        single = (cfg == 1 and not negative_prompt
                  and not options.get("disable_cfg1_optimization")
                  and not any(key.startswith("sampler_") for key in options)
                  and all(img.shape[1] % 32 == img.shape[2] % 32 == 0 for img in images.values()))
        with stage("conditioning"):
            if single:
                count("single_pass")
                branches = [self._positive(clip, value["prompt"], images)]
            else:
                positive, negative, _ = self.qwen.TextEncodeQwenImage21.execute(
                    clip, value["prompt"], negative_prompt, vae=self.vae, resolution=0, images=images).result
                branches = [positive, negative]
        placement = plan_prefix(self.torch, self.management, selected, clip, branches,
                                value["width"] * value["height"], getattr(self, "fraction", None))
        model = self.qwen.QwenImage21Cache.execute(selected, placement, "default")[0]
        if single:
            guider = self.sampling.BasicGuider.execute(model, branches[0])[0]
        else:
            guider = self.sampling.CFGGuider.execute(model, *branches, cfg)[0]
        noise = self.sampling.RandomNoise.execute(value["seed"])[0]
        sampler = self.sampling.KSamplerSelect.execute(sampler_name)[0]
        if profile == "media-v3":
            if quality_mode:
                sigmas = self.sampling.BasicScheduler.execute(model, "simple", QUALITY_STEPS, 1.0)[0]
            else:
                sigmas = self.sampling.ManualSigmas.execute(SIGMAS)[0]
        else:
            sigmas = self.sampling.ManualSigmas.execute(",".join(str(s) for s in settings["sigmas"]))[0]
        latent = self.nodes.EmptyLatentImage().generate(value["width"], value["height"], 1)[0]
        def progress(current, total, preview=None, **kwargs):
            if type(current) is not int or type(total) is not int or total != steps or not 0 <= current <= total:
                raise RuntimeError("unexpected sampler counters")
            report({"kind": "progress", "value": current, "max": total})
        self.utils.set_progress_bar_global_hook(progress)
        try:
            with stage("sampling"):
                sampled = self.sampling.SamplerCustomAdvanced.execute(noise, guider, sampler, sigmas, latent)[0]
        finally:
            self.utils.set_progress_bar_global_hook(None)
        with stage("decode"):
            pixels = self.nodes.VAEDecode().decode(self.vae, sampled)[0]
        if pixels.shape[0] != 1:
            raise RuntimeError("unexpected output batch")
        array = np.clip(255.0 * pixels[0].cpu().numpy(), 0, 255).astype(np.uint8)
        output = io.BytesIO()
        with stage("encode"):
            Image.fromarray(array).save(output, format="PNG", compress_level=4)
        if output.tell() > MAX_PNG:
            raise DrainedRenderError("output image byte limit")
        return output.getvalue()

    def cleanup(self):
        self.utils.set_progress_bar_global_hook(None)
        self.model.model.current_patcher = None  # Clears Qwen's per-run prefix cache.
        stage = self.clip.cond_stage_model
        for module in stage.modules():
            if hasattr(module, "image_spans"):
                module.image_spans = []
        gc.collect()
        self.management.cleanup_models()
        self.torch.cuda.synchronize()
        self.torch.cuda.empty_cache()


class DrainedRenderError(Exception):
    """Generation failed but the GPU cleanup subsequently completed."""


class EngineService:
    def __init__(self, recipe, token, *, validate=engine_input, media="image", isolated=False):
        if not re.fullmatch(r"[0-9a-f]{64}", token):
            raise ValueError("private engine token required")
        self.recipe, self.token = recipe, token
        self.validate, self.media, self.isolated = validate, media, isolated
        self.active, self.healthy = False, True
        self.running = None
        self.stats = RenderStats()

    def _authorize(self, request):
        from aiohttp import web
        if not hmac.compare_digest(request.headers.get("Authorization", ""), "Bearer " + self.token):
            raise web.HTTPForbidden()

    async def cancel(self, request):
        from aiohttp import web
        self._authorize(request)
        if not request.content_length or request.content_length > 512:
            raise web.HTTPBadRequest()
        job = await request.json()
        if self.running is None or job != self.running[0]:
            raise web.HTTPConflict()
        self.running[1].set()
        # Acknowledges the signal only. Wait for the original response to drain.
        return web.Response(status=202)

    async def metrics(self, request):
        from aiohttp import web
        self._authorize(request)
        return web.json_response(dict(self.stats.totals), headers={"Cache-Control": "no-store"})

    @staticmethod
    def _refuse(submitted):
        """Refuse a job that failed validation, before anything ran for it.

        Naming the job proves to the worker that this job never started. Every
        other failure leaves that open, so it must not use this answer.
        """
        from aiohttp import web
        names = ("job_id", "request_sha256")
        owner = {name: submitted.get(name) for name in names} if isinstance(submitted, dict) else {}
        if not owner or any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in owner.values()):
            raise web.HTTPBadRequest()
        return web.json_response({"kind": "refused", **owner}, status=400, headers={"Cache-Control": "no-store"})

    async def generate(self, request):
        from aiohttp import web
        self._authorize(request)
        if self.active or not self.healthy:
            raise web.HTTPServiceUnavailable()
        self.active = True  # Claim before awaiting body reads, including concurrent submissions.
        try:
            submitted = await request.json()
            try:
                value = self.validate(submitted)
            except (ValueError, TypeError, KeyError):
                self.active = False
                return self._refuse(submitted)
            if hasattr(self.recipe, "configure_runtime"):
                configure = asyncio.create_task(asyncio.to_thread(self.recipe.configure_runtime, value.get("runtime", default_runtime())))
                try:
                    await asyncio.shield(configure)
                except BaseException:
                    # Cancellation cannot transfer ownership while a CPU loader
                    # is still constructing or committing this job's patcher.
                    while not configure.done():
                        try:
                            await asyncio.shield(configure)
                        except asyncio.CancelledError:
                            continue
                        except BaseException:
                            break
                    raise
        except (ValueError, TypeError, KeyError):
            self.active = False
            raise web.HTTPBadRequest() from None
        except BaseException:
            self.active = False
            raise
        # Progress callbacks and the done sentinel are posted in order. A reader
        # can fall behind by at most one job (up to 64 signed sampling steps).
        queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        cancelled = threading.Event()
        self.running = ({"job_id": value["job_id"], "request_sha256": value["request_sha256"]}, cancelled)

        def report(event):
            if cancelled.is_set():
                count("cancelled")
                raise DrainedRenderError()
            loop.call_soon_threadsafe(queue.put_nowait, event)

        def execute():
            cuda = getattr(getattr(self.recipe, "torch", None), "cuda", None)
            with self.stats.render(cuda):
                try:
                    return self.recipe.generate(value, report)
                except DrainedRenderError:
                    raise
                except Exception:
                    if self.isolated:
                        raise DrainedRenderError from None
                    raise
                finally:
                    with stage("cleanup"):
                        self.recipe.cleanup()

        task = asyncio.create_task(asyncio.to_thread(execute))
        task.add_done_callback(lambda _: queue.put_nowait(None))
        response = web.StreamResponse(headers={"Content-Type": "application/x-ndjson", "Cache-Control": "no-store"})
        async def send(event):
            event = {"job_id": value["job_id"], "request_sha256": value["request_sha256"], **event}
            await response.write(json.dumps(event, separators=(",", ":")).encode() + b"\n")
        try:
            await response.prepare(request)
            while (event := await queue.get()) is not None:
                await send(event)
            raw = await asyncio.shield(task)  # Cleanup has completed before result delivery.
            delivery_start = perf_counter_ns()
            result = {"kind": "result", self.media + "_base64": base64.b64encode(raw).decode(),
                      self.media + "_sha256": hashlib.sha256(raw).hexdigest()}
            if self.media == "image":
                result.update(selected_image_policy(value.get("uncensored", False), value.get("runtime")))
                if "runtime_policy_sha256" in value:
                    result["runtime_policy_sha256"] = value["runtime_policy_sha256"]
            await send(result)
            await response.write_eof()
            self.stats.totals["ipc_delivery_us"] += (perf_counter_ns() - delivery_start) // 1000
        except DrainedRenderError:
            await send({"kind": "drained_error"})
            await response.write_eof()
        except (ConnectionError, asyncio.CancelledError):
            raise
        except Exception:
            self.healthy = False
            # Do not expose exception text or a traceback containing request data.
            try:
                await send({"kind": "error"})
            except ConnectionError:
                pass
        finally:
            # Reader cancellation never transfers the running GPU to another job.
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    continue
                except Exception:
                    break
            if task.cancelled() or (task.exception() is not None and not isinstance(task.exception(), DrainedRenderError)):
                self.healthy = False
            self.running = None
            self.active = False
            value.clear()
        return response

    def application(self):
        from aiohttp import web
        app = web.Application(client_max_size=MAX_REQUEST)
        async def health(request):
            if self.media == "video":
                return web.json_response({"engine":"comfyui", "ready":self.healthy,
                                          "preset":self.recipe.preset}, status=200 if self.healthy else 503)
            runtime = getattr(self.recipe, "runtime", default_runtime())
            return web.json_response({"engine": "comfyui", "ready": self.healthy,
                "references": runtime["image"]["max_references"],
                "uncensored_lora": selected_image_policy(True, runtime)["lora"],
                "runtime_policy_sha256": runtime_digest(runtime)}, status=200 if self.healthy else 503)
        app.router.add_get("/axiom/v1/health", health)
        app.router.add_post("/axiom/v1/cancel", self.cancel)
        app.router.add_get("/axiom/v1/metrics", self.metrics)
        app.router.add_post("/axiom/v1/generate", self.generate)
        return app


def main():
    import logging
    import resource
    from aiohttp import web
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    logging.disable(logging.CRITICAL)
    service = EngineService(ComfyRecipe(), os.environ["AXIOM_IMAGE_ENGINE_TOKEN"],
                            isolated="AXIOM_CUDA_MEMORY_FRACTION" in os.environ)
    web.run_app(service.application(), host="127.0.0.1", port=int(os.environ.get("AXIOM_IMAGE_PORT", "8080")), access_log=None, print=None, handler_cancellation=False)


if __name__ == "__main__":
    main()
