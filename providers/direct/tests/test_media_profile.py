import copy
import hashlib
import json
from pathlib import Path

import pytest

from axiom_direct.comfy_video_engine import (
    PRESET,
    PRESETS,
    STEPS,
    STEPS_V3,
    engine_input,
    expected_progress_steps,
    is_v3_preset,
    render_frames_for,
)
from axiom_direct.models import manifest_inventory, validate_sources
from axiom_direct.release import CLIENT_CONFIG_DOMAIN, capabilities, verify_client_config
from axiom_direct.runtime import check_media_guest_ram, engine_profile
from axiom_direct.strict import sign_document

MEDIA = Path(__file__).resolve().parents[3] / "deploy/direct/media"


def test_media_inventory_contains_only_pinned_role_based_image_and_video_models():
    raw_manifest = json.loads((MEDIA / "models.manifest.json").read_text())
    files = json.loads(manifest_inventory(raw_manifest))["files"]
    image = [f for f in files if f["path"].startswith("image/")]
    video = [f for f in files if f["path"].startswith("video/")]
    assert len(files) == len(image) + len(video) == 9
    assert len(image) == 4
    assert len(video) == 5
    assert sum(f["bytes"] for f in video) == 42_687_204_863
    assert sum(f["bytes"] for f in files) == 60_883_611_791
    assert sum(f["bytes"] for f in files) + 1024**3 < 72 * 1024**3
    # Sealed manifest must carry only role-based paths + bytes + sha256 (zero external repos/URLs).
    assert all(set(f) == {"path", "bytes", "sha256"} for f in files)
    assert not (MEDIA / "models.lock.json").exists()
    # Example external source map schema validates cleanly.
    example_sources = json.loads((MEDIA / "models.sources.example.json").read_text())
    resolved = validate_sources(example_sources)
    assert len(resolved) == 2


def test_media_guest_ram_at_the_floor_and_on_the_production_shape():
    manifest = manifest_inventory(json.loads((MEDIA / "models.manifest.json").read_text()))
    gib = 1024**3
    check_media_guest_ram(manifest, 87 * gib)
    check_media_guest_ram(manifest, 69 * gib)
    with pytest.raises(ValueError, match="at least 69 GiB"):
        check_media_guest_ram(manifest, 69 * gib - 4096)


def test_media_guest_ram_tracks_the_weight_inventory():
    gib = 1024**3
    doc = json.loads((MEDIA / "models.manifest.json").read_text())
    current_bytes = sum(item["bytes"] for item in doc["files"])
    doc["files"][0]["bytes"] += 68 * gib + 1 - current_bytes
    manifest = manifest_inventory(doc)
    with pytest.raises(ValueError, match="at least 81 GiB"):
        check_media_guest_ram(manifest, 80 * gib)
    check_media_guest_ram(manifest, 81 * gib)


def test_signed_media_profile_and_per_process_caps_agree():
    engines = json.loads((MEDIA / "engines.json").read_text())
    assert engines["cuda_memory_fractions"] == {"image": 0.30, "video": 0.63}
    caps = capabilities({"capabilities": ["image", "video"]})
    assert engine_profile(engines, caps) == ["image", "video"]
    with pytest.raises(ValueError):
        engine_profile(engines, ["chat", "image"])
    with pytest.raises(ValueError):
        engine_profile(engines | {"cuda_memory_fractions":{"image":0.5, "video":0.6}}, caps)
    for invalid in ([], ["tools", "vision"], ["video", "image"], ["video", "video"]):
        with pytest.raises(ValueError):
            capabilities({"capabilities": invalid})


@pytest.mark.parametrize("preset", PRESETS)
def test_private_video_digest_binds_order_opening_prompt_preset_and_seed(preset):
    width, height, frames = PRESETS[preset]
    assert width % 32 == height % 32 == 0
    if is_v3_preset(preset):
        assert 1024**2 * 0.95 <= width * height <= 1024**2 * 1.05
        assert frames in (72, 120, 192, 240)
        assert expected_progress_steps(preset) == STEPS_V3
    else:
        assert 768**2 <= width * height <= 960 * 640
        assert frames == (124 if preset == PRESET else 120)
        assert expected_progress_steps(preset) == STEPS
    assert render_frames_for(frames) % 17 == 5
    assert render_frames_for(frames) >= frames
    params = {"preset":preset, "seed":83047, "prompt":"<Picture 1> at a café",
              "references":["aGVsbG8=", "d29ybGQ="], "opening_reference_index":0}
    sha = hashlib.sha256(json.dumps(params, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    value = params | {"request_sha256":sha, "job_id":"02"*32}
    assert engine_input(value) == value
    for change in ({"references":list(reversed(params["references"]))}, {"references":[]}, {"seed":17021},
                   {"opening_reference_index":1}, {"opening_reference_index":2}, {"opening_reference_index":False},
                   {"prompt":"changed"}, {"preset":"unknown"}, {"preset":next(p for p in PRESETS if p != preset)},
                   {"job_id":"x"}, {"destination":"elsewhere"}):
        with pytest.raises(ValueError):
            engine_input(copy.deepcopy(value) | change)


def test_signed_direct_client_config_verifies_and_rejects_invalid_updates():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    now = 1_800_000_000
    payload = {
        "schema": CLIENT_CONFIG_DOMAIN,
        "sequence": 2,
        "issued_at": now - 10,
        "expires_at": None,
        "origin": "https://media.ai.astrea.systems:8443",
        "model_manifest": "98" * 32,
        "minimum_policy_sequence": 24,
        "account_origin": "https://api.ai.astrea.systems",
        "account_issuer_key": "17" * 32,
        "image_price": {
            "version": "astreaai-image-20261203-v1", "currency": "USD",
            "input_microusd_per_million": 0, "cached_input_microusd_per_million": 0,
            "output_microusd_per_million": 0, "image_microusd_per_megapixel_step": 0,
            "request_microusd": 8000,
        },
        "video_price": {
            "version": "astreaai-video-20261203-v1", "currency": "USD",
            "input_microusd_per_million": 0, "cached_input_microusd_per_million": 0,
            "output_microusd_per_million": 0, "image_microusd_per_megapixel_step": 0,
            "request_microusd": 25000,
        },
        "maximum_charge_microusd": 100_000,
        "chat": False,
        "vision": False,
        "tools": False,
        "image_generation": True,
        "video_generation": True,
    }
    doc = sign_document(payload, key, CLIENT_CONFIG_DOMAIN)
    verified, _ = verify_client_config(doc, pub, now, 2)
    assert verified == payload
    multi = payload | {"video_multi_aspect": True}
    verified, _ = verify_client_config(sign_document(multi, key, CLIENT_CONFIG_DOMAIN), pub, now, 2)
    assert verified == multi
    for bad_flag in (multi | {"video_generation": False}, multi | {"video_multi_aspect": 1}):
        with pytest.raises(ValueError):
            verify_client_config(sign_document(bad_flag, key, CLIENT_CONFIG_DOMAIN), pub, now, 2)
    v3 = multi | {
        "video_presets": [p for p in PRESETS if p != PRESET and not is_v3_preset(p)],
        "reference_webp": True,
        "binary_exchange": True,
    }
    verified, _ = verify_client_config(sign_document(v3, key, CLIENT_CONFIG_DOMAIN), pub, now, 2)
    assert verified == v3
    v4 = v3 | {
        "sequence": 4,
        "video_presets": [p for p in PRESETS if is_v3_preset(p)],
        "video_price": {
            "version": "astreaai-video-20261216-v3", "currency": "USD",
            "input_microusd_per_million": 0, "cached_input_microusd_per_million": 0,
            "output_microusd_per_million": 0, "image_microusd_per_megapixel_step": 0,
            "request_microusd": 0, "video_microusd_per_second": 10_000,
        },
        "maximum_charge_microusd": 250_000,
        "image_quality_modes": True,
        "image_ultra_enabled": False,
    }
    verified, _ = verify_client_config(sign_document(v4, key, CLIENT_CONFIG_DOMAIN), pub, now, 4)
    assert verified == v4
    for bad_v4 in (
        v4 | {"image_quality_modes": False, "image_ultra_enabled": True},
        v4 | {"image_generation": False, "image_quality_modes": True},
    ):
        with pytest.raises(ValueError):
            verify_client_config(sign_document(bad_v4, key, CLIENT_CONFIG_DOMAIN), pub, now, 4)
    for bad_v3 in (
        v3 | {"reference_webp": 1},
        v3 | {"binary_exchange": "yes"},
        v3 | {"video_presets": []},
        v3 | {"video_presets": [PRESET]},
        v3 | {"video_presets": ["h3-ref2va-4x3-5s-v2"]},
        v3 | {"video_presets": ["h3-ref2va-1x1-5s-v2", "h3-ref2va-1x1-5s-v2"]},
        v3 | {"video_multi_aspect": False},
        v3 | {"chat": True, "chat_price": payload["image_price"], "image_generation": False, "video_generation": False, "video_multi_aspect": False, "video_presets": ["h3-ref2va-1x1-5s-v2"]},
    ):
        with pytest.raises(ValueError):
            verify_client_config(sign_document(bad_v3, key, CLIENT_CONFIG_DOMAIN), pub, now, 2)
    with pytest.raises(ValueError):
        verify_client_config(doc, pub, now, 3)
    bad = copy.deepcopy(payload)
    bad["video_price"]["output_microusd_per_million"] = 1
    with pytest.raises(ValueError):
        verify_client_config(sign_document(bad, key, CLIENT_CONFIG_DOMAIN), pub, now, 1)


@pytest.mark.parametrize(
    ("account_origin", "worker_origin", "is_media"),
    [
        ("https://api.axiom.stream", "https://worker.ai.astrea.systems:8443", False),
        ("https://api.axiom.stream", "https://media.ai.astrea.systems:8443", True),
        ("https://api.ai.astrea.systems", "https://worker.ai.astrea.systems:8443", False),
        ("https://api.ai.astrea.systems", "https://media.ai.astrea.systems:8443", True),
    ],
)
def test_per_api_origin_sign_client_config_covers_worker_and_media_cutover(
    tmp_path, account_origin, worker_origin, is_media
):
    import sys
    import time
    from types import SimpleNamespace
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    scripts_dir = str(Path(__file__).resolve().parents[3] / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import direct_deploy

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    state = tmp_path / "state"
    keys = state / "keys"
    keys.mkdir(parents=True)
    (keys / "publisher.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (keys / "publisher.pem").chmod(0o600)
    (keys / "authority.json").write_text(json.dumps({"publisher_key": pub}))

    spec = {
        "origin": worker_origin,
        "model_manifest": "98" * 32,
        "minimum_policy_sequence": 26,
        "account_origin": account_origin,
        "account_issuer_key": "17" * 32,
        "image_price": {
            "version": "astreaai-image-20261203-v1", "currency": "USD",
            "input_microusd_per_million": 0, "cached_input_microusd_per_million": 0,
            "output_microusd_per_million": 0, "image_microusd_per_megapixel_step": 0,
            "request_microusd": 8000,
        },
        "maximum_charge_microusd": 250_000 if is_media else 100_000,
        "chat": not is_media,
        "vision": not is_media,
        "tools": not is_media,
        "image_generation": True,
        "video_generation": is_media,
        "image_quality_modes": True,
        "image_ultra_enabled": False,
        "binary_exchange": True,
    }
    if is_media:
        spec["video_multi_aspect"] = True
        spec["video_presets"] = [p for p in PRESETS if is_v3_preset(p)]
        spec["video_price"] = {
            "version": "astreaai-video-20261216-v3", "currency": "USD",
            "input_microusd_per_million": 0, "cached_input_microusd_per_million": 0,
            "output_microusd_per_million": 0, "image_microusd_per_megapixel_step": 0,
            "request_microusd": 0, "video_microusd_per_second": 10_000,
        }
        spec["reference_webp"] = True
    else:
        spec["chat_price"] = {
            "version": "astreaai-chat-v1", "currency": "USD",
            "input_microusd_per_million": 250_000, "cached_input_microusd_per_million": 50_000,
            "output_microusd_per_million": 1_500_000, "image_microusd_per_megapixel_step": 0,
            "request_microusd": 0,
        }

    input_path = tmp_path / "input.json"
    output_path = tmp_path / "signed.json"
    input_path.write_text(json.dumps(spec))
    args = SimpleNamespace(
        client_config_input=input_path,
        client_config_output=output_path,
        client_config_sequence=7,
        policy_lifetime=0,
    )
    direct_deploy.sign_client_config(args, state)
    signed = json.loads(output_path.read_text())
    signed_now = int(time.time())
    verified, _ = verify_client_config(signed, pub, signed_now, 7)
    assert verified["origin"] == worker_origin
    assert verified["account_origin"] == account_origin
    assert verified["sequence"] == 7
    with pytest.raises(ValueError):
        verify_client_config(signed, pub, signed_now, 8)
    wrong_pub = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    with pytest.raises((ValueError, InvalidSignature)):
        verify_client_config(signed, wrong_pub, signed_now, 7)


def test_image_and_video_recipes_accept_single_frame_png_and_webp_references_only(monkeypatch):
    import base64
    from contextlib import nullcontext
    import sys
    from types import SimpleNamespace
    from axiom_direct.comfy_engine import ComfyRecipe, DrainedRenderError
    from axiom_direct.comfy_video_engine import VideoRecipe

    current = {}

    class FakeImage:
        def __init__(self, fmt, n_frames):
            self.format = fmt
            self.n_frames = n_frames
            self.size = (768, 768)
            self.width, self.height = 768, 768

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        info = {}

        def getbands(self):
            return ("R", "G", "B")

        def convert(self, mode):
            return self

    monkeypatch.setitem(
        sys.modules,
        "PIL",
        SimpleNamespace(Image=SimpleNamespace(open=lambda buf: FakeImage(*current["spec"]))),
    )
    class FakeTensor:
        def __init__(self, tag):
            self.tag = tag

        def __truediv__(self, other):
            return self

        def unsqueeze(self, dim):
            return self

    monkeypatch.setitem(
        sys.modules,
        "numpy",
        SimpleNamespace(
            float32="float32",
            array=lambda img, dtype=None: FakeTensor("rgba"),
            asarray=lambda img, dtype=None: FakeTensor("rgb"),
        ),
    )

    class StopRender(Exception):
        pass

    recipe = object.__new__(ComfyRecipe)
    recipe.torch = SimpleNamespace(
        from_numpy=lambda arr: arr,
        no_grad=nullcontext,
    )
    seen_image_refs = []

    def stop_sample(value, images, report):
        seen_image_refs.append(images)
        raise StopRender()

    recipe._sample = stop_sample

    video = object.__new__(VideoRecipe)
    video.torch = recipe.torch
    seen_video_refs = []

    def stop_video(*args, **kwargs):
        seen_video_refs.append(kwargs.get("ref_images"))
        raise StopRender()

    video.clip = SimpleNamespace(clone=lambda: "clip")
    video.video_vae = "vae"
    video.audio_vae = "audio_vae"
    video.h3 = SimpleNamespace(
        MiniMaxH3ReferenceToVideo=SimpleNamespace(execute=stop_video),
    )

    dummy_b64 = base64.b64encode(b"synthetic-image-payload").decode()
    for fmt in ("PNG", "WEBP"):
        current["spec"] = (fmt, 1)
        with pytest.raises(StopRender):
            recipe._generate({"references": [dummy_b64]}, lambda _: None)
        with pytest.raises(StopRender):
            video.generate(
                {
                    "references": [dummy_b64],
                    "prompt": "animate",
                    "preset": PRESET,
                    "opening_reference_index": None,
                    "seed": 1,
                },
                lambda _: None,
            )
    assert len(seen_image_refs) == 2 and len(seen_video_refs) == 2

    for bad_spec in (("WEBP", 2), ("JPEG", 1), ("GIF", 1)):
        current["spec"] = bad_spec
        with pytest.raises(DrainedRenderError, match="PNG or WebP"):
            recipe._generate({"references": [dummy_b64]}, lambda _: None)
        with pytest.raises(ValueError, match="invalid normalized reference"):
            video.generate(
                {
                    "references": [dummy_b64],
                    "prompt": "animate",
                    "preset": PRESET,
                    "opening_reference_index": None,
                    "seed": 1,
                },
                lambda _: None,
            )


@pytest.mark.parametrize(
    ("preset", "expected_pass1", "expected_pass2", "expected_render_frames", "expected_max_step"),
    [
        ("h3-ref2va-16x9-5s-v2", (736, 416), (1024, 576), 124, 8),
        ("h3-ref2va-16x9-10s-v3", (736, 416), (1376, 768), 243, 11),
        ("h3-ref2va-1x1-3s-v3", (544, 544), (1024, 1024), 73, 11),
    ],
)
def test_video_recipe_two_pass_decodes_audio_from_pass1_and_scales_progress(
    monkeypatch, preset, expected_pass1, expected_pass2, expected_render_frames, expected_max_step
):
    import base64
    from contextlib import nullcontext
    import sys
    from types import SimpleNamespace
    from axiom_direct import comfy_video_engine as cve

    class FakeImage:
        format = "PNG"
        n_frames = 1
        size = (512, 512)
        width = height = 512
        info = {}
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def getbands(self): return ("R", "G", "B")
        def convert(self, mode): return self

    class FakeTensor:
        def __truediv__(self, other): return self
        def unsqueeze(self, dim): return self

    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=SimpleNamespace(open=lambda b: FakeImage())))
    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace(float32="float32", asarray=lambda img, dtype=None: FakeTensor()))

    events = []
    progress_reports = []
    hook_holder = {"fn": None}

    def run_sampler(noise, guider, sampler, sigmas, latent):
        tag, total = sigmas
        events.append(("sample", tag, latent))
        for step in range(total + 1):
            hook_holder["fn"](step, total)
        return [f"samples:{tag}"]

    monkeypatch.setattr(cve, "mux", lambda frames, waveform, p: (events.append(("mux", frames, waveform, p)), b"mp4")[1])

    recipe = object.__new__(cve.VideoRecipe)
    recipe.torch = SimpleNamespace(from_numpy=lambda a: a, no_grad=nullcontext)
    recipe.clip = SimpleNamespace(clone=lambda: "clip")
    recipe.video_vae = "vvae"
    recipe.audio_vae = "avae"
    recipe.model = "video-dit-model"
    recipe.upscaler = "3d-upscaler"
    recipe.utils = SimpleNamespace(set_progress_bar_global_hook=lambda fn: hook_holder.__setitem__("fn", fn))
    recipe.h3 = SimpleNamespace(
        MiniMaxH3ReferenceToVideo=SimpleNamespace(
            execute=lambda clip, prompt, w, h, frames, **kw: (
                events.append(("ref2va", w, h, frames, kw.get("audio_vae"))),
                SimpleNamespace(result=("pos", "pass1_latent")),
            )[1]
        ),
        MiniMaxH3LatentUpscaleWithModel=SimpleNamespace(
            execute=lambda up, samples, w, h: (
                events.append(("upscale", up, samples, w, h)),
                ["pass2_latent"],
            )[1]
        ),
    )
    recipe.sampling = SimpleNamespace(
        BasicGuider=SimpleNamespace(execute=lambda m, p: ["guider"]),
        RandomNoise=SimpleNamespace(execute=lambda seed: ["noise"]),
        KSamplerSelect=SimpleNamespace(execute=lambda name: (events.append(("sampler", name)), [name])[1]),
        BasicScheduler=SimpleNamespace(execute=lambda m, sch, steps, d: [(sch, steps)]),
        SamplerCustomAdvanced=SimpleNamespace(execute=run_sampler),
    )
    recipe.audio = SimpleNamespace(
        VAEDecodeAudio=SimpleNamespace(
            execute=lambda avae, samples: (
                events.append(("audio_decode", samples)),
                [{"sample_rate": cve.RATE, "waveform": f"wave:{samples}"}],
            )[1]
        )
    )
    recipe.nodes = SimpleNamespace(
        VAEDecode=lambda: SimpleNamespace(
            decode=lambda vvae, samples: (events.append(("video_decode", samples)), [f"frames:{samples}"])[1]
        )
    )

    out = recipe.generate(
        {
            "references": [base64.b64encode(b"png").decode()],
            "prompt": "test",
            "preset": preset,
            "opening_reference_index": None,
            "seed": 42,
        },
        progress_reports.append,
    )
    assert out == b"mp4"
    assert ("ref2va", *expected_pass1, expected_render_frames, "avae") in events
    assert ("sampler", "lcm") in events
    assert ("audio_decode", "samples:simple") in events
    assert ("upscale", "3d-upscaler", "samples:simple", *expected_pass2) in events
    assert ("video_decode", "samples:linear_quadratic") in events
    assert ("mux", "frames:samples:linear_quadratic", "wave:samples:simple", preset) in events
    assert all(r["max"] == expected_max_step for r in progress_reports)
    vals = [r["value"] for r in progress_reports]
    assert vals == sorted(vals) and vals[0] == 0 and vals[-1] == expected_max_step


def test_video_recipe_reanchors_opening_guide_on_pass2_upscaled_canvas(monkeypatch):
    import base64
    from contextlib import nullcontext
    import sys
    from types import SimpleNamespace
    from axiom_direct import comfy_video_engine as cve

    class FakeImage:
        format = "PNG"
        n_frames = 1
        size = (512, 512)
        width = height = 512
        info = {}
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def getbands(self): return ("R", "G", "B")
        def convert(self, mode): return self

    class FakeTensor:
        def __truediv__(self, other): return self
        def unsqueeze(self, dim): return self

    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=SimpleNamespace(open=lambda b: FakeImage())))
    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace(float32="float32", asarray=lambda img, dtype=None: FakeTensor()))

    guide_calls = []
    sample_guiders = []
    hook_holder = {"fn": None}

    def run_sampler(noise, guider, sampler, sigmas, latent):
        tag, total = sigmas
        sample_guiders.append((tag, guider, latent))
        for step in range(total + 1):
            hook_holder["fn"](step, total)
        return [f"samples:{tag}"]

    monkeypatch.setattr(cve, "mux", lambda frames, waveform, p: b"mp4")

    recipe = object.__new__(cve.VideoRecipe)
    recipe.torch = SimpleNamespace(from_numpy=lambda a: a, no_grad=nullcontext)
    recipe.clip = SimpleNamespace(clone=lambda: "clip")
    recipe.video_vae = "vvae"
    recipe.audio_vae = "avae"
    recipe.model = "video-dit-model"
    recipe.upscaler = "3d-upscaler"
    recipe.utils = SimpleNamespace(set_progress_bar_global_hook=lambda fn: hook_holder.__setitem__("fn", fn))
    recipe.h3 = SimpleNamespace(
        MiniMaxH3ReferenceToVideo=SimpleNamespace(
            execute=lambda clip, prompt, w, h, frames, **kw: SimpleNamespace(result=("base_pos", "pass1_latent"))
        ),
        MiniMaxH3AddGuide=SimpleNamespace(
            execute=lambda pos, latent, frame_idx, vae=None, image=None: (
                guide_calls.append((pos, latent, frame_idx)),
                [f"guided:{latent}"],
            )[1]
        ),
        MiniMaxH3LatentUpscaleWithModel=SimpleNamespace(
            execute=lambda up, samples, w, h: ["pass2_latent"]
        ),
    )
    recipe.sampling = SimpleNamespace(
        BasicGuider=SimpleNamespace(execute=lambda m, p: [f"guider:{p}"]),
        RandomNoise=SimpleNamespace(execute=lambda seed: ["noise"]),
        KSamplerSelect=SimpleNamespace(execute=lambda name: [name]),
        BasicScheduler=SimpleNamespace(execute=lambda m, sch, steps, d: [(sch, steps)]),
        SamplerCustomAdvanced=SimpleNamespace(execute=run_sampler),
    )
    recipe.audio = SimpleNamespace(
        VAEDecodeAudio=SimpleNamespace(execute=lambda avae, samples: [{"sample_rate": cve.RATE, "waveform": "wave"}])
    )
    recipe.nodes = SimpleNamespace(
        VAEDecode=lambda: SimpleNamespace(decode=lambda vvae, samples: ["frames"])
    )

    out = recipe.generate(
        {
            "references": [base64.b64encode(b"png").decode()],
            "prompt": "test",
            "preset": "h3-ref2va-1x1-3s-v3",
            "opening_reference_index": 0,
            "seed": 7,
        },
        lambda _: None,
    )
    assert out == b"mp4"
    # Both passes must anchor from base_pos (never stacking Pass 1's keyframe into Pass 2)
    # against their own target latent grid (pass1_latent vs pass2_latent).
    assert guide_calls == [
        ("base_pos", "pass1_latent", 0),
        ("base_pos", "pass2_latent", 0),
    ]
    assert sample_guiders == [
        ("simple", "guider:guided:pass1_latent", "pass1_latent"),
        ("linear_quadratic", "guider:guided:pass2_latent", "pass2_latent"),
    ]


