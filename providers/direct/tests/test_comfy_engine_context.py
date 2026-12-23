from contextlib import contextmanager
import sys
from types import SimpleNamespace
import pytest

from axiom_direct.comfy_engine import ComfyRecipe


@pytest.mark.parametrize("uncensored", [False, True])
def test_2k_outputs_use_the_base_model_and_unscaled_references(monkeypatch, uncensored):
    from axiom_direct.comfy_engine import engine_input
    from axiom_direct.runtime_policy import default_runtime

    value = {"job_id": "11" * 32, "request_sha256": "22" * 32,
             "prompt": "A blue teapot", "seed": 42, "width": 2048, "height": 2048,
             "references": [], "uncensored": uncensored}
    assert engine_input(value) == value
    with pytest.raises(ValueError):
        engine_input(value | {"width": 2080})
    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=object()))
    calls = {}
    class Sampled(Exception):
        pass
    def encode(clip, prompt, negative, **kwargs):
        calls.update(kwargs)
        return SimpleNamespace(result=("positive", "negative", "reference latent"))
    def sample(*args):
        calls["sample"] = args
        raise Sampled
    recipe = object.__new__(ComfyRecipe)
    recipe.model = SimpleNamespace(model_options={"disable_cfg1_optimization": True})
    recipe.fraction = None
    recipe.torch = recipe.management = None
    recipe.uncensored_model = "disabled adapter"
    recipe.clip = SimpleNamespace(clone=lambda: "clip")
    recipe.vae = "vae"
    recipe.runtime = default_runtime()
    def cache(model, *args):
        calls["selected_model"] = model
        return [model]
    recipe.qwen = SimpleNamespace(QwenImage21Cache=SimpleNamespace(execute=cache),
                                 TextEncodeQwenImage21=SimpleNamespace(execute=encode))
    recipe.sampling = SimpleNamespace(
        CFGGuider=SimpleNamespace(execute=lambda *args: [args[-1]]),
        RandomNoise=SimpleNamespace(execute=lambda seed: [seed]),
        KSamplerSelect=SimpleNamespace(execute=lambda name: [name]),
        ManualSigmas=SimpleNamespace(execute=lambda sigmas: [sigmas]),
        SamplerCustomAdvanced=SimpleNamespace(execute=sample))
    recipe.nodes = SimpleNamespace(EmptyLatentImage=lambda: SimpleNamespace(generate=lambda *size: [size]))
    recipe.utils = SimpleNamespace(set_progress_bar_global_hook=lambda hook: None)
    references = {"image_1": object()}
    with pytest.raises(Sampled):
        recipe._sample(value, references, lambda _: None)
    assert calls["images"] is references and calls["resolution"] == 0
    assert calls["selected_model"] is recipe.model
    _, cfg, sampler, sigmas, latent = calls["sample"]
    assert cfg == 1 and sampler == "euler"
    assert [float(s) for s in sigmas.split(",")] == recipe.runtime["image"]["sigmas"]
    assert latent == (2048, 2048, 1)


def test_mode_switches_keep_weight_backups_mutable_without_autograd(monkeypatch):
    # The wrapper can be checked without downloading Torch or model weights.
    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=object()))
    active = []

    @contextmanager
    def mode(name):
        active.append(name)
        try:
            yield
        finally:
            active.pop()

    recipe = object.__new__(ComfyRecipe)
    recipe.torch = SimpleNamespace(
        no_grad=lambda: mode("no_grad"),
        inference_mode=lambda: mode("inference_mode"),
    )
    selected = []

    def sample(value, images, report):
        assert active == ["no_grad"], "LoRA restoration needs ordinary versioned tensors"
        assert images == {}
        selected.append(value["uncensored"])
        return b"synthetic image"

    recipe._sample = sample
    for uncensored in [True, False, True, False]:
        assert recipe._generate({"references": [], "uncensored": uncensored}, lambda _: None) == b"synthetic image"
        assert active == []
    assert selected == [True, False, True, False]


@pytest.mark.asyncio
async def test_max_png_overflow_emits_drained_error_without_poisoning_health():
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    from axiom_direct.comfy_engine import DrainedRenderError, EngineService

    token = "a" * 64
    cleaned = []

    class DummyRecipe:
        def __init__(self, exc):
            self.exc = exc

        def generate(self, value, report):
            raise self.exc

        def cleanup(self):
            cleaned.append(self.exc)

    service = EngineService(DummyRecipe(DrainedRenderError("output image byte limit")), token, validate=lambda v: v, isolated=False)
    async with TestClient(TestServer(service.application())) as client:
        resp = await client.post("/axiom/v1/generate", headers={"Authorization": f"Bearer {token}"}, json={"job_id": "11" * 32, "request_sha256": "22" * 32})
        assert resp.status == 200
        body = await resp.text()
        assert '"kind":"drained_error"' in body
        assert service.healthy is True
        health = await client.get("/axiom/v1/health")
        assert health.status == 200
    assert len(cleaned) == 1

    # Unexpected non-drained error still poisons health in non-isolated mode.
    bad_service = EngineService(DummyRecipe(RuntimeError("cuda assert")), token, validate=lambda v: v, isolated=False)
    async with TestClient(TestServer(bad_service.application())) as client:
        resp = await client.post("/axiom/v1/generate", headers={"Authorization": f"Bearer {token}"}, json={"job_id": "11" * 32, "request_sha256": "22" * 32})
        await resp.text()
        assert bad_service.healthy is False


def test_resize_reference_lanczos_linear_prevents_alpha_fringe():
    np = pytest.importorskip("numpy")
    pytest.importorskip("PIL")
    from axiom_direct.comfy_engine import resize_reference_lanczos_linear

    # Verify linear-light premultiplied Lanczos3 ignores hidden RGB under alpha=0.
    img = np.zeros((64, 64, 4), dtype=np.uint8)
    img[:, :32, :] = [255, 255, 255, 255]  # opaque white left half
    img[:, 32:, :] = [255, 0, 0, 0]        # fully transparent red right half
    resized = resize_reference_lanczos_linear(img, 32, 32)
    assert resized.shape == (32, 32, 4) and resized.dtype == np.float32
    # Near the seam on the opaque side, hidden red must not bleed into G/B channels.
    seam_pixel = resized[16, 15]
    assert abs(float(seam_pixel[0]) - float(seam_pixel[1])) < 0.02
    assert abs(float(seam_pixel[1]) - float(seam_pixel[2])) < 0.02


def test_media_v3_switches_fast_turbo_and_quality_base_and_dynamic_ref_budget(monkeypatch):
    from axiom_direct.comfy_engine import (
        MEDIA_V3_NEGATIVE_PROMPT,
        QUALITY_CFG,
        QUALITY_STEPS,
        SIGMAS,
        engine_input,
        image_reference_pixel_budget,
        target_reference_dimensions,
    )

    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=object()))

    # Dynamic per-reference pixel budget caps total reference tokens <= 1.35 MP on 32px grid.
    for count in range(1, 6):
        budget = image_reference_pixel_budget(count)
        tw, th = target_reference_dimensions(2048, 2048, budget)
        assert tw % 32 == 0 and th % 32 == 0
        assert tw * th <= budget
        assert tw * th * count <= 1_350_000

    # Verify Fast (8 steps, Turbo LoRA, CFG 1 single-pass BasicGuider, ManualSigmas)
    # vs Quality (25 steps, Base, CFG 3 two-branch CFGGuider, BasicScheduler).
    calls = []
    class Sampled(Exception):
        pass
    recipe = object.__new__(ComfyRecipe)
    recipe.model_profile = "media-v3"
    recipe.model = SimpleNamespace(name="media-v3-base", model_options={})
    recipe.turbo_model = SimpleNamespace(name="media-v3-turbo", model_options={})
    recipe.fraction = None
    recipe.torch = recipe.management = None
    recipe.clip = SimpleNamespace(clone=lambda: "clip")
    recipe.vae = "vae"
    recipe._positive = lambda clip, prompt, imgs: (calls.append(("positive", prompt)), "pos")[1]
    recipe.qwen = SimpleNamespace(
        QwenImage21Cache=SimpleNamespace(execute=lambda m, placement, *a: (calls.append(("cache", m.name, placement)), [m])[1]),
        TextEncodeQwenImage21=SimpleNamespace(
            execute=lambda clip, pos, neg, **kw: (
                calls.append(("encode", pos, neg, kw["resolution"])),
                SimpleNamespace(result=("pos", "neg", "lat")),
            )[1]
        ),
    )
    recipe.sampling = SimpleNamespace(
        BasicGuider=SimpleNamespace(execute=lambda m, p: (calls.append(("basic", m.name, p)), [p])[1]),
        CFGGuider=SimpleNamespace(execute=lambda m, p, n, cfg: (calls.append(("cfg", cfg)), [cfg])[1]),
        RandomNoise=SimpleNamespace(execute=lambda seed: [seed]),
        KSamplerSelect=SimpleNamespace(execute=lambda name: [name]),
        ManualSigmas=SimpleNamespace(execute=lambda s: (calls.append(("manual_sigmas", s)), [s])[1]),
        BasicScheduler=SimpleNamespace(execute=lambda m, sch, steps, d: (calls.append(("scheduler", sch, steps, d)), [steps])[1]),
        SamplerCustomAdvanced=SimpleNamespace(execute=lambda *a: (_ for _ in ()).throw(Sampled())),
    )
    recipe.nodes = SimpleNamespace(EmptyLatentImage=lambda: SimpleNamespace(generate=lambda *s: [s]))
    recipe.utils = SimpleNamespace(set_progress_bar_global_hook=lambda hook: None)

    base_req = {"job_id": "11" * 32, "request_sha256": "22" * 32,
                "prompt": "A fox", "seed": 7, "width": 1280, "height": 1280, "references": []}
    for steps in (8, 25):
        calls.clear()
        req = engine_input(base_req | {"steps": steps})
        with pytest.raises(Sampled):
            recipe._sample(req, {}, lambda _: None)
        if steps == 8:
            assert ("cache", "media-v3-turbo", "auto") in calls
            assert ("positive", "A fox") in calls
            assert ("basic", "media-v3-turbo", "pos") in calls
            assert ("manual_sigmas", SIGMAS) in calls
        else:
            assert ("cache", "media-v3-base", "auto") in calls
            assert ("encode", "A fox", MEDIA_V3_NEGATIVE_PROMPT, 0) in calls
            assert ("cfg", QUALITY_CFG) in calls
            assert ("scheduler", "simple", QUALITY_STEPS, 1.0) in calls

    # Disabling CFG 1 optimization falls back to two-branch TextEncodeQwenImage21 + CFGGuider.
    calls.clear()
    recipe.turbo_model.model_options = {"disable_cfg1_optimization": True}
    with pytest.raises(Sampled):
        recipe._sample(engine_input(base_req | {"steps": 8}), {}, lambda _: None)
    assert ("cache", "media-v3-turbo", "auto") in calls
    assert ("encode", "A fox", "", 0) in calls
    assert ("cfg", 1.0) in calls
