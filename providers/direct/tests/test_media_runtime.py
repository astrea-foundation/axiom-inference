import asyncio
import base64
from contextlib import nullcontext
import hashlib
from io import BytesIO
import json
import sys
import threading
from types import SimpleNamespace

from aiohttp.test_utils import TestClient, TestServer
import pytest

from axiom_direct.comfy_engine import ComfyRecipe, EngineService
from axiom_direct.comfy_video_engine import VideoRecipe, PRESET
from axiom_direct.media_runtime import cache_strategy, GIB, plan_prefix, RenderStats


@pytest.mark.parametrize("cache,free,host,encoder,workspace,expected", [
    (4, 7, 0, 8, 3, ("gpu", False)),
    (9, 7, 12, 8, 3, ("gpu", True)),
    (14, 7, 18, 8, 3, ("cpu", False)),
    (14, 7, 17, 8, 3, ("off", False)),
    (40, 10, 52, 8, 9, ("cpu", True)),
    (40, 7, 52, 8, 10, ("cpu", True)),
    (40, 7, 51, 8, 10, ("off", True)),
    (40, 7, 10, 8, 10, ("off", False)),
])
def test_placement_respects_both_budgets(cache, free, host, encoder, workspace, expected):
    assert cache_strategy(cache*GIB, free*GIB, host*GIB, encoder*GIB, workspace*GIB) == expected


def test_two_1536_references_use_actual_allocator_limit_and_unload_only_this_encoder(monkeypatch):
    released = []
    monkeypatch.setitem(sys.modules, "comfy.system_memory", SimpleNamespace(virtual_memory_available=lambda: 32 * GIB))
    management = SimpleNamespace(unload_model_and_clones=released.append)
    net = SimpleNamespace(inner_dim=4096, transformer_blocks=range(32))
    model = SimpleNamespace(model=SimpleNamespace(diffusion_model=net), model_dtype=lambda: "bf16",
                            model_size=lambda: 8*GIB, loaded_size=lambda: 0)
    clip = SimpleNamespace(patcher=SimpleNamespace(loaded_size=lambda: 8*GIB))
    cuda = SimpleNamespace(mem_get_info=lambda _: (70*GIB, 95*GIB),
                           memory_allocated=lambda _: 9*GIB, memory_reserved=lambda _: 10*GIB)
    torch = SimpleNamespace(cuda=cuda, empty=lambda shape, **_: SimpleNamespace(element_size=lambda: 2))
    refs = [SimpleNamespace(shape=(1, 16, 96, 96))] * 2
    branches = [[(SimpleNamespace(shape=(1, 44, 4096)), {"reference_latents": refs})]]
    stats = RenderStats()
    with stats.render():
        assert plan_prefix(torch, management, model, clip, branches, 1536**2, .27) == "gpu"
    assert released == [clip.patcher]
    assert stats.totals["encoder_unloads"] == stats.totals["planned_gpu"] == 1
    assert plan_prefix(torch, management, model, clip, branches, 1536**2, None) == "auto"
    cuda.mem_get_info = lambda _: (0, 95*GIB)
    assert plan_prefix(torch, management, model, clip, branches, 1536**2, .27) == "cpu"


def test_media_v3_quality_two_branches_budget_against_30_percent_cap(monkeypatch):
    released = []
    monkeypatch.setitem(sys.modules, "comfy.system_memory", SimpleNamespace(virtual_memory_available=lambda: 30 * GIB))
    management = SimpleNamespace(unload_model_and_clones=released.append)
    net = SimpleNamespace(inner_dim=4096, transformer_blocks=range(32))
    model = SimpleNamespace(model=SimpleNamespace(diffusion_model=net), model_dtype=lambda: "bf16",
                            model_size=lambda: 7*GIB, loaded_size=lambda: 7*GIB)
    clip = SimpleNamespace(patcher=SimpleNamespace(loaded_size=lambda: 9*GIB))
    cuda = SimpleNamespace(mem_get_info=lambda _: (60*GIB, 96*GIB),
                           memory_allocated=lambda _: 17*GIB, memory_reserved=lambda _: 18*GIB)
    torch = SimpleNamespace(cuda=cuda, empty=lambda shape, **_: SimpleNamespace(element_size=lambda: 2))
    # Two branches (positive + negative) for Quality mode with 1024^2 reference (64x64 latents = 4096 tokens/branch).
    refs = [SimpleNamespace(shape=(1, 16, 64, 64))]
    branches = [
        [(SimpleNamespace(shape=(1, 64, 4096)), {"reference_latents": refs})],
        [(SimpleNamespace(shape=(1, 32, 4096)), {"reference_latents": refs})],
    ]
    stats = RenderStats()
    with stats.render():
        # ~4.14 GiB cache + ~2.8 GiB workspace fits inside 11.8 GiB headroom without unloading encoder.
        assert plan_prefix(torch, management, model, clip, branches, 1280**2, 0.30) == "gpu"
    assert released == []
    assert stats.totals["planned_gpu"] == 1
    assert stats.totals["encoder_unloads"] == 0

    # With 5 references (total ~1.31 MP -> ~5120 tokens/branch -> ~10.3k tokens across 2 branches),
    # ~5.1 GiB cache + ~3.1 GiB workspace still fits; pushing allocated to 22 GiB forces encoder unload.
    cuda.memory_allocated = lambda _: 22 * GIB
    cuda.memory_reserved = lambda _: 23 * GIB
    with stats.render():
        assert plan_prefix(torch, management, model, clip, branches, 1280**2, 0.30) == "gpu"
    assert released == [clip.patcher]
    assert stats.totals["encoder_unloads"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("media", ["image", "video"])
async def test_stop_is_authenticated_bound_and_drained_before_reuse(media):
    token = "a" * 64
    auth = {"Authorization": f"Bearer {token}"}
    job = {"job_id": "11" * 32, "request_sha256": "22" * 32}
    resume = threading.Event()
    cleaning = threading.Event()
    release = threading.Event()

    class Recipe:
        def generate(self, value, report):
            report({"kind": "progress", "value": 1, "max": 2})
            assert resume.wait(5)
            report({"kind": "progress", "value": 2, "max": 2})
            return b"private output"

        def cleanup(self):
            cleaning.set()
            assert release.wait(5)

    service = EngineService(Recipe(), token, validate=lambda v: v, media=media)
    async with TestClient(TestServer(service.application())) as client:
        def post():
            return client.post("/axiom/v1/generate", headers=auth, json=job)

        resp = await post()
        assert json.loads(await resp.content.readline())["value"] == 1
        assert (await client.get("/axiom/v1/metrics")).status == 403
        assert (await client.post("/axiom/v1/cancel", json=job)).status == 403
        for key in job:
            assert (await client.post("/axiom/v1/cancel", headers=auth, json=job | {key: "0"*64})).status == 409
        assert (await client.post("/axiom/v1/cancel", headers=auth, json=job)).status == 202
        resume.set()
        assert await asyncio.to_thread(cleaning.wait, 3)
        try:
            assert (await post()).status == 503
            assert service.active and not resp.content.at_eof()
        finally:
            release.set()
        assert json.loads(await resp.read()) == job | {"kind": "drained_error"}
        assert (await client.post("/axiom/v1/cancel", headers=auth, json=job)).status == 409
        ordered = [json.loads(row) for row in (await (await post()).read()).splitlines()]
        assert [e["kind"] for e in ordered] == ["progress", "progress", "result"]
        assert service.healthy
        stats = await (await client.get("/axiom/v1/metrics", headers=auth)).json()
        assert stats["cancelled"] == stats["completed"] == 1
        assert "failed" not in stats and stats["ipc_delivery_us"] >= 0
        assert all(isinstance(v, int) for v in stats.values())
        assert "private" not in str(stats) and "job_id" not in stats and "request_sha256" not in stats


def test_same_matte_for_the_selected_guide_and_reference_preserving_vae_alpha(monkeypatch):
    np = pytest.importorskip("numpy")
    Image = pytest.importorskip("PIL.Image")
    refs = []
    for color in [(0, 255, 255, 0), (255, 0, 0, 128)]:
        stream = BytesIO()
        Image.new("RGBA", (32, 32), color).save(stream, format="PNG")
        refs.append(base64.b64encode(stream.getvalue()))
    recorded = {}

    class Stop(Exception):
        pass

    def encode(*args, **kwargs):
        recorded.update(kwargs["ref_images"])
        return SimpleNamespace(result=(1, 2))

    def guide(*args, **kwargs):
        assert kwargs["image"] is recorded["ref_image_2"]
        raise Stop

    recipe = object.__new__(VideoRecipe)
    recipe.torch = SimpleNamespace(no_grad=nullcontext, from_numpy=lambda a: SimpleNamespace(unsqueeze=lambda _: a[None]))
    recipe.video_vae = None
    recipe.audio_vae = None
    recipe.clip = SimpleNamespace(clone=lambda: None)
    recipe.h3 = SimpleNamespace(MiniMaxH3ReferenceToVideo=SimpleNamespace(execute=encode),
                                MiniMaxH3AddGuide=SimpleNamespace(execute=guide))
    with pytest.raises(Stop):
        recipe.generate(dict(references=refs, prompt="", preset=PRESET, opening_reference_index=1), None)
    np.testing.assert_allclose(recorded["ref_image_1"], 1.0)
    np.testing.assert_allclose(recorded["ref_image_2"][0, 0, 0], [1, 127/255, 127/255])

    image = object.__new__(ComfyRecipe)
    originals = []
    image.vae = SimpleNamespace(encode=lambda rgba: originals.append(rgba) or "latent")
    rgba = np.array([[[[0., 1., 1., 0.]]]])
    def tokenize(prompt, **kwargs):
        np.testing.assert_allclose(kwargs["images"][0], 1.0)
        assert kwargs["prevent_empty_text"] and not kwargs["keep_vision"]
        return "tokens"

    monkeypatch.setitem(sys.modules, "node_helpers", SimpleNamespace(
        conditioning_set_values=lambda pos, meta, append: (pos, meta, append)))
    clip = SimpleNamespace(tokenize=tokenize, encode_from_tokens_scheduled=lambda tokens: "positive")
    assert image._positive(clip, "edit", {"image_1": rgba}) == ("positive", {"reference_latents": ["latent"]}, True)
    np.testing.assert_array_equal(originals[0], rgba)


def test_video_reference_alpha_matte_path_invoked_without_numpy(monkeypatch):
    """Verify the white-matte compositing branch runs for RGBA and palette transparency."""
    composited = []

    class FakeCanvas:
        def __init__(self, mode, size, color):
            self.mode, self.size, self.color = mode, size, color
            self.pasted = []

        def paste(self, img, mask=None):
            self.pasted.append((img, mask))
            composited.append((self.color, mask))

    class FakeImage:
        format = "PNG"
        n_frames = 1
        size = (32, 32)
        width = height = 32

        def __init__(self, bands, info):
            self._bands = bands
            self.info = info

        def __enter__(self): return self
        def __exit__(self, *a): return False
        def getbands(self): return self._bands
        def convert(self, mode): return SimpleNamespace(mode=mode, getchannel=lambda ch: f"ch:{ch}")

    class FakeTensor:
        def __truediv__(self, other): return self
        def unsqueeze(self, dim): return self

    specs = iter([(("R", "G", "B", "A"), {}), (("P",), {"transparency": 0})])
    monkeypatch.setitem(
        sys.modules,
        "PIL",
        SimpleNamespace(Image=SimpleNamespace(open=lambda b: FakeImage(*next(specs)), new=FakeCanvas)),
    )
    monkeypatch.setitem(
        sys.modules,
        "numpy",
        SimpleNamespace(float32="float32", asarray=lambda img, dtype=None: FakeTensor()),
    )

    class Stop(Exception):
        pass

    recipe = object.__new__(VideoRecipe)
    recipe.torch = SimpleNamespace(no_grad=nullcontext, from_numpy=lambda a: a)
    recipe.video_vae = recipe.audio_vae = None
    recipe.clip = SimpleNamespace(clone=lambda: None)
    recipe.h3 = SimpleNamespace(
        MiniMaxH3ReferenceToVideo=SimpleNamespace(execute=lambda *a, **kw: (_ for _ in ()).throw(Stop()))
    )
    dummy = base64.b64encode(b"png").decode()
    with pytest.raises(Stop):
        recipe.generate(dict(references=[dummy, dummy], prompt="x", preset=PRESET, opening_reference_index=None), None)
    assert composited == [("white", "ch:A"), ("white", "ch:A")]


def test_memory_totals_are_high_water_marks_and_failed_renders_still_count():
    observed = []
    cuda = SimpleNamespace(reset_peak_memory_stats=observed.append,
                           max_memory_allocated=lambda _: GIB,
                           max_memory_reserved=lambda _: GIB + 1)
    stats = RenderStats()
    with stats.render(cuda):
        pass
    cuda.max_memory_allocated = cuda.max_memory_reserved = lambda _: 1
    with pytest.raises(ValueError), stats.render(cuda):
        raise ValueError("fixture")
    assert observed == [0, 0]
    assert stats.totals["peak_allocated_mib"] == 1024
    assert stats.totals["peak_reserved_mib"] == 1025
    assert stats.totals["completed"] == stats.totals["failed"] == 1


@pytest.mark.parametrize("cfg,options,width,fast", [
    (1, {}, 1536, True),
    (2, {}, 1536, False),
    (1, {"disable_cfg1_optimization": True}, 1536, False),
    (1, {"sampler_pre_cfg_function": [object()]}, 1536, False),
    (1, {}, 511, False),
])
def test_only_unmodified_aligned_cfg_one_uses_one_pass(monkeypatch, cfg, options, width, fast):
    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=object()))
    recipe = object.__new__(ComfyRecipe)
    recipe.model = SimpleNamespace(model_options=options)
    recipe.runtime = {"image": {"cfg": cfg, "sampler": "euler", "sigmas": [1, 0]}}
    recipe.clip = SimpleNamespace(clone=lambda: None)
    recipe.vae = recipe.torch = recipe.management = recipe.fraction = None
    calls = []

    def execute(*args, **kwargs):
        calls.append("both")
        return SimpleNamespace(result=("yes", "no", None))

    def guide(*args):
        calls.append(args)
        raise StopIteration

    recipe._positive = lambda *args: calls.append("positive") or "yes"
    recipe.qwen = SimpleNamespace(TextEncodeQwenImage21=SimpleNamespace(execute=execute),
                                  QwenImage21Cache=SimpleNamespace(execute=lambda *args: ["model"]))
    recipe.sampling = SimpleNamespace(BasicGuider=SimpleNamespace(execute=guide), CFGGuider=SimpleNamespace(execute=guide))
    with pytest.raises(StopIteration):
        recipe._sample({"width": 1536, "height": 1536, "prompt": "fixture"},
                       {"image_1": SimpleNamespace(shape=(1, 1536, width, 4))}, None)
    assert calls == (["positive", ("model", "yes")] if fast else ["both", ("model", "yes", "no", cfg)])


@pytest.mark.asyncio
async def test_lost_reader_does_not_cancel_or_release_a_render():
    token = "a" * 64
    auth = {"Authorization": f"Bearer {token}"}
    job = {"job_id": "11" * 32, "request_sha256": "22" * 32}
    resume = threading.Event()
    finished = threading.Event()

    class Recipe:
        def generate(self, value, report):
            report({"kind": "progress", "value": 1, "max": 2})
            assert resume.wait(5)
            report({"kind": "progress", "value": 2, "max": 2})
            finished.set()
            return b"complete"

        def cleanup(self):
            pass

    service = EngineService(Recipe(), token, validate=lambda v: v)
    async with TestClient(TestServer(service.application())) as client:
        response = await client.post("/axiom/v1/generate", headers=auth, json=job)
        assert json.loads(await response.content.readline())["value"] == 1
        response.close()
        try:
            assert (await client.post("/axiom/v1/generate", headers=auth, json=job)).status == 503
            assert not service.running[1].is_set()
        finally:
            resume.set()
        assert await asyncio.to_thread(finished.wait, 2)
        async with asyncio.timeout(2):
            while service.active:
                await asyncio.sleep(0.01)
        assert service.healthy and service.stats.totals["completed"] == 1
        assert service.stats.totals["cancelled"] == 0


def _render_job(media):
    job = {"prompt": "A blue teapot", "seed": 42, "references": []}
    if media == "image":
        job |= {"width": 1024, "height": 1024}
    else:
        job |= {"references": ["aGVsbG8="], "opening_reference_index": None, "preset": PRESET}
    raw = json.dumps(job, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return job | {"job_id": "11" * 32, "request_sha256": hashlib.sha256(raw).hexdigest()}


@pytest.mark.asyncio
@pytest.mark.parametrize("media", ["image", "video"])
async def test_a_job_refused_before_rendering_is_named_and_leaves_the_engine_free(media):
    from axiom_direct import comfy_engine, comfy_video_engine

    token = "a" * 64
    auth = {"Authorization": f"Bearer {token}"}
    rendered = []

    class Recipe:
        preset = PRESET

        def generate(self, value, report):
            rendered.append(value["prompt"])
            return b"private output"

        def cleanup(self):
            pass

    job = _render_job(media)
    validate = (comfy_engine if media == "image" else comfy_video_engine).engine_input
    owner = {name: job[name] for name in ("job_id", "request_sha256")}
    service = EngineService(Recipe(), token, validate=validate, media=media)
    async with TestClient(TestServer(service.application())) as client:
        async def post(**body):
            return await client.post("/axiom/v1/generate", headers=auth, **body)

        for prompt in [" \n\t", "\x1c", "a" * 8193, "\u00e9" * 4097]:
            refused = await post(json=job | {"prompt": prompt})
            assert refused.status == 400
            assert await refused.json() == owner | {"kind": "refused"}
            assert not service.active and service.healthy

        # Anything else is not proof that this job never started.
        for other in [
            await post(data=b"{"),
            await post(json=[]),
            await post(json=job | {"job_id": "not-a-job"}),
        ]:
            assert other.status == 400
            assert "refused" not in await other.text()
        assert (await client.post("/axiom/v1/generate", json=job)).status == 403
        service.active = True
        busy = await post(json=job)
        assert busy.status == 503 and "refused" not in await busy.text()
        service.active = False

        assert not rendered
        rows = [json.loads(row) for row in (await (await post(json=job)).read()).splitlines()]
        assert rows[-1]["kind"] == "result" and rendered == [job["prompt"]]
