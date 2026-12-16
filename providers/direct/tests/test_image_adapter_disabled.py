import sys
from types import ModuleType, SimpleNamespace

import pytest

from axiom_direct.image_policy import image_policy
from axiom_direct.runtime_policy import default_runtime, selected_image_policy, validate_runtime


def test_legacy_adapter_selection_always_reports_the_base_model():
    for requested in (False, True):
        assert image_policy(requested) == {"uncensored": False, "lora": None}
        assert selected_image_policy(requested) == {"uncensored": False, "lora": None}


def test_runtime_override_cannot_reenable_the_adapter():
    from axiom_direct.comfy_engine import ComfyRecipe

    runtime = default_runtime()
    runtime["image"]["lora"] = {"name": "uncensored.safetensors",
        "sha256": "83aba822ad8ee10a1e836828f5088259d93bce7b5f3419b46dbc0258c2be46a9",
        "strength": .9, "patches": 192}
    with pytest.raises(ValueError, match="temporarily disabled"):
        validate_runtime(runtime)
    recipe = object.__new__(ComfyRecipe)
    recipe.runtime = default_runtime()
    with pytest.raises(ValueError, match="temporarily disabled"):
        recipe.configure_runtime(runtime)
    assert recipe.runtime["image"]["lora"] is None


def test_engine_startup_never_constructs_a_lora_loader(monkeypatch, tmp_path):
    import axiom_direct.comfy_engine as engine

    (tmp_path / "AXIOM_REVISION").write_text(engine.COMFY_REVISION)
    monkeypatch.setenv("AXIOM_COMFY_ROOT", str(tmp_path))
    monkeypatch.setenv("AXIOM_COMFY_MODEL_ROOT", str(tmp_path))
    monkeypatch.setattr(engine, "MODEL_FILES", {})
    comfy = ModuleType("comfy")
    extras = ModuleType("comfy_extras")
    comfy.options = SimpleNamespace(enable_args_parsing=lambda: None)
    comfy.model_management = SimpleNamespace()
    comfy.utils = SimpleNamespace()
    extras.nodes_custom_sampler = SimpleNamespace()
    extras.nodes_qwen = SimpleNamespace()
    base = SimpleNamespace(patches={})
    nodes = SimpleNamespace(
        UNETLoader=lambda: SimpleNamespace(load_unet=lambda *_: [base]),
        LoraLoaderModelOnly=lambda: pytest.fail("disabled adapter loader was constructed"),
        CLIPLoader=lambda: SimpleNamespace(load_clip=lambda *_: [object()]),
        VAELoader=lambda: SimpleNamespace(load_vae=lambda *_: [object()]))
    modules = {"comfy": comfy, "comfy.options": comfy.options,
        "comfy.model_management": comfy.model_management, "comfy.utils": comfy.utils,
        "comfy_extras": extras, "comfy_extras.nodes_custom_sampler": extras.nodes_custom_sampler,
        "comfy_extras.nodes_qwen": extras.nodes_qwen, "nodes": nodes,
        "folder_paths": SimpleNamespace(folder_names_and_paths={}),
        "torch": SimpleNamespace(set_num_threads=lambda _: None, set_num_interop_threads=lambda _: None)}
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
    recipe = engine.ComfyRecipe()
    try:
        assert recipe.uncensored_model is recipe.model is base
        assert recipe.runtime["image"]["lora"] is None
    finally:
        recipe.workspace.cleanup()


def test_readonly_mount_check_requires_deepest_mount_ro(tmp_path):
    from axiom_direct.comfy_engine import _on_readonly_mount

    models = tmp_path / "models"
    image = models / "image"
    image.mkdir(parents=True)
    mountinfo = tmp_path / "mountinfo"
    # Root rw, /models ro -> read-only
    mountinfo.write_text(
        f"1 0 0:1 / / rw,relatime - ext4 /dev/vda1 rw\n"
        f"2 1 0:2 / {models.resolve()} ro,nosuid,nodev,noexec - tmpfs tmpfs ro\n"
    )
    assert _on_readonly_mount(image, mountinfo_path=mountinfo) is True
    # Deeper rw mount under /models -> NOT read-only
    mountinfo.write_text(
        f"1 0 0:1 / / ro - squashfs /dev/dm-0 ro\n"
        f"2 1 0:2 / {models.resolve()} rw,relatime - tmpfs tmpfs rw\n"
    )
    assert _on_readonly_mount(image, mountinfo_path=mountinfo) is False
