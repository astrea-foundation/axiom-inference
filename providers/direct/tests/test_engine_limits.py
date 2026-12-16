"""The vLLM item bound must not constrain a prompt that fits its token budget."""
import json
from pathlib import Path


def test_image_count_is_bound_to_the_model_context_not_an_independent_cap():
    config = json.loads((Path(__file__).resolve().parents[3] / "deploy/direct/engines.json").read_text())
    args = config["llm"]
    context = int(args[args.index("--max-model-len") + 1])
    modalities = json.loads(args[args.index("--limit-mm-per-prompt") + 1])
    # vLLM 0.32.0 requires a nonnegative integer; neither omission (999) nor
    # zero (disabled) means unlimited. Every valid Qwen image has >=1 token.
    # Match the context so the real token budget always binds first. vLLM's
    # encoder profiler separately clamps dummy items to its encoder budget.
    assert modalities["image"]["count"] == context
    assert modalities["image"]["width"] == 1024
    assert modalities["image"]["height"] == 1024
    assert modalities["video"] == 0
