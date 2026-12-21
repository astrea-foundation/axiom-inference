"""Process-local statistics and resource planning for the two isolated media engines."""
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from time import perf_counter_ns

GIB = 1 << 30
_current = ContextVar("render_stats", default=None)


class RenderStats:
    """One render thread per process. Publish only cumulative counters once it drains."""

    def __init__(self):
        self.totals = Counter()

    @contextmanager
    def render(self, cuda=None):
        counters = Counter()
        if cuda is not None:
            cuda.reset_peak_memory_stats(0)
        token = _current.set(counters)
        try:
            with stage("render"):
                yield
            counters["completed"] += 1
        except BaseException:
            if not counters["cancelled"]:
                counters["failed"] += 1
            raise
        finally:
            _current.reset(token)
            self.totals.update(counters)
            if cuda is not None:
                # Only process high-water marks, rounded up to whole MiB.
                for key, value in (("peak_allocated_mib", cuda.max_memory_allocated(0)),
                                   ("peak_reserved_mib", cuda.max_memory_reserved(0))):
                    self.totals[key] = max(self.totals[key], (value + (1 << 20) - 1) >> 20)


@contextmanager
def stage(name):
    """Host elapsed time. Avoid inter-stage GPU barriers which perturb the workload."""
    counters = _current.get()
    if counters is None:
        yield
        return
    started = perf_counter_ns()
    try:
        yield
    finally:
        counters[name + "_us"] += (perf_counter_ns() - started) // 1000


def count(name):
    counters = _current.get()
    if counters is not None:
        counters[name] += 1


def cache_strategy(cache, device_free, host_free, encoder, workspace):
    """Budget the full prefix and activations before asking Comfy to allocate.

    Host capacity excludes other services' working memory and resident tmpfs weights.
    Even when storing no prefix a very large input may need the encoder evicted.
    """
    ram = max(0, host_free - 4 * GIB)
    if cache + workspace <= device_free:
        return "gpu", False
    if encoder and encoder <= ram and cache + workspace <= device_free + encoder:
        return "gpu", True
    # When the prefix alone exceeds even the reclaimed budget, make room
    # for peak attention activations during the host-cache fill or recompute.
    unload = 0 < encoder <= ram and (device_free < workspace or cache > device_free + encoder)
    if cache <= ram - (encoder if unload else 0):
        return "cpu", unload
    return "off", unload


def plan_prefix(torch, management, model, clip, branches, output_pixels, fraction):
    """Pinned Qwen 2.1 prefix = encoded text plus the VAE latent grids, batch one."""
    if fraction is None:
        return "auto"
    from comfy.system_memory import virtual_memory_available
    net = model.model.diffusion_model
    tokens = 0
    for branch in branches:
        for context, metadata in branch:
            tokens += context.shape[1]
            tokens += sum(ref.shape[-2] * ref.shape[-1] for ref in metadata.get("reference_latents", ()))
    # Key and value for every transformer layer at unquantized compute precision.
    item_size = torch.empty((), dtype=model.model_dtype(), device="cpu").element_size()
    cache = tokens * 2 * len(net.transformer_blocks) * net.inner_dim * item_size
    # Allow for transient embeddings, attention, VAE and allocator fragmentation.
    # Keep at least Comfy's 2 GiB reserve, growing with total sequence length.
    workspace = 2 * GIB + (tokens + output_pixels // 256) * (80 * 1024)
    cuda = torch.cuda
    free, total = cuda.mem_get_info(0)
    allocated = cuda.memory_allocated(0)
    headroom = min(int(total * fraction) - allocated, free + cuda.memory_reserved(0) - allocated)
    # The first call (or a preceding offload) may still need to load the denoiser.
    headroom -= max(0, model.model_size() - model.loaded_size())
    encoder = clip.patcher.loaded_size()
    device, unload = cache_strategy(cache, headroom, virtual_memory_available(), encoder, workspace)
    if unload:
        count("encoder_unloads")
        with stage("offload"):
            management.unload_model_and_clones(clip.patcher)
    count("planned_" + device)
    return device
