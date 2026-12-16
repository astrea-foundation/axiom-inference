# Reproducible TEE Auditability and Decoupled Model Sourcing

Hardware TEE attestation (AMD SEV-SNP + NVIDIA Confidential Computing) proves two things on its own:

1. The host cloud operator and platform relay cannot read encrypted guest RAM, GPU memory, or request plaintext.
2. The booted guest matches an exact measurement (`launch_digest`) covering firmware, kernel, command line, and initramfs, which in turn mounts an immutable `dm-verity` root filesystem (`rootfs.root_hash`) before starting `/usr/local/bin/axiom-worker` and the private model engines.

**To independently verify that the guest software itself does not log prompts, images, or videos**, an auditor must be able to inspect the guest source code and reproduce the sealed `root.squashfs` / `rootfs.root_hash` and `launch_digest` measurements from a public checkout.

## Why Model Integrity and Download Sources Are Decoupled

For the `media` profile (`AXIOM_PROFILE=media`), the sealed `dm-verity` root filesystem contains **only** the source-free model integrity manifest (`/opt/axiom/models.json`, copied and canonicalized from `deploy/direct/media/models.manifest.json`):

```json
{
  "schema_version": 1,
  "files": [
    {
      "path": "image/diffusion_models/image_dit.safetensors",
      "bytes": 7256784368,
      "sha256": "..."
    }
  ]
}
```

- **Role-based generic paths:** Engines (`comfy_engine.py`, `comfy_video_engine.py`) load weights strictly by role (`image_dit.safetensors`, `video_dit.safetensors`, etc.) and ComfyUI detects architecture from safetensors tensor keys, never filenames.
- **No upstream repository names or URLs in the sealed root:** Upstream download coordinates (`models.sources.json`, keyed by immutable `sha256`) live strictly outside Git and outside `root.squashfs`.
- **Zero trust in external weight sources:** At boot (before worker keys are generated or any customer request is admitted), `axiom_direct.models.load()` reads the immutable `/opt/axiom/models.json` sealed inside `dm-verity` and authenticates every byte copied from the read-only `AXIOM-MODELS` disk (`/run/axiom-public-models/<sha256>`), host cache, or host-staged `/run/axiom-host/var/lib/axiom-release/models.sources.json` against the exact sealed `bytes` and `sha256` inside CPU-private RAM before remounting `/models` read-only.
- **SSRF & symlink defenses:** External source files are opened with `O_NOFOLLOW` via descriptor walk, and every initial URL and HTTP redirect target is restricted to public `https://` hosts (blocking loopback, RFC1918, link-local / cloud metadata IPs, `.local`, `.internal`, and `.invalid`).

## Independent Auditor Verification Steps

Once `axiom-inference` is published alongside the release metadata (`release.json`, `build.json`, `boot.json`, `measurement.json`, `source-inventory.json`), any third party can audit a live worker without needing private download URLs or operator keys:

1. **Inspect code & build recipe:** Audit `crates/axiom-worker`, `providers/direct/axiom_direct/{runtime,models,comfy_engine,comfy_video_engine}.py`, `deploy/direct/init`, `deploy/direct/build_guest.py`, and `deploy/direct/trusted-builder.Dockerfile` to confirm:
   - `journald` is configured `Storage=none`, `ForwardToConsole=no`; `sshd`, `sudo`, `qemu-ga`, and cloud-init are stripped/masked; `LimitCORE=0`.
   - Worker/engine stdout/stderr are connected to `/dev/null` and Python logging is disabled (`logging.disable(logging.CRITICAL)`).
   - No prompt, reference image, generated PNG, or MP4 ever touches persistent disk; all request/output state lives in private guest RAM/VRAM and encrypted E2EE streams.
2. **Rebuild the sealed guest rootfs:** Run `trusted-builder.Dockerfile` with `--build-arg AXIOM_PROFILE=media` and execute `build_guest.py` against the published `authority.json` (public `publisher_key` and `issuer_key` only) to reproduce `rootfs.root_hash`, `engine_config_sha256`, `model_manifest`, and `capabilities`.
3. **Recompute AMD SEV-SNP `launch_digest`:** Run `axiom_direct.cli.measure` over the pinned OVMF firmware (`FIRMWARE`), rebuilt kernel + verity initramfs (`build_boot.py`), command line, and vCPU geometry (`vcpus`, `vcpu_sig`, `guest_features`) and confirm it matches `measurement` in the signed policy and the live hardware SEV-SNP report returned by `/v1/attestation`.
4. **Compare live evidence:** Confirm the worker's live `/v1/attestation` document binds `deployment_digest`, `model_manifest`, `worker_id`, TLS certificate, and HPKE encryption key inside the hardware-signed SEV-SNP report and NVIDIA NRAS GPU evidence.

## Scope & Honest Cryptographic Boundary

- Reproducing `root.squashfs` and `launch_digest` proves **what code runs inside the TEE** (including no-logging, read-only root, and E2EE termination) and **exact SHA-256 digests of the weights loaded into private RAM**.
- Decoupling `models.sources.json` keeps upstream model filenames and repository URLs out of public source code and sealed root metadata; however, because SHA-256 is deterministic over file bytes, anyone who already holds a specific public weight file can independently compute its SHA-256 to check whether it matches an entry in `models.json`.
