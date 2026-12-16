# Image adapter

As of 2026-11-16, the image adapter is temporarily disabled in the measured
engine. The verified artifact remains in the model inventory for installed
client compatibility, but Comfy does not load or apply its tensors. Runtime
overrides cannot re-enable it. New images, edits and regeneration use the base
model, including requests from older clients. The provenance and historical
sampling settings below are retained for a future explicitly approved release.

The pinned `uncensored.safetensors` artifact is the user-supplied
`alpacasv2.safetensors`, originally copied
without modifying its tensors or embedded metadata. It is a Qwen Image 2 LoRA
with 384 BF16 tensors and rank 16, stored as a 79,744,352-byte Safetensors file.

SHA-256: `83aba822ad8ee10a1e836828f5088259d93bce7b5f3419b46dbc0258c2be46a9`.

The hash matches TheseAlpacas' **NSFW LORA | Qwen Image 2.1**, version 2.0,
[Civitai model 2958918 / version 3357315](https://civitai.com/models/2958918?modelVersionId=3357315).
The original filename is `NSFW Qwen by TheseAlpacas V2.safetensors`; the source
version identifies the standard Qwen 2.1 base and lists no trigger words.
Its embedded `qwen_image_2` value is the architecture family identifier.

The author's v2 quality recipe is **25+ steps, CFG 3–6, LoRA strength 0.8–1.0,
`er_sde` sampling and a beta schedule**. The deployed image engine instead uses
the Turbo checkpoint's fixed eight-step Euler/CFG-1 recipe. These are different
model/sampling configurations. Tensor compatibility and successful application
do not establish visual quality for the Turbo-plus-adapter combination. Keep
the requested strength **0.9**; do not silently substitute a different sampler or
step count for the Turbo schedule. The October 27 quality comparison used 1.0
and remains a historical benchmark of that setting.

The current custom sigma array has nine endpoints and therefore executes eight
denoising steps. Raising only `sample_steps` does not extend that fixed schedule.
A standard-model quality profile needs its own model weights, sampler/schedule,
authenticated profile and accurate metering checks.

The ordinary source tree no longer contains the 79,744,352-byte binary. No Git
history was rewritten: the existing immutable source commit
`1c644bee93cb3f9278b26a1a5146ab95e80d289a` retains the exact artifact, and
`deploy/direct/models.lock.json` pins that Git repository, commit and file path
alongside the original hash and byte count. The user-supplied provenance and
upstream license/usage terms remain unchanged; retrieval grants no new rights.

To fetch deterministically on the trusted build host, using the direct Python
environment (pinned `httpx` and `cryptography` dependencies):

```sh
python scripts/fetch_model.py --output /absolute/model-artifacts/uncensored.safetensors
```

The tool extracts the pinned Git object even when the ordinary worktree file
is absent. If a shallow/filtered clone lacks it, the tool fetches the exact
historical commit using the build host's existing Git access, without changing
branches or tags. It verifies the byte count and SHA-256 before atomic rename.
Add `--cache /absolute/content-cache` to retain a verified content-addressed copy.

The source repository is private and the upstream Civitai download currently
requires authorization. `direct_deploy.py prepare` therefore stages this
artifact under the ignored `artifacts/models/` build-output directory.
`.dockerignore` admits only this verified public file from that directory, so
the supported legacy Docker builder also works. Before a direct Docker build,
run the fetch command with `--output artifacts/models/uncensored.safetensors`. The older
`prepare.sh` dependency/code stages accept already-staged public bytes via
`AXIOM_MODEL_ARTIFACTS`; they never obtain repository credentials on a GPU.
The image build checks the staged hash/size again. The GPU receives a bundled
file, copies it into private RAM at
`/models/image/loras/uncensored.safetensors`, and verifies it before the model
mount becomes read-only. No private Git credential or LFS smudge is needed in
the image or at runtime. Comfy startup verifies the pinned file as part of the
model inventory, but the temporary pause skips the LoRA loader and every job
uses the base patcher before `QwenImage21Cache`. Before the pause, the adapter
applied 192 layer pairs to a separate model-only patcher at multiplier `0.9`;
it was not permanently merged into shared base weights.

Older clients can still request their historical model-selected policy; the
measured engine enforces the adapter pause for those requests too. It is not
an LLM-editable tool argument. See [image generation and editing](../../docs/image-generation.md)
for the encrypted request and deployment behavior.
