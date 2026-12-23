# Model driven image generation

The development image backend uses the pinned ComfyUI Qwen Image 2.1 Turbo
recipe inside the existing encrypted worker. One native `generate` tool handles
text generation and reference-based changes; `view_image` provides optional
inspection. Live deployment status is recorded separately from source tests.
See the [backend design and rollout checks](comfy-image-backend.md).

## Availability and tool contract

Vision-capable chat models receive `generate` and `view_image` when the Astrea AI
image adapter is installed and `imageGeneration@3` is negotiated. There is no
Images toggle. Native code checks capability on every turn and model switch;
nonvision models cannot call image tools or receive new image uploads. Title
generation and compaction receive no image tools. Image operations do not grant
filesystem, command, Web or MCP authority.

The model may generate only when the user requests image creation or changes.
An attachment or request for analysis alone does not request creation. This is a
model instruction rather than a natural-language intent classifier.

`generate` accepts `prompt`, optional `reference_image_ids`, and optional
`aspect_ratio`. The reference array contains zero to five distinct conversation-
local IDs. Its order defines `<image1>`, `<image2>`, etc. in the prompt, regardless
of an image's original attachment or inventory position. No references means
text-only generation. Editing uses the same tool with one or more references;
there is no model-facing edit mode. The model describes each reference's role
and what to preserve. Unknown/foreign IDs, duplicates, more than five references,
URLs, paths and labels beyond the supplied array fail before provider dispatch.
An invalid reference never falls back to a new generation.

The prompt is bounded to 8192 UTF-8 bytes. The model chooses an optional
`aspect_ratio` from `1:1`, `2:3`, `3:2`, `3:4`, `4:3`, `9:16`, `16:9`, `1:2`,
`2:1`, `9:21`, and `21:9`. The clients compute the largest exact match on a
32-pixel grid within 2,359,296 pixels. Unsupported ratios fail before dispatch.
New images default to **1:1 at 1536×1536**, and 16:9 uses 2048×1152. The clients
send concrete dimensions so retained workers use the same sizing. A
reference-based call without an aspect ratio uses the same default. Historical
explicit dimensions remain usable for image regeneration. Each call creates one
PNG with a fresh seed and eight sampling intervals. Semantic editing can change
details beyond the requested change.

The desktop Regenerate action uses `imageGeneration@4` to send only the owning
thread and completed tool-call IDs to the native process. It resolves the saved
prompt, reference order and actual output dimensions under the current account,
along with the original native chat-model identity when available,
and performs one image-only turn without a chat-model/title request or replaying
the user message. Original images and later conversation content remain intact.
Fresh request/seed identities, provider E2EE, progress, signed metering, Stop and
crash/account-switch handling use the normal image path. A failed or cancelled
request is never replayed automatically.

`view_image(image_id)` optionally supplies a visual observation on the model's
next step, after all tool responses in the call batch. The model may inspect an
upload or generated result before answering. Results are displayed to the user
but are not automatically visible to the model. Viewing grants no new creation
authority. Vision copies preserve orientation, aspect ratio and transparency,
strip metadata, and fit within 1,048,576 pixels and 5 MiB. Originals remain
available for display and saving. The ten-image upload limit applies to each
submitted user message, not the conversation or model context. Later messages
can each add ten more. Views consume the normal model token and encoded-byte
budgets and can trigger automatic compaction; there is no lifetime view or
generation count limit. Restoration reconstructs successful views from tool
records and conversation-local references or saved model checkpoints, without
rerunning generation. Runtime checkpoints retain visual inputs; native encrypted
storage keeps their binary bytes in external assets and hydrates them for replay.

## Native references and display

Each account runtime maintains a separate catalog for each conversation. IDs
are opaque `img_` plus 32 lowercase hexadecimal characters. Upload IDs bind the
conversation, turn, attachment index and bytes. Generated IDs derive from the
verified native request. Metadata exposes IDs, names, origin, position and
ordered parent IDs, without image bytes in model tool arguments or text results.
Names and image contents are untrusted data, not instructions.

Native code resolves every requested ID before dispatch and creates an ordered
snapshot of bounded conditioning copies. Original source images remain in the
catalog. Each generation reference is at most 4,194,304 pixels and 20 MiB; five
references have an aggregate 100 MiB binary bound. The encrypted request binds their IDs, exact
transmitted hashes and supplied order. The worker independently validates MIME,
base64, hashes, dimensions, frames and aggregate source-pixel limits. Animated
inputs and extreme conditioning geometries are rejected before sampling.

Catalogs retain all conversation-owned assets without a count/byte eviction
threshold or pre-reservation for future generation. Earlier IDs remain usable
for viewing and as generation references after model-context compaction.
Per-image size checks still apply. New results retain all ordered parent IDs. Saved tool records reconstruct uploads and generated
results on restoration; discarded history removes its references.

Desktop loads image metadata with history and fetches original PNGs as they
approach the viewport. Preload creates document-local Blob URLs, shares pending
reads and keeps a bounded cache; image bytes are absent from initial history
and token updates. See [Desktop image presentation](../../axiom-desktop/docs/desktop.md).
Account, runtime and document changes revoke the resources. Clicking an image opens the
local full-image viewer; Escape, close and backdrop clicks dismiss it. Every
Save action suggests a fresh random UUID filename ending in `.png`, without a
prompt, account or conversation identifier. Legacy `generate_image` and
`edit_image` records remain renderable.

## Reference resampling and output limits

New output dimensions use a 1536² pixel budget. Generation references and
explicit output dimensions are supported up to 2048² pixels. The native provider
prepares references directly from catalog sources with Lanczos3 in linear light and
premultiplied alpha; this avoids transparent-edge color contamination. Sources
already on the model grid retain their pixels. Browser preparation uses high
quality canvas downsampling and PNG instead of the former JPEG quality-0.85
conversion. The browser keeps source proportions under the upload ceiling.
The provider chooses adjacent 32-pixel grid dimensions jointly, favoring aspect
accuracy within the pixel budget. If the residual stretch exceeds 2%, it
fits the image into the grid rectangle with transparent padding. On negotiated
WebP routes a bounded sample of at most 4096 pixels selects lossless encoding
for up to 256 distinct visible RGB colors, ignoring variations in alpha. Other
references keep quality 92. PNG remains available where WebP was not negotiated.

The generation tool no longer routes references through the one-megapixel
`view_image` copy, and reference validation has a separate bound from ordinary
chat vision. Comfy receives `resolution=0`, preserving the prepared references
instead of shrinking or enlarging them to a fixed one-megapixel canvas. Output
aspect selection is still explicit and independent of reference sizing.

Turbo uses eight sampling steps, CFG 1, Euler and pinned model weights. The
[deployment record](direct-verda.md#current-deployment-and-verified-results)
tracks GPU qualification for the measured worker and its supported image sizes.

## Comfy execution and isolation

The private engine uses INT8 ConvRot diffusion and Qwen3 VL encoder weights,
the BF16 VAE, Euler, and the pinned sigma schedules (eight-interval manual
sigmas at CFG 1 for Fast/legacy mode, and 25-step simple schedule at CFG 3 with
negative conditioning for `media-v3` Quality mode). With aligned references,
empty negative prompt and unmodified CFG 1 guidance it runs the positive half
of the pinned `TextEncodeQwenImage21` recipe and uses `BasicGuider`. The vision
tower receives RGB over white and the VAE receives all four channels. Custom
guidance (including `media-v3` Quality mode at CFG 3), sampler hooks and
unaligned inputs use the full two-branch node and `CFGGuider`. Recheck output
parity whenever the pinned Comfy revision changes.

Under a process memory limit, the planner estimates full-precision keys and
values from encoded text, reference latents, layer count and dtype across all
conditioning branches. It accounts for unloaded denoiser weights and reserves
2 GiB plus 80 KiB per input or output token for work space. Both device-wide
free space and the actual allocator budget constrain placement. When necessary
it unloads the encoder after conditioning, uses a host prefix if sufficient RAM
remains after a 4 GiB reserve, or recomputes. Comfy can still decline a planned
cache at sampling time. Uncapped installations retain automatic placement.
Quantization stays at `default` throughout. Source revision and all
model sizes/hashes are pinned. Comfy has its own hash-locked Python environment,
separate from vLLM. The uncensored image LoRA is temporarily disabled as of
2026-11-16. Every chat model uses the base image model for generation, editing
and regeneration, including older clients that send `uncensored: true` and
images originally made with the adapter. The measured engine skips the LoRA
loader and rejects runtime policies that try to re-enable it. New native clients
advertise no LoRA and send the base image policy. The chat model's name, tags
and language-model behavior are independent of this image-adapter pause.
The tool cannot choose an adapter, strength, model override, node graph or
filename. Requests and results remain bound to the verified worker and E2EE
transcript.

The build retains the pinned adapter artifact in its verified model inventory
for compatibility with installed clients, but does not load or apply its tensors.
Every job chooses the unmodified base patcher before Qwen caching. Re-enabling
the adapter requires changing the measured engine policy and qualifying a new
signed GPU release. See the
[asset provenance](../models/loras/README.md).

The engine does not start Comfy's PromptServer, graph executor, history store,
custom nodes, asset indexing or file input/output nodes. Model weights can stay
resident or be offloaded under memory pressure. Each generation creates fresh
references, conditioning,
guider, noise and latent state. Qwen prefix caching is confined to the sampling
run and cleared during cleanup. Reference tensors and writable cache models are
released, and CUDA is synchronized before returning a result or releasing
ownership. Library prints during execution go to the null device.

The internal listener binds only loopback and requires an unpredictable
worker-epoch token. It admits one job before awaiting input and returns numeric
progress and one result bound to a new job ID and exact request digest. The
worker rejects swapped job identities, unexpected fields, extra results,
truncation and mismatched PNG digests. The listener retains no completed jobs or
images and exposes no gallery, upload, view, history or arbitrary graph route.
A disconnected reader cannot transfer a running GPU job to a new caller.
A completion event wakes the response writer after cleanup, behind all
previously reported progress. See [media worker controls](media-worker.md#private-controls-and-measurements).
Execution or cleanup failure quarantines the engine; uncertain execution retires
the worker epoch before reuse. A refusal before rendering and a confirmed stop
are not uncertain: see [when a lane stays open](media-worker.md#when-a-lane-stays-open).

The existing `PriorityGate` owns the bounded queue, serializes image jobs and
excludes simultaneous chat/image GPU execution. Queued cancellation removes only
its own ticket; running work remains owned while draining. Inputs and results
never use a mutable current-account or current-conversation variable to select
their destination. Account switching revokes the initiating UI context.

The client preserves fresh local hardware/evidence and recipient-key checks,
provider E2EE, request authentication, signed image usage and confirmed settlement.
The backend sees ciphertext and bounded operational metadata. Reference order,
IDs and hashes, final PNG hash, output size, steps and usage bind the same
canonical request and authenticated result. Cryptography authenticates the
worker's reply; engine isolation independently prevents cross-job plaintext
mixing. The existing deployment and attestation profile retains its documented
admission limits.

Five references require a 36 MiB decrypted request bound and correspondingly
larger encrypted relay input bounds. Output remains at most 10 MiB PNG with
the existing bounded final-result stream. The actual deployment ingress must
permit the larger bounded request without relaxing output limits.

## Progress and completion

The engine reports bounded sampling progress for its own job and request
digest. The Rust worker validates and forwards each complete line as it arrives,
including lines split across HTTP chunks. While an image job runs, the encrypted
stream sends provisional `usage` frames about once per second with the latest
completed sampling-step count. Older clients accept these existing frames and
ignore the intermediate counters. Final signed terminal usage remains the only
authoritative metering.

The native client maps the eight sampling steps into 1–95%. A counter can stay
unchanged while conditioning or decoding continues; percentages are not elapsed
time estimates. The image manifest advances to 99% while transfer, authenticated
completion and settlement finish. The stream also authenticates `accepted` and
`heartbeat` frames. Clean EOF is required. Cancellation, failures and missing
terminal frames cannot complete an image.

## Prices and accounting

Generation and reference-based calls use the `image` operation and its
immutable price snapshot with integer accounting:

```text
charge = ceil(output_pixels × 8 × image_microusd_per_megapixel_step / 1,000,000)
       + request_microusd
```

The grant reserves the configured output-area ceiling before dispatch, and
settlement uses actual output pixels. Each model/version price pair is
immutable, so rate changes require a new version. Reservations bind their
operation; a chat reservation cannot pay for an image or vice versa.
Account/session, request ID, worker boot and reservation nonce remain fenced.
The signed receipt includes the input reference pixel count, output pixel count
and steps. It contains no prompt, source hash or image bytes. Settlement remains
atomic and idempotent. Unknown execution retains credit until authentic usage
reconciles it, without rerunning the job.

Common spending totals retain image charges without inventing text tokens.
Full image counts stay in the signed receipt. The AstreaAI production price
`astreaai-image-20261105-v1` charges a flat $0.008 per generated image; see the
[production qualification](qa/direct-astreaai-production-2026-11-05.json).
Explicit free staging can instead set all rates to zero under new versions.

Local tests can install existing backend provider credentials in private
`.local/axiom-dev/backend-providers.json`. The launcher reads only the explicit
NEAR/Tinfoil allowlist and adds it to the backend environment. Desktop and its
native sidecar never receive that file or its provider credentials.

## Qualification

The [Comfy backend design](comfy-image-backend.md#implementation-and-qualification)
lists development GPU, account isolation, failure/retry and Desktop acceptance
checks. Source tests cover ordered five-reference calls, text-only transitions,
malformed/foreign IDs, request and result substitution, disconnect ownership,
cleanup failure, bounded transport and authenticated percentage streams. Live
Comfy evidence must be recorded against the actual new deployment; the older
SD.cpp and LoRA qualification records do not establish Comfy GPU behavior.

The [October 30 adapter qualification](qa/image-lora09-b-2026-10-30.json)
records an earlier private Comfy build with the fixed 0.9 native policy on the
since-retired Chutes deployment. Its uncensored, base and uncensored
five-reference calls used authenticated progress and fresh hardware evidence.
Both text-only calls used the default 1216×1824 dimensions. A fixed synthetic
base generation produced the same PNG hash before and after those calls.
Only synthetic fixtures were used; generated images remained in memory.
