# ComfyUI image backend migration

Status: implemented in development source, October 28, 2026; live GPU rollout
was tracked in an October 28 implementation validation record that is not
retained in this repository. The Comfy engine, `generate` tool with zero to
five ordered references and encrypted transport are
implemented. The personal ComfyUI installation supplies the verified recipe;
customer traffic belongs in the confidential worker deployment.

The Chutes transport (`seal()`), standalone helper and adapter modules this
migration referenced were later removed with the retired Chutes provider. The
Comfy engine continues as `providers/direct/axiom_direct/comfy_engine.py`, used
by the direct and Tinfoil worker images.

The image LoRA is temporarily disabled in the current source as of 2026-11-16.
The measured engine skips its loader, rejects runtime overrides that enable it,
and uses the base model for generation, edits and regeneration, including
legacy requests with `uncensored: true`. The retained artifact stays in the
verified model inventory for compatibility with installed client pins.

The historical October 29 update restored the pinned uncensored LoRA at strength **0.9**
only for images originating from the uncensored chat model. That policy is
selected by native code and verified in the authenticated result, including
image-only regeneration. The [October 30 live qualification](qa/image-lora09-b-2026-10-30.json)
records the new private GPU image, fresh hardware verification, native-client
generation with and without the adapter, five-reference generation and exact
base-model restoration after switching policies. The original October 28
qualification below predates this adapter update.

## Verified recipe

The launch dependency refresh updates the copied Comfy environment to Pillow
13.0.0, filelock 4.2.1 and setuptools 84.1.0. The full hashed lock pins those
versions. The image build checks the real Comfy imports on CPU, PNG pixel roundtrips and
file locking. Model weights, Comfy revision and sampling remain pinned to the
recipe below. Live GPU comparison and isolation qualification remain required
for the updated image before public activation.

The inspected `00 - Generate with Reference` graph uses the following settings.
Saved prompt text, image selections, image files and generation history were
excluded from inspection. The original machine-readable audit record is not retained in this repository;
the recipe below preserves its historical settings. Current source and model
pins are in the [direct model lock](../deploy/direct/models.lock.json). Nothing was submitted to the personal image engine.

| Component | Saved workflow setting | Migration setting |
| --- | --- | --- |
| ComfyUI | `19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab` | Pin this revision for the initial comparison |
| Diffusion model | `qwen_image_2.1_turbo_int8_convrot.safetensors` | Same verified artifact |
| Text encoder | `qwen3vl_8b_int8_convrot.safetensors`, CLIP type `qwen_image` | Same verified artifact and Qwen 2.1 encoding path |
| VAE | `qwen_image_2.1_vae_bf16.safetensors` | Same verified artifact |
| Conditioning | `TextEncodeQwenImage21`, reference resolution 1024 | Zero to five ordered references |
| Qwen cache | `QwenImage21Cache`, device `auto`, dtype `default` | Retain within one sampling run; clear before reassigning the engine |
| Sampling | Euler, CFG 1, eight intervals in the manual sigma schedule | Same fixed settings |
| Output | 1536 × 1536, batch 1 in the inspected recipe | Preserve the 1536² area cap; application default 2:3 at 1216×1824 |
| LoRA | Active model-only loader between diffusion loader and cache | Temporarily disabled; every request uses the immutable base patcher |
| Reference input | File-based `LoadImage` | Request-owned images in memory |
| Result | File-based `SaveImage` | Request-owned PNG bytes in memory, without prompt metadata |

The sigma schedule is `1, 0.978453, 0.95418, 0.926626, 0.89508, 0.845148,
0.704534, 0.414568, 0`. The current engine already uses these eight intervals,
Euler and CFG 1. The candidate changes weights, text/vision encoding, reference
conditioning, kernels and caching. The migration uses the requested Comfy recipe; live acceptance checks cover
its output, latency and memory at the supported dimensions.
The personal machine has an RTX 4090; deployment qualification must use the
actual confidential GPU profile with the chat engine resident.

All three model hashes match `Comfy-Org/Qwen-Image-2.1` revision
`0217efd1d9c9452e84f6448903d6e21bfa171ffd`. Pin revision, size and SHA-256,
rather than downloading by a mutable filename. A separate Comfy environment
must lock its Python/CUDA dependencies without replacing the existing vLLM
environment. The observed Torch 2.14.1 CUDA 13.0 environment is a reproduction
input, not a qualified deployment dependency lock.

## One generate tool

Expose `generate` for both creation and reference-based changes. There is no
model-facing editing operation or mode flag. Keep `view_image` as the separate
optional inspection tool so the model can look at the result before replying.

```json
{
  "prompt": "Use the subject from <image1> with the palette and lighting of <image2>. Preserve the subject's markings.",
  "reference_image_ids": [
    "img_11111111111111111111111111111111",
    "img_22222222222222222222222222222222"
  ],
  "aspect_ratio": "2:3"
}
```

Omitting `reference_image_ids`, or supplying an empty array, means generation
from text alone. One reference supports ordinary editing. Up to five support
composition, identity, style and other reference uses through the same tool.
Array position defines the label for this call: the first ID is `<image1>` and
the fifth is `<image5>`. These labels are independent of attachment order or an
image's permanent position in the conversation inventory.

Text-only generation defaults to 2:3 at 1216×1824. The model-facing tool accepts
`aspect_ratio` from the eleven values listed in the [image contract](image-generation.md).
The native client computes the largest exact 32-pixel-grid output within the
pixel cap and sends dimensions explicitly for compatibility with retained
workers. Other ratios, including extreme values, fail before dispatch.
The model is instructed to prefer higher resolutions for image quality. With
references, derive the output size from the first reference using the existing
aspect-preserving sizing rules and output bounds. Explicit width and height
override that default and must be supplied together.

Put this instruction in both the tool description and the image system prompt:

> Use `generate` only when the user requests image creation or changes. For a new
> image, provide a self-contained prompt and optional supported `aspect_ratio`;
> the default is 2:3 portrait at 1216×1824. Images work best at higher resolutions;
> the client computes the largest supported image with that exact ratio.
> To use or change existing images,
> supply up to five exact image IDs from this conversation in `reference_image_ids`.
> In the prompt, refer to them as `<image1>`, `<image2>`, and so on in that array's
> order. Describe each reference's role and what to preserve. Attachments alone
> do not request generation. You may call `view_image` to inspect a reference or
> generated result before answering.

Native code resolves every ID against the initiating account and conversation
catalog before dispatch. Reject unknown IDs, duplicates, more than five entries,
paths and URLs. An invalid reference must fail the call rather than being
dropped or converted into a text-only generation. Reject references to a label
beyond the supplied array. Preserve ordered parent IDs on the generated image
and in restored history. Keep fresh random UUID filenames for each Save action.

ComfyUI's Qwen 2.1 tokenizer already labels vision blocks `<image1>`, `<image2>`,
etc. Its reference node accepts up to 16 images and sorts numbered sockets
numerically. Connect exactly `images.image_1` through `images.image_N` in the
same order as the native array; a new text-only call has none of those sockets.
See the pinned [tokenizer](https://github.com/Comfy-Org/ComfyUI/blob/19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab/comfy/text_encoders/qwen_image21.py)
and [reference node](https://github.com/Comfy-Org/ComfyUI/blob/19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab/comfy_extras/nodes_qwen.py).

## Execution and privacy boundary

```mermaid
flowchart LR
    A[Native conversation catalog] -->|Resolve ordered IDs and encrypt request| B[Account authenticated ciphertext relay]
    B --> C[Existing confidential worker and scheduler]
    C -->|One owned image job| D[Private headless Comfy engine]
    D -->|Owned PNG bytes and numeric progress| C
    C -->|Authenticated encrypted stream| B
    B -->|Decrypt and verify for initiating conversation| A
```

Use Comfy's Python execution engine in a private child process behind the Axiom
worker. The adapter owns a fixed graph and narrowly typed inputs; callers and
the chat model cannot supply workflows, nodes, filenames, model paths, output
locations or engine URLs. Prefer a private IPC interface without starting the
Comfy web application. If an internal HTTP interface is needed, bind loopback
and expose only Axiom's bounded job API to the worker. Do not relay Comfy UI,
upload, view, queue, history or arbitrary prompt routes to customers.

Preserve the existing provider encryption, native evidence checks, worker
request authentication and signed billing. The platform receives ciphertext
and permitted operational metadata. The new image, dependency lock, model
manifest and source provenance need the same deployment qualification as the
existing worker; this design does not strengthen its current attestation profile.

Encryption authenticates the worker's reply to its recipient. It cannot detect
the worker accidentally placing another job's plaintext in that reply. Engine
ownership and request-local state therefore need independent enforcement:

1. Allocate a fresh immutable job context for each attempt, binding the worker
   epoch, native request, reservation, local conversation/tool destination,
   random internal job token, prompt ID, and ordered reference IDs and hashes.
   Keep account and conversation routing outside the Comfy graph.
2. Resolve, decode and hash all references before queuing execution. Give the
   engine an immutable ordered snapshot. In-memory input nodes may resolve only
   the active job token and its own numbered slots; they cannot look up a global
   current image or a previous filename. A missing slot is an error.
3. Construct a fresh graph for every job, including a new empty reference set
   for text-only generation. Keep one active image job per engine and the
   current scheduler's exclusion between chat and image GPU execution.
4. Route progress by the exact owned prompt ID and expected sampler node.
   Output collection additionally binds the expected output node, one-image
   batch, dimensions and active job token. Ignore unrelated events; abort on
   contradictory events for the owned job. Never select a latest result or
   broadcast a binary preview to whichever client is currently connected.
5. Bind the ordered reference manifest and final PNG digest into the existing
   canonical request/response authentication. The native verifier checks the
   same order, IDs, hashes, request and billing reservation before storing an
   image under the initiating conversation. Account switching revokes that
   context's UI delivery, even if GPU execution is still draining.
6. Release the scheduler slot only after execution, CUDA work and cleanup have
   finished. Drop decoded images, conditioning, reference latents, outputs,
   callbacks and per-run KV buffers. A cleanup failure, timeout or uncertain
   engine state retires the engine epoch before another user's job can start.

The current `PriorityGate` already serializes image jobs and keeps disconnected
running tasks owned until they drain. Preserve those properties. Cancel queued
work by its own ticket. For running work, cancel only the owned prompt or drain
it; do not send a global interrupt after ownership may have changed. Keep the
bounded queue and heartbeats, and obtain higher image throughput with additional
independent engine workers after qualification.

## State retention and caching

Image sampling runs under `torch.no_grad()`. Comfy restores parameter backups
when switching between the uncensored LoRA and base patchers; those backups must
retain normal tensor version counters. Wrapping the entire sample in
`torch.inference_mode()` creates inference-only backups and can fail on the next
mode change with `Cannot set version_counter for inference tensor`. Keep gradient
recording disabled while allowing the model loader to restore its weights.

There are two separate caches. Keep Qwen's within-run prefix KV cache: the pinned
model resets it through `current_patcher` at sampling setup and cleanup, and the
sampler calls cleanup in a `finally` block. It avoids recomputing prompt and
reference prefix work during the eight denoising intervals. The adapter must
also clear any request-owned writable KV model and synchronize before handing
the engine to another job. See the pinned [model lifecycle](https://github.com/Comfy-Org/ComfyUI/blob/19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab/comfy/model_base.py#L2710-L2758)
and [sampler cleanup](https://github.com/Comfy-Org/ComfyUI/blob/19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab/comfy/samplers.py#L1240-L1275).

The implementation calls the fixed built-in nodes directly, without a graph
executor or node-output/object caches. It retains a fixed model bundle through
an explicit resident loader, returns fresh job wrappers and clears mutable
per-call state. Simply disabling node caches while calling ordinary
model loaders every time can erase the intended speed benefit by reloading
weights. Keeping arbitrary conditioning outputs cached to avoid that reload is
not acceptable.

The stock prompt queue retains graph/history records even when node caching is
disabled. The headless adapter does not use that history store. Disable
asset indexing, file previews, workflow persistence and prompt metadata. Replace
`LoadImage` and `SaveImage` with request-local memory input/output. Keep image
bytes out of logs, exception payloads, tracebacks and operational diagnostics.
If files are unavoidable, use a distinct owner-only tmpfs directory per job and
delete it on success, failure, cancellation and startup recovery before reuse.
Disable swap and core dumps for request data in the deployment configuration.

These controls prevent application reuse and unintended persistence; releasing
Python/CUDA buffers alone is not a forensic memory-zeroization guarantee. Keep
the current confidential-machine boundary and retire the process when cleanup
cannot establish a clean ownership transition.

## Percentage progress

Keep the existing authenticated image stream and percentage UI. Use only the
owned sampler's `progress` counters: `min(99, round(100 * value / max))`, with
`max` fixed to the eight denoising intervals. Reject malformed counters and make
updates monotonic. Encoding or decoding progress must not overwrite sampling
progress. Queued and pre-sampling work remains at 0%; final encoding, transfer,
authentication and settlement remain at 99%. Only verified native completion
removes the progress percentage and bar. Send heartbeats without fabricating intermediate increases. This is
sampling completion, not an estimate of remaining wall time.

Do not generate or transmit latent previews just to obtain counters. Comfy emits
numeric progress independently; disable image previews. Its documented
[WebSocket events](https://docs.comfy.org/development/comfyui-server/comms_messages)
include prompt and node identity, whereas queue status is global and does not
authorize delivery to a conversation.

## Transport and metering changes

Negotiate `imageGeneration@3` before exposing `generate` with arrays.
Keep old clients and their one-reference receipt verification on the old
contract during rollout. A model tool rename must update the system prompt,
tool allowlist, display labels, fixtures and restored-history handling together.

Use `references: [{id, sha256, mime_type, data}, ...]` in the encrypted request,
in the same order as `reference_image_ids`. Normalize a conditioning copy of
each local image before encryption to at most 1,048,576 pixels and 5 MiB, retaining
the original image for display and saving. Hash the exact bytes transmitted;
verify those hashes again in the worker. Bound decoded dimensions, aggregate
pixels and Comfy's rounded reference sizes before GPU allocation, including
extreme aspect ratios. Reject animated inputs as today.

Five maximum-size normalized references require up to 25 MiB of binary image
data and about 33.34 MiB after reference base64 encoding. The current `seal()`
transport sends binary ciphertext with small fixed overhead; preserve that
framing. The current 16 MiB image relay and 32 MiB helper line limits are
insufficient. Define separate bounded input and output limits; an initial
36 MiB decrypted image request, 40 MiB helper input line and 40 MiB binary
encrypted relay body leaves bounded metadata headroom. Verify provider SDK and
worker parser limits against that complete maximum-size request.
Keep the current 10 MiB generated PNG and bounded final-result stream limits.

The model sees one tool even if billing retains `image` and `image_edit`
reservations internally. Native code derives that operation from whether the
reference list is empty, and the worker checks it against the reservation. Sum
all normalized reference pixels for input metering, preserve ordered source
bindings in the authenticated result, and update maximum-charge checks and
duplicate-settlement tests. A tool rename does not require a price change.

## Implementation and qualification

| Repository | Implemented development change |
| --- | --- |
| `axiom-inference` | New private Comfy engine process and fixed graph, memory inputs/results, resident model loader, cleanup/fencing, separate dependency lock and verified model manifest |
| `axiom-inference` | Maintain `image_generation.py`, `image_stream.py`, native helper and supervisor/readiness probes; pin the fixed native LoRA policy and assets; retain authenticated numeric progress |
| `axiom-desktop` | Rename the registered tool to `generate`; replace singular request source with ordered references; resolve all IDs locally; update prompts, capability negotiation, response verification and parent restoration |
| `axiom-platform` | Permit only the negotiated encrypted request contract and bounded envelope size; align reservations and receipt settlement without receiving reference or prompt plaintext |

Qualify an isolated development worker using newly created synthetic images,
without reading or reusing any personal ComfyUI inputs, outputs or history:

- Generate with zero, one and five references; reject six, duplicates, unknown
  IDs, foreign-conversation IDs and missing prompt labels. Verify ordered color,
  subject and style roles and that a reordered array changes their mapping.
- Run five-reference A, text-only B, one-reference C and five-reference D in
  sequence with distinct synthetic markers. Inspect their own authenticated
  results and engine state to detect stale references, conditioning or outputs.
- Interleave two accounts; inject wrong prompt IDs, late callbacks, duplicate
  completions, reordered manifests, forged progress and wrong output nodes.
  None may deliver an image or completion into another account or conversation.
- Disconnect, cancel, switch accounts, force an encoding failure, trigger OOM,
  restart the engine and retry. Verify drain or epoch retirement before reuse,
  no successful terminal on failure and exactly-once settlement on success.
- Measure cold/warm timings, encoding, sampling, decoding, peak RAM/VRAM and
  output quality at 1024² and 1536² settings, with zero/one/five references
  and the chat model resident. Test the selected ConvRot kernels on the actual
  deployment GPU and driver. Verify no private files or logs are retained.
- Exercise generate → view_image → final reply, an edit of a generated result,
  restored conversations, percentage progress and fresh random save filenames
  through the actual Desktop build and encrypted backend.

Only enable the new capability after those checks and the matching worker,
helper, Desktop and backend changes pass. The [image-generation guide](image-generation.md) describes the development
implementation. Source tests and live rollout evidence are separate.
