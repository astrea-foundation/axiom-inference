# Building the Direct media worker

The opt-in `media` profile serves Qwen-Image 2.1 Turbo and MiniMax H3 Ref2VA on separate authenticated loopback engines. The signed workload capabilities are `["image","video"]`. The legacy worker remains the default build profile.

The model loader authenticates the nine files listed in [the media manifest](../deploy/direct/media/models.manifest.json) into a read-only 72 GiB tmpfs at boot. They total 60,883,611,791 bytes (56.70 GiB). The sealed image includes only the OS/software, both hash-locked environments, and the source-free integrity manifest; none of the nine weight or adapter files (including `image/loras/image_turbo_lora.safetensors`) are bundled inside the sealed image. Because the manifest carries no `bundled_source` or embedded URLs, cold boot requires all nine files to be provided via a verified seed volume (`AXIOM-MODELS`), a digest-verified host cache, or an operator-private download sources map (passed via `--model-sources`, matching [the example sources map](../deploy/direct/media/models.sources.example.json)).

The media startup check requires **69 GiB of usable guest RAM** for the current inventory. It rounds the signed weight total up to a whole GiB and adds a 12 GiB startup allowance for Linux and the engines. The 72 GiB tmpfs limit is a ceiling. The [Verda production guest](direct-verda.md#qualified-target-and-prerequisites) exposes about 87 GiB, leaving about 30.3 GiB after the weight files are resident. Qualify simultaneous image and video generation on that memory size with a confidential 96 GB RTX PRO 6000 Blackwell Server Edition.

The image and video processes have separate boot tokens and PyTorch CUDA memory fractions of 30% and 63% respectively. The H3 process uses the full INT8 Ref2VA transformer, the v1.2 eight-step adapter at strength 1, Euler/simple, and video/audio shifts 12/3. It checks that the adapter patched 259 targets. These settings require real-hardware qualification under simultaneous load.

The optional zero-based `opening_reference_index` selects an existing input
for a frame-zero guide. When absent, every reference remains unpinned. The
guide follows the selected output framing and may be center-cropped. H3
composites transparency over white before both conditioning and guidance.
The provider uses the video reference pixel budget and accounts for actual
prepared input pixels.

The five-second Ref2VA presets use square pixels at 24 fps on H3's 32-pixel spatial grid (589,824 to 614,400 pixels per frame). The worker samples 124 frames on H3's temporal grid and encodes the first 120 frames with the matching 160,000 audio samples per channel at 32 kHz. It checks the decoded MP4 against the requested preset before signing the result. The original `h3-ref2va-768-v1` preset delivers 124 square frames for existing clients.

| Preset | Aspect ratio | Width × height |
| --- | --- | --- |
| `h3-ref2va-1x1-5s-v2` | `1:1` | 768 × 768 |
| `h3-ref2va-16x9-5s-v2` | `16:9` | 1024 × 576 |
| `h3-ref2va-9x16-5s-v2` | `9:16` | 576 × 1024 |
| `h3-ref2va-4x3-5s-v2` | `4:3` | 896 × 672 |
| `h3-ref2va-3x4-5s-v2` | `3:4` | 672 × 896 |
| `h3-ref2va-3x2-5s-v2` | `3:2` | 960 × 640 |
| `h3-ref2va-2x3-5s-v2` | `2:3` | 640 × 960 |

## Offline build

Use the [native x86 builder](direct-verda.md#native-x86-64-builder) and a **new private state directory**. Place the independently pinned public `OVMF.amdsev.fd` there. Use an offline boot-input JSON for the first measurement. Signing creates new staging keys in this directory. Keep the keys on the operator machine.

```sh
providers/direct/.venv/bin/python scripts/direct_deploy.py prepare \
  --profile media --builder-storage container --no-upload \
  --state "$MEDIA_STATE" --boot-input-file "$REVIEWED_BOOT_INPUT" \
  --origin https://astrea-media-staging.invalid:8443 --generation 1 --policy-sequence 1
```

(The `.invalid` origin intentionally verifies DNS-independent offline/operator routing via `connect_ip`; DNS-backed staging and production use `https://media-staging.ai.astrea.systems:8443` and `https://media.ai.astrea.systems:8443`, respectively.)

The candidate directory contains `root.squashfs`, its verified dm-verity tree, kernel, initrd, signed release, signed boot receipt, policy and offline SNP measurement. The measurement applies to the exact recorded firmware, vCPU geometry, kernel command line and initrd. Once the separate staging machine's stock layout and geometry are known, use the same state, origin and generation, pass `--candidate <original-candidate> --retarget-media`, the actual reviewed boot input, and a higher policy sequence. This builds a new offline boot bundle from the same sealed root. Keep using `--no-upload` during preparation.

## Separate-GPU qualification

After an independently authorized staging boot, set the staging IP in the generated `client-media.json`. The staging-only hostname continues to authenticate through its attested TLS certificate. Run a real request with the native operator client using one or two ordered local PNGs. An optional zero-based opening reference index anchors frame zero.

```json
{"prompt":"Place <Picture 1> and <Picture 2> together at a café.","references":["first.png","second.png"],"opening_reference_index":0,"seed":17021}
```

```sh
cargo run --locked -p axiom-pool-client --example direct-video -- \
  "$MEDIA_STATE/client-media.json" request.json verified-video.mp4
```

The client verifies per-frame request binding, the complete MP4 digest, the signed receipt and clean EOF before saving. The staging operator path uses the existing zero-charge preview grant. Account queues, customer pricing, Desktop and Gateway rollout are separate from this image build.

Set the optional `preset` field in the request JSON to qualify each canvas on the new measured build. Check both stream durations, native dimensions, guide composition and peak memory under concurrent image load before enabling the publisher's `video_multi_aspect` / `video_presets` fields for that release.

Measure the one-reference guided/unguided cases and two-reference order reversal at seeds 17021, 42073 and 83047. Run 2048 × 2048 five-reference image jobs during two-reference video jobs, including an independently cancelled request on each lane. Record actual adapter loading, latency, memory peaks, attestation and lease refresh, stream properties and verified receipts.

## Signed dynamic client cutover

Desktop and Web Gateway pin the offline Ed25519 `publisher_key`, verifier executable digest, account authority (`account.origin` and `account.issuer_key`), and minimum policy sequence floor. To switch deployed clients to a newly qualified media worker without shipping a separate client or gateway release, sign an `axiom-direct-client-config-v1` document offline with the same publisher key and publish it at `GET /api/v1/pool/direct-config`:

```sh
providers/direct/.venv/bin/python scripts/direct_deploy.py sign-client-config \
  --state "$MEDIA_STATE" \
  --client-config-input media-client-config.json \
  --client-config-output direct-config.json \
  --client-config-sequence 1
```

Clients verify the signature under their installed `publisher_key`, enforce monotonic `sequence` rollback protection, refuse any change to `account.origin`, `account.issuer_key`, or verifier roots, refuse lowering `minimum_policy_sequence`, and still run full SNP/NVIDIA hardware attestation via `axiom-direct-verify` before sending any request.

## When a lane stays open

Image and video each have one lane. The worker gives a lane to the next job
only when it knows that the previous one is over. A job that ends without a
result leaves its lane open in these cases:

- The engine refused it before rendering. It answers `400` with
  `{"kind":"refused"}`, the job ID and the request digest. The worker accepts
  this only for the exact job that it sent. Any other error status, and a
  refusal without those fields, proves nothing about the engine.
- It finished, but its result was not delivered before the deadline.
- It was still rendering at the deadline. The worker cancels it, tells the
  client that it ended and waits up to 60 seconds for the engine to confirm
  the end. Until then the lane stays occupied.

These jobs are reported as failed and are not charged. Without a confirmation
the outcome is unknown: the lane closes until the next boot and the other lane
keeps working. A worker without separate media engines stops completely, as
before. `GET /livez` lists such lanes as `{"closed_lanes":["image"]}`. Its
status code still says only whether the boot as a whole is alive, so monitor
the list as well.

Image and video prompts must contain text and use at most 8,192 bytes. The
client checks this before it reserves anything, the worker checks it before it
claims the attempt, and the engine applies the same rule.

## Private controls and measurements

The loopback HTTP service exposes two routes using the same worker-epoch bearer
token as generation. Neither route is part of the public worker API.

- `POST /axiom/v1/cancel` accepts only the running job ID and exact request
  digest. A 202 acknowledges the signal. At the next sampling callback the
  recipe stops, removes hooks and run-local caches, synchronizes CUDA, and
  finishes the original stream with a bound drained error. The Rust worker
  waits for that stream. Cleanup failure or an uncertain terminal state keeps
  the existing isolation and quarantine rules. A disconnect by itself does
  not signal the engine. An authenticated controller cancellation, a session
  revocation or the job's signed deadline does.
- `GET /axiom/v1/metrics` returns process totals for completed, cancelled and
  failed renders, placement decisions, encoder unloads, positive-only calls,
  GPU allocation and reservation high-water marks in MiB, and elapsed times
  in microseconds for references, conditioning, offload, sampling, upscale,
  decode, encode, cleanup, total rendering and successful engine-to-worker
  delivery. Use counter differences over a workload. Stage times measure host
  elapsed time without added GPU synchronization. Delivery covers only loopback
  serialization and writing, excluding downstream client transfer and billing.
  Counters disappear on restart and contain no prompts, IDs, hashes or pixels.

When comparing memory policies, include simultaneous video sampling, a
five-reference 2048² stress test, a successful render after a cancelled job,
and hosts with limited guest RAM. The host-cache fallback can require about
40 GiB above the model and OS footprint at the maximum size. The startup
minimum alone does not guarantee enough free RAM to cache that workload.
