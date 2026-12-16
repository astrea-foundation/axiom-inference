# Vision and larger image capacity

The existing 27B FP8 checkpoint can run with vision enabled alongside the image
engine on the tested 96 GB RTX PRO 6000 Server. Image generation and editing up
to 2,359,296 output pixels succeeded, and the chat model correctly processed ten
1024×1024 inputs before and after image work. Four concurrent ten-image vision
requests also completed correctly.

This is a synthetic GPU capacity qualification on Vast. It does not establish
TEE verification, client transport support or a deployed application feature.
The original machine-readable results are not retained in this repository.
The configuration, measurements and rental deletion below are historical
narrative evidence.

## Configuration

- RTX PRO 6000 Blackwell Server Edition, 97,887 MiB reported memory, 400 W limit.
- Pinned `munekazu/Huihui-Qwen3.8-27B-abliterated-FP8` revision
  `badcb1961b646b3bdf1fc9ebdd9727826a55a48f`, using its existing vision weights.
- vLLM 0.32.0, native FP8 linear backend, BF16 activations/KV, 12 GiB KV pool,
  32,768-token context, four sequences and 2,048 batched tokens. CUDA graphs and
  the V1 runner were enabled; MTP, prefix caching and MM processor caching were
  disabled. Reasoning effort was medium.
- Vision was enabled by removing `--language-model-only`, allowing ten images
  and zero videos, and setting the processor's maximum area to 1,048,576 pixels.
- Qwen-Image-2.1-Turbo Q8_0 with the existing Q8_0 image text encoder, vision
  projector and VAE. Stable-diffusion.cpp commit
  `68285df319457e2d79310b48513e4ba1bf8ebe9a`, four image CPU threads, eight
  Euler steps, CFG 1 and the pinned Turbo sigma schedule.
- Uncensored cases used the existing `uncensored.safetensors` at strength 1.0.

The LLM loaded 28.42 GiB of weights, approximately 0.87 GiB more than the
previous text-only profile. The image engine was warmed with a 1024×1024 job
before the vision checks. Both engine processes remained running throughout;
image jobs ran sequentially, matching the service's GPU gate.

## Measured results

Times include each direct loopback image job through completion. Peak memory is
total observed device use sampled with NVML every 50 ms. Each image case ran once;
these are capacity checks, not latency percentiles or hard memory upper bounds.

| Operation | Output | Seconds | Peak VRAM, GiB |
|---|---|---:|---:|
| Normal generation, initial warmup | 1024×1024 | 5.96 | 62.69 |
| Normal generation | 1536×1536 | 11.60 | 69.60 |
| Normal generation | 2048×1152 | 11.29 | 69.60 |
| Normal generation | 1152×2048 | 11.29 | 69.60 |
| Normal generation | 1792×1280 | 10.79 | 69.32 |
| Generation with uncensored LoRA | 1536×1536 | 13.72 | 69.68 |
| One-reference edit with uncensored LoRA | 1536×1536 | 22.01 | 75.74 |

1536×1536, 2048×1152 and 1152×2048 have the same 2,359,296-pixel area. All tested
dimensions were multiples of 32. All output PNGs passed decoded-size checks;
the largest tested output was 3,899,449 bytes, below the current 5 MiB byte cap.
Other image content can compress differently.

The 1536×1536 generation and reference-edit outputs were inspected during the
original qualification; the image artifacts are not retained in this repository.

## Vision and context

The synthetic inputs each contained a different two-letter code, and the model
had to return the codes in attachment order. The ten-image requests used 10,240
visual tokens plus approximately 80 text/template tokens. Every code was read
correctly, including after larger generation and editing jobs.

The warm ten-image request took 6.94 seconds, with 1.77 seconds to its first
token and approximately 45.15 decode tokens/second. The post-image check took
6.81 seconds, with 1.67 seconds to its first token. Both produced 233 output
tokens including 209 reasoning tokens. The first one-image request had a cold
21.79-second first-token delay; that is not a warm latency estimate.

Four concurrent ten-image requests finished in 16.78 seconds altogether. All
four correctly read their ten inputs. Their first-token times ranged from 5.35
to 9.87 seconds, and this phase peaked at 60.77 GiB. This does not establish
arbitrary production concurrency or permit overlapping image diffusion with
LLM work. The existing scheduler still serializes image work.

The maximum observed footprint was 75.74 GiB during editing. The tested 96 GB
GPU has approximately 19.85 GiB above that observation. An 80 GB deployment
would have much less margin and needs its own qualification; 50 GB cannot hold
this measured configuration without changing memory allocation or residency.

## Application integration status

The native client now exposes one `generate_image` tool, automatically for
vision-capable models with the installed image service. A prompt generates;
adding an exact conversation-local `image_id` edits or uses a reference. The
Images toggle is removed. Instructions require an explicit user request for
image creation or editing. Generated and edited results open the local image
viewer when clicked. See the [image integration contract](image-generation.md).

The application integration now carries vision images through the encrypted chat
schema and native catalog, supports ten uploads, and resizes new inputs locally
to at most 1,048,576 pixels while preserving aspect ratio and transparency.
Requested output dimensions pass through the unified tool, native verifier,
encrypted worker input, authenticated result and signed metering. Each boundary
checks the 2,359,296-pixel cap on the 32-pixel grid. Output PNGs permit 10 MiB;
bounded relay and helper limits accommodate the larger payloads. Generation
defaults to 2:3 at 1216×1824; the native client selects the largest exact size
for a supported `aspect_ratio` (updated October 29).

At the time, this integration was deployed to the since-retired Chutes staging
registration with a signed release under its publisher authority. A separate
live client qualification recorded native TEE verification, ten-image encrypted
streaming, image tools, viewer behavior and signed settlement. The capacity
measurements above remain synthetic loopback measurements.

## Rental cleanup

Both rentals had provider-scheduled deletion verified before testing, plus
independent local and remote lifetime guards capped below two hours. Both were
destroyed after use, and the account had zero remaining Vast instances at the
final check. The first run correctly read a one-image code but its test rejected
split-letter JSON formatting; the corrected run preserved that distinction and
completed every capacity and ordered-vision check. No private user data or
Chutes/account credentials were sent to either rental.
