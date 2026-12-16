# Image adapter quality audit

The bundled adapter is the correct TheseAlpacas Qwen Image 2.1 v2 file, and its
384 tensors apply in the pinned engine. Successful loading did not establish
visual quality for its combination with the Turbo checkpoint. The current
eight-step Euler/CFG-1 profile is the Turbo recipe; the adapter author's v2
quality recipe uses the standard checkpoint, 25+ steps, CFG 3–6, `er_sde` and
a beta schedule. The audit's strength 1.0 is within the author's 0.8–1.0 range.

The [source model](https://civitai.com/models/2958918?modelVersionId=3357315)
and [version-by-hash API](https://civitai.com/api/v1/model-versions/by-hash/83aba822ad8ee10a1e836828f5088259d93bce7b5f3419b46dbc0258c2be46a9)
identify standard Qwen 2.1, version 3357315, with no listed trigger words.
The [pinned engine's Turbo instructions](https://github.com/leejet/stable-diffusion.cpp/blob/68285df319457e2d79310b48513e4ba1bf8ebe9a/docs/qwen_image_2.1.md#turbo)
match the existing eight-step sigma list, Euler and CFG 1. A fixed nine-endpoint
sigma array determines eight actual steps; changing only the step integer does
not extend it.

## Controlled neutral comparison

Two newly written, neutral prompts used seed 42 and 1024×1024 outputs. Each ran
with and without the adapter at strength 1.0. Both model profiles used the same
existing Q8 image text encoder, vision projector, VAE, engine revision and GPU.
The standard profile used 30 steps, CFG 4, `er_sde` and beta, without the Turbo
sigma array. This tests those complete model/sampling profiles rather than
isolating every sampler or checkpoint variable.

No private user image, conversation or prompt was read. The original synthetic
comparison image is not retained in this repository; the observations below
preserve the historical review and cannot be re-inspected from this checkout.

In this portrait the adapter visibly smooths the face and skin in both
profiles. The standard checkpoint without it retains more visible texture.
The adapter also changes composition and identity, despite the common seed.
More steps alone do not remove its aesthetic influence. These are qualitative
observations from two neutral prompts and one seed, not a broad quality score,
a sensitive-content evaluation, or a diagnosis of a private image.

## Capacity and timing

The RTX PRO 6000 Blackwell Server reported 97,887 MiB and a 600 W power limit.
The host disallowed changing its power limit. Times therefore belong to this
rental and are not a latency claim for the protected Chutes allocation.

| Profile | Portrait, seconds | Product, seconds | Peak device memory, GiB |
|---|---:|---:|---:|
| Turbo, no adapter | 6.60 | 4.00 | 63.03 |
| Turbo, adapter 1.0 | 5.07 | 4.92 | 63.10 |
| Standard, no adapter | 25.18 | 22.87 | 63.12 |
| Standard, adapter 1.0 | 29.45 | 29.54 | 63.19 |

The first Turbo portrait includes first-image warmup effects; the table is not
a statistically stable latency comparison. The standard 1536×1536 product with
the adapter took 88.80 seconds and peaked at 69.52 GiB. The vision-enabled 27B
FP8 LLM, its 12 GiB KV pool, and the image engine remained resident. The LLM
correctly read a fresh synthetic image after the larger standard-model job.
Image editing with the standard profile and concurrent serving were not tested.

The standard diffusion weights were `leejet/Qwen-Image-2.1-GGUF` revision
`cc11433936a06e9765f7c0c0b1f0436cfd2b9856`, file
`qwen_image_2.1-Q8_0.gguf`, SHA-256
`f8b244b00937f0e444a40dbf7866460871b89b30142594973b6012d1b471dc0a`.
Other assets and the engine match the existing capacity qualification.
The original machine-readable record and output hashes are not retained in this
repository. Settings, timings, source identity and rental cleanup below remain
historical narrative evidence.

## Deployment implication

The October 27 staging configuration retained strength 1.0 and its existing
Turbo profile. The current policy uses fixed strength 0.9 as described in the
[adapter provenance](../models/loras/README.md); the comparison above still
records the measured 1.0 cases. A quality
profile requires a deliberate checkpoint and
sampling choice, updated authenticated model/profile checks and accurate
step-based reservation/receipt validation. It cannot be implemented by silently
returning 30-step work under the fixed eight-step contract. The standard model
also needs its own pinned deployment asset and encrypted editing qualification.
The controlled test confirms generation fits alongside vision on this 96 GB GPU;
it does not qualify a new serving profile or establish production pricing.

Two temporary rentals had verified provider deletion jobs and local/guest guards.
The first stopped before generation because the optional power-cap change was
initially required by the harness. That requirement was removed before retry.
Both rentals were destroyed after use and their absence was confirmed. These
loopback tests make no TEE claim.
