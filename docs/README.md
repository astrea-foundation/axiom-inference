# Astrea AI inference documentation

The direct Astrea AI worker serves encrypted text and image requests from a locally built, measured SEV-SNP guest with independent AMD and NVIDIA verification, account-owned admission and signed metering. The independent text/image Rust pool retains its stronger workload-admission requirements. Local and live evidence below identifies the scope of each profile. Only evidence files present in this repository are linked; older narrative benchmark/capacity records can mention artifacts that were not retained.

- [Development validation](development-ci.md) describes automatic dev/PR source checks and non-publishing native installer candidates.
- [Implementation and runbook](implementation.md) describes the current code, supported features, deployment inputs, tests and rental cleanup.
- [Astrea AI deployment](direct-verda.md) describes the local trusted build, SNP/Blackwell evidence, verity boot, independent key binding, operator admission, recovery and operating limits.
  - [Generation 18 LoRA-pause production qualification](qa/generation18-lora-paused-production-2026-11-16.json):
    permanent policy 25, base-only images for all clients, fresh hardware/workload/TLS
    verification, restored controller admission and production monitoring, and
    authenticated 2048-square generation and reference editing. Security-updated
    backend settings and the public native 0.1.22 release catalog are preserved.
  - [Generation 17 production qualification](qa/generation17-production-2026-11-16.json):
    permanent policy 24, fresh hardware/workload/TLS verification, renewing
    production and staging leases, authenticated encrypted chat and 2048-square
    images with intermediate step progress, and active monitoring on the
    production API server. The native 0.1.22 release catalog is unchanged.
  - [Production browser and account qualification](qa/direct-astreaai-production-2026-11-05.json):
    generation 13 / permanent policy 20, measured gateway, five-reference images,
    real account billing/isolation, bounded admission and recovery, published Desktop
    0.1.17, signed public updates and actual installed-package production completion.
  - [Capacity and automatic recovery qualification](qa/direct-verda-capacity-recovery-2026-11-04.json).
  - [Mixed-provider production qualification](qa/provider-catalog-production-2026-11-05.json):
    Desktop 0.1.18 and measured gateway generation six restore four NEAR models,
    seven Tinfoil models and AstreaAI. The actual public Mac package and hosted
    browser completed verified encrypted replies with each provider.
  - [Local cross-provider image qualification](qa/cross-provider-images-local-2026-11-05.json):
    unpublished Native/browser routing and progress fixes, plus a Comfy adapter
    restoration fix. An isolated GPU reproduced the old failure and passed nine
    corrected generations, including 1536-square output and five references.
    New measured worker/gateway builds and live Tinfoil/NEAR image acceptance
    remain required before release; these changes are local only.
  - [Cross-provider image production qualification](qa/cross-provider-images-production-2026-11-06.json):
    generation 14, permanent policy 21, public gateway generation seven and browser
    image generation with all three providers, five references, regeneration and
    exact encrypted-file restoration. The record tracks the separate signed
    Desktop/CLI 0.1.19 publication step.
  - [Local pre-release review](qa/pre-release-review-2026-11-05.json):
    six additional browser/SDK issues corrected in interrupted tool history,
    generated-image encrypted storage, tool ordering, cancellation deadlines,
    output-size limits and settlement checks. It records broad local regression
    results, repaired opt-in encrypted HTTP fixtures and remaining release gates.
  - [Account-authorized staging qualification](qa/direct-astreaai-account-staging-2026-11-04.json):
    real ledger charges, receipt idempotence, account isolation, five-reference
    generation and recovery before the later production qualification.
- [AstreaAI reference-image validation](qa/direct-verda-reference-images-2026-11-03.json) records generation 9 / permanent policy 14, the 1536-square default, five attached references, generated-image editing and regeneration, using a separate QA account without inspecting existing chats.
- [AstreaAI tools and latency validation](qa/direct-verda-tools-latency-2026-11-03.json) records generation 8 / permanent policy 13, authenticated Desktop image generation and follow-up viewing, background proof renewal, and first text in 1.8 seconds with Thinking On after idle time.
- [AstreaAI vision validation](qa/direct-verda-vision-2026-11-03.json) records generation 7 / permanent policy 12, authenticated image input and retained app context, signed image-generation completion, and the observed OCR limitations.
- [AstreaAI Desktop validation](qa/direct-verda-desktop-2026-11-03.json) records two authenticated app replies, conversation continuity, the permanent policy and locally verified CPU/GPU/workload/TLS evidence.
- [AstreaAI preparation validation](qa/direct-verda-2026-11-02.json) records verified hardware, real private-engine tests, local build provenance, the passing diagnostic boot/injection checks, and the remaining real measured-boot/inference qualification.
- [Model-driven image generation and editing](image-generation.md) describes the unified vision-only image tool, automatic availability, local image viewer, native image references, the private Comfy engine, five ordered references, encrypted execution and pixel/step billing.
- [Fixed 0.9 adapter live validation](qa/image-lora09-b-2026-10-30.json) records the new private Comfy GPU image, installed native-helper generations, five-reference conditioning, authenticated progress and exact base-model restoration after switching policies.
- [ComfyUI image backend migration](comfy-image-backend.md) specifies the inspected Qwen 2.1 recipe, verified model pins, `generate` tool with five ordered references, request isolation, percentage progress and development qualification before rollout.
- [Image adapter quality audit](image-lora-quality-2026-10-27.md) identifies the exact bundled LoRA, its author's sampling recipe, controlled neutral Turbo/standard comparisons, co-resident vision memory and confirmed test-rental cleanup.
- [Vision and larger-image capacity](vision-image-capacity-2026-10-27.md) records ten one-megapixel vision inputs, four concurrent vision requests, image generation/editing up to 1536² pixels with both engines resident, observed VRAM and the encrypted application integration.
- [Local Axiom integration](local-axiom.md) documents the restored backend/native pool,
  isolated HTTPS profile, local Desktop credentials and the local test-account helper.
- [Staging qualification](staging.md) documents the pool admission requirements
  and the local acceptance harness.
- [Pricing and metering](pricing-and-metering.md) documents configurable versioned
  rates, native charge ceilings, authenticated usage, credit holds and receipt recovery.
- [H100 versus RTX PRO 6000 benchmark](gpu-benchmark-2026-10-22.md) records co-resident image/text timings, eager and CUDA graph results, reproducible workloads, and confirmed destruction of both rentals.

Some retained QA records predate the retirement of the Chutes provider, whose
source, deployment files and runbooks were removed. They remain historical
records and do not describe a supported deployment.

- [System architecture](architecture.md) defines the components, trust boundaries, routing, worker deployment, and implementation sequence.
- [Encrypted pool protocol](protocol.md) defines authorization, worker selection, request and response binding, streaming, cancellation, and retry rules.
- [Security validation](security-validation.md) defines the threat model, isolation tests, hardware qualification, and release gates.
- [Existing source review](source-review.md) records the pre-implementation Desktop and gateway baseline. Its source snapshot is historical.

- [Native Astrea AI attestation verifier](native-direct-verifier.md)
