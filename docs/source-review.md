# Existing E2EE and gateway source review

This is the pre-implementation baseline. The [implementation guide](implementation.md) records the completed integrations, including the platform backend under `backend/`. The selected hashes intentionally describe the original reviewed bytes.

Reviewed October 22, 2026. Local sibling source directories are `axiom-desktop`, `axiom-web-gateway`, and `axiom-platform`. Desktop and gateway are filesystem source snapshots without local Git metadata. [Selected source hashes](source-snapshot.json) identify the reviewed bytes; they do not assert a current branch or release revision.

Repository/path references below identify files in that historical snapshot.
They are plain source coordinates, not links that require neighboring checkouts.
The corresponding paths may have moved or been retired since the review; use
the current repository guides for supported source and dependency inputs.

## Desktop reuse

| Source | Observed behavior | Pool implication |
| --- | --- | --- |
| Provider traits and registry (`axiom-desktop/crates/axiom-secure-client/src/provider.rs`) | Sealed `SecureProvider` / `VerifiedSession` contracts require establishment and verified sessions | Register an explicit pool protocol/profile; a catalog entry cannot add unsupported cryptography |
| Security policy (`axiom-desktop/crates/axiom-secure-client/src/security.rs`) | Local trust policy and security evidence are part of client acceptance | Keep worker verification in the native client and equivalent browser verifier |
| Verified material and leases (`axiom-desktop/crates/axiom-secure-client/src/lease.rs`) | Cache lookup uses model ID plus full model/policy equality and expiry; relay lease key must match locally verified key | Extend pool cache identity to worker boot/key/model/policy; never treat a backend verification flag as sufficient |
| Tinfoil adapter (`axiom-desktop/crates/axiom-secure-client/src/providers/tinfoil/mod.rs`) | Locally establishes attested router keys; adds a private `user_cache_secret` inside encrypted requests; invalidates failed exchanges without automatic inference replay | Reuse fresh request contexts and completion semantics, with a new direct-worker identity contract |
| Tinfoil protocol (`axiom-desktop/docs/protocols/tinfoil-ehbp-v1.md`) | X25519/HKDF-SHA256/AES-256-GCM EHBP; authenticated response context, stream identity, terminal and accounting checks | Good cryptographic transport foundation; current verification is of Tinfoil's router, with transitive worker verification |
| NEAR worker protocol (`axiom-desktop/docs/protocols/near-v3.md`) | Account-owned worker session, accepted model/key/expiry, no ambiguous inference replay, response signature over exact transcripts | Reuse the specific-worker/session and failure model; do not copy provider-specific receipt/encryption formats into EHBP |

The inspected production provider registry implements NEAR and Tinfoil. It does not already supply our own pool provider or a Chutes verifier. Native NEAR's explicit, temporary OutOfDate consent is a narrowly scoped exception; the hosted pool must use strict accepted vendor status.

The Desktop Tinfoil dependencies are pinned in the client Cargo manifest (`axiom-desktop/crates/axiom-secure-client/Cargo.toml`):

- `tinfoil` version 0.2.0, revision `91e8aef8fbc34129b68de8667ece5bd9ef7b7110`.
- `tinfoil-ehbp` version 0.3.1, revision `93cc1fa1ad61e19f9a34fb23cb5b5d5635d3edb0`.

These are observed pins, not a claim that those revisions remain the right production security baseline. Reconcile advisories and tested updates during implementation.

## Gateway reuse

| Source | Observed behavior | Pool implication |
| --- | --- | --- |
| Gateway architecture (`axiom-web-gateway/docs/architecture.md`) | CPU-only Tinfoil Container; browser EHBP terminates in gateway memory before provider E2EE begins | Add an opaque inner worker exchange to remove the router from the pool's message-plaintext boundary |
| Gateway protocol (`axiom-web-gateway/docs/protocol.md`) | Fresh nonce-bound v3 evidence, provenance, endorsed boot keys, short admission epochs and browser proof keys | Reuse the attested outer channel and public verifier packaging |
| Rust transport (`axiom-web-gateway/crates/axiom-web-gateway/src/transport.rs`) | Loads endorsed X25519 boot key; one bounded HPKE request frame; upstream exporter and response nonce derivation; sequence-bound AES-GCM frames | Reuse cryptographic composition; specify new application context and limits separately |
| Authorization (`axiom-web-gateway/crates/axiom-gateway-protocol/src/authorization.rs`) | Strict P-256/JWK/ES256 checks; proof binds URI, token hash, accepted gateway key and exact payload digest | Apply equivalent worker proof checks against the attempt grant and selected worker key |
| Gateway service (`axiom-web-gateway/crates/axiom-web-gateway/src/service.rs`) | Account/session state, bounded replay cache, active map keyed by `(account, request_id)`, per-task owner value, account-scoped cancel, response backpressure | Preserve local controls and add durable cross-instance reservation/attempt ownership |
| Completion bridge (`axiom-web-gateway/crates/axiom-web-gateway/src/service.rs`) | `bridge` requires both successful provider return and `ProviderEvent::ResponseVerified` | Pool outer completion cannot replace client verification of the inner worker stream |
| Browser transport (`axiom-web-gateway/sdk/src/transport.ts`) | Uses upstream EHBP contexts; remaps headers so the shim forwards application ciphertext; forbids outer account credentials | Keep outer credentials constrained; carry independently encrypted worker data |
| Browser frame parser (`axiom-web-gateway/sdk/src/frames.ts`) | Checks request/sequence, bounds, terminal transcript and EOF; output stays provisional until completion | Reuse the discipline with the full worker binding and image-specific framing |
| Frame regression fixtures (`axiom-web-gateway/sdk/test/frames.test.ts`) | Cover wrong request, digest substitution, reordering, truncation, suffix, oversized frames and reader failure after terminal | Extend with two-user wrong-context crypto tests and direct-worker bindings |
| Deployment config (`axiom-web-gateway/tinfoil-config.yml`) and Dockerfile (`axiom-web-gateway/Dockerfile`) | CPU gateway image, granted boot keys, restrictive deployment configuration | Keep routing on this profile; build and qualify a distinct GPU worker image |

Existing account scoping and request-context handling are useful defenses. This review does not identify a demonstrated cross-user disclosure in them. The direct-worker layer narrows the consequences of future router mistakes and keeps its security boundary clear.

The gateway pins `axiom-inference`, `axiom-openai-compat`, and `axiom-secure-client` to Desktop revision `2b9a77bdb828afed5d8f3f522ff6f5df57e01462` in Cargo.toml (`axiom-web-gateway/Cargo.toml`). The neighboring Desktop snapshot is not proven to equal that revision. Shared protocol fixes require a coordinated dependency update and interoperation tests.

## Platform integration

Platform instructions (`axiom-platform/AGENTS.md`) assign hosted authentication, billing, storage and web surfaces to that repository and require provider E2EE. The gateway SDK expects `/api/v1/web-gateway/grants`, and its protocol documentation links `docs/api/web-gateway.md` in the platform repository.

That document and the grant/admission route implementations were not found in the inspected local platform snapshot. Treat their deployed availability as unverified. Before implementation, reconcile the actual API owner/version and test account binding, CSRF, proof-key binding, grant exchange, gateway admission, reservation ownership and settlement. The architecture does not assume those routes can already issue pool grants.

## Existing model trial artifacts

The original LLM trial used `munekazu/Huihui-Qwen3.8-27B-abliterated-FP8` at revision `badcb1961b646b3bdf1fc9ebdd9727826a55a48f`, vLLM 0.32.0, FP8 cache and a 65,536-token configured context. Its measured loaded weights were 27.94 GiB. The Vast trial was destroyed on October 19, 2026; its rental scripts and obsolete runbook have been removed.

The [image manifest](../image/config/models.json) pins the diffusion model, uncensored encoder, vision projection and VAE with per-file SHA-256 hashes. Its image runtime is `stable-diffusion.cpp` revision `68285df319457e2d79310b48513e4ba1bf8ebe9a`. The configured CUDA architecture `86` is a trial build target and must be rebuilt for the chosen confidential GPU.

These are candidate workload inputs, not qualified confidential service images. The LLM still needs a complete content-addressed file manifest, and both engines need the private interfaces, bounded scheduler, logging/cache changes and workload measurement described in the architecture.

## Primary external references

External references were checked October 22, 2026. Provider documentation and mutable repository branches must be pinned to tested releases during implementation.

- [HPKE RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html): modes, secret exporter, message encoding and security properties.
- [DPoP RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html): proof-key binding, request method/URI, token hash and replay detection.
- [Tinfoil EHBP](https://docs.tinfoil.sh/resources/ehbp) and [implementation](https://github.com/tinfoilsh/encrypted-http-body-protocol): encrypted request and response body transport.
- [Tinfoil Containers](https://docs.tinfoil.sh/containers/overview): confidential application deployment; actual GPU profile requires independent qualification.
- [dstack](https://github.com/Dstack-TEE/dstack): confidential VM application deployment, agent and GPU integration.
- [Chutes evidence specification](https://github.com/chutesai/chutes-api/blob/main/docs/tee-verification.md): instance-bound evidence and its distinct ML-KEM-768 E2EE contract.
- [vLLM security](https://docs.vllm.ai/en/v0.29.0/usage/security/): tenant cache separation, prefix timing leakage and multimodal cache identity risks.
- [NVIDIA reference trust model](https://docs.nvidia.com/enterprise-reference-architectures/deploying-proprietary-models-confidential-compute-self-hosted-vms/latest/trust-and-threat-model.html): responsibilities for approved workloads, evidence, keys and data paths.
