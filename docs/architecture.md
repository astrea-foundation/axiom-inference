# Axiom confidential inference pool

Status: target architecture with the text/image preview implemented on October 22, 2026. See the [implementation and runbook](implementation.md) for current capabilities and production qualification limits; the phases below retain the broader target design.

## Architecture decision

Reuse the attested `axiom-web-gateway` application for authentication, admission, worker discovery, routing, cancellation, and ciphertext transport. Add an encrypted pool route where the client encrypts the entire inference request directly to a verified GPU worker. The gateway must never decrypt the prompt, model output, reasoning, tool arguments, image inputs, or generated images on this route.

Each GPU machine runs an attested worker frontend, a bounded scheduler, and private LLM and image engines inside the same confidential VM. Multiple workers form a pool. Start with round robin among healthy workers that have the requested model and enough reserved capacity. Reserve and verify a particular worker **before** encrypting to its boot key.

Use the existing EHBP cryptographic implementation and Desktop's verified-provider architecture. Add application framing and authorization for the pool instead of inventing another cipher. The pool's client-to-worker protection remains intact even if a gateway sends one user's encrypted response to another connection.

This protection has a necessary limit: if trusted worker software takes user B's plaintext and encrypts it using user A's response context, A can decrypt it. Preventing that requires correct worker ownership, engine integration, cache isolation, and adversarial tests. A shared inference process remains part of the trusted computing base; customers requiring stronger separation need dedicated worker VMs.

## Components and trust boundaries

```mermaid
flowchart TB
    Client[Desktop or browser client]
    Platform[Platform authentication, grants, quotas and billing]
    Gateway[Attested web gateway and pool router]
    Registry[Worker registry and transactional admission ledger]
    Store[Optional encrypted artifact storage]
    subgraph WorkerA[Confidential GPU VM A]
        FrontA[Attested worker frontend and scheduler]
        LLMA[Private vLLM engine]
        ImageA[Private image engine]
        FrontA --> LLMA
        FrontA --> ImageA
    end
    subgraph WorkerB[Confidential GPU VM B]
        FrontB[Attested worker frontend and scheduler]
        LLMB[Private vLLM engine]
        ImageB[Private image engine]
        FrontB --> LLMB
        FrontB --> ImageB
    end
    Client <-->|Account authentication and public metadata| Platform
    Client <-->|Outer EHBP containing sealed worker messages| Gateway
    Gateway <-->|Unmodified inner ciphertext| FrontA
    Gateway <-->|Unmodified inner ciphertext| FrontB
    Gateway <--> Registry
    Platform <--> Registry
    FrontA <-->|Signed admission and usage metadata| Platform
    FrontB <-->|Signed admission and usage metadata| Platform
    FrontA <-->|Encrypted artifacts only| Store
```

The inner cryptographic endpoints are the client and selected worker frontend. TLS still protects transport and routing credentials. The outer gateway EHBP session preserves the existing gateway's attestation and authorization rules while carrying an opaque inner exchange. The gateway sees routing and account metadata after opening the outer envelope, but it has no inner decryption key.

| Component | May hold inference plaintext? | Responsibility |
| --- | --- | --- |
| Desktop / browser | Yes | Construct messages, verify evidence, encrypt requests, authenticate and decrypt responses, keep local history |
| Platform API | No | Login, account ownership, client proof-key binding, grants, holds, quotas, billing |
| Attested gateway | No, on the new pool route | Verify outer session, reserve a worker, relay inner ciphertext, enforce transport limits |
| Registry / admission ledger | No | Boot identities, verified deployment metadata, reservation ownership, attempt states and fencing |
| Worker frontend, engines and protected GPU | Yes, for active jobs | Verify grants and client proofs, execute bounded work, bind outputs, encrypt responses |
| Host operator, edge, ordinary observability and object storage | No | Availability, ciphertext transport, bounded operational metadata |

The website delivering browser JavaScript is a separate trusted component. A malicious web bundle can read input before encryption. Package the verifier and SDK with the application, enforce a strict content security policy, avoid third-party scripts on inference surfaces, and use independently distributed native clients for a stronger client-code boundary.

The client also keeps an immutable local run context tied to the initiating account, conversation and attempt. Decrypted events never use a mutable current-account/current-conversation variable to choose their destination. Logout or account switching revokes the old UI handlers, cancels work and discards private contexts; a delayed callback cannot write into the next account's history.

## Reuse from the existing repositories

The [source review](source-review.md) traces these behaviors to local files:

- Desktop registers explicit provider contracts, verifies recipient keys from fresh TEE evidence, creates fresh encryption contexts, and authenticates completion before treating output as verified.
- The Tinfoil adapter already uses X25519 / HKDF-SHA256 / AES-256-GCM EHBP with response keys derived from the originating request's secret exporter. Its model router is verified transitively; it does not currently establish our own worker identities.
- NEAR's direct worker sessions demonstrate the useful pattern of pinning a specific accepted worker and refusing ambiguous inference replay. Its receipt and field-encryption formats are provider-specific and remain separate.
- The gateway already has nonce-bound attestation, source provenance, P-256 proof of possession, account-scoped cancellation, request ownership, backpressure, and authenticated terminal framing.

The current gateway decrypts inference before invoking a separately encrypted provider request. Keep that behavior for its existing registered provider routes. Implement the pool as a distinct, explicitly negotiated protocol that carries already encrypted worker messages. Its outer terminal means transport completion; only the inner worker protocol can establish inference success.

The gateway's current container is CPU-only. Reuse its application and deployment patterns for routing; build a separate CUDA-capable confidential worker image for the GPU machines. Gateway policy currently grants small request/response sizes suitable for chat. Image support needs a new bounded streaming transport contract, not an unbounded increase of the legacy parser's limits.

## Control plane and worker registration

The platform owns grants, quotas, and the durable admission ledger. The gateway owns selection and forwarding. Neither source of routing metadata is a cryptographic authority for worker trust: the client independently verifies the chosen worker's evidence.

At worker startup:

1. Boot a supported confidential VM with protected CPU memory, a confidential GPU assignment, and the provider's required protected CPU-to-GPU connection. Validate the exact deployment profile.
2. Load the immutable worker image and measured configuration. Verify content digests of every model component before the worker becomes eligible.
3. Generate separate X25519 request and Ed25519 identity/accounting keys inside the protected workload, using the provider's endorsed boot-key mechanism where available. Generate a random boot ID. Do not restore request keys from shared storage or use a fleet-wide private key.
4. Collect CPU, GPU, workload, and key-binding evidence through the measured attestation agent. A caller-controlled public-key hash in an arbitrary quote is insufficient: the measured agent must create or endorse the actual in-enclave key and protected workload.
5. Prove possession of the identity key and register with the controller. The controller verifies evidence and issues a short admission lease containing the worker ID, boot ID, accepted keys, model manifest, deployment identity, and capacity class.
6. Start the inference listener only after verification and admission. Advertise ready only after engine initialization and scheduler limits succeed.

The registry holds immutable boot records and signed model/capacity metadata. Heartbeats update availability; they cannot extend attestation validity. An IP address, model alias, healthy HTTP response, or provider `verified: true` field cannot establish identity.

Workers may serve different models or workload classes. A public model alias resolves to a versioned manifest digest before authorization. The signed manifest covers weights, tokenizer, chat template, reasoning defaults, quantization, encoder, vision projection, VAE, permitted adapters, engine binaries, and security-relevant configuration. A measured loader enforces those digests. Download URLs and mutable image tags alone do not establish what runs.

The platform control API needs distinct capabilities: account-authenticated attempt-grant issuance; attested-worker registration and renewal; worker-only claim/start/final-state updates; and signed usage submission. Implement claim as one transaction over reservation, account quota and attempt uniqueness. A gateway can request reservations but cannot submit a worker completion or mint client proof. Authenticate internal calls with attested identity possession and short-lived scoped transport credentials; network location alone is insufficient.

## Routing and reservations

Use round robin within an eligible set filtered by:

- Fresh admission and accepted policy; not draining or quarantined.
- Exact model manifest and registered protocol/attestation profile.
- Required operation: chat, image generation, or supported image input.
- Context and output limits, image resolution/steps, available queue slots, and reserved GPU/RAM budget.

The routing sequence is:

1. The authenticated client requests a reservation using public workload limits and a fresh attestation challenge.
2. The gateway selects an eligible worker and obtains a short capacity reservation. Return a signed routing ticket and the worker's raw, challenge-bound evidence.
3. The client verifies evidence, accepted keys, model identity, and policy locally.
4. The platform issues a single-attempt authorization grant bound to that reservation, account session, client proof key, worker boot/key, exact model, and maximum work.
5. The client signs and encrypts its complete request to that worker. The gateway forwards the sealed bytes to the ticket's endpoint.
6. The worker independently verifies the grant and client proof, atomically claims the reservation, and starts work. It returns only ciphertext to the originating exchange.

A ciphertext prepared for worker A cannot be round-robined to worker B. If A becomes unavailable before dispatch is definitively recorded, obtain a new reservation and verify/re-encrypt to B. After an ambiguous dispatch, query bounded authenticated status; never silently regenerate the same inference elsewhere.

Keep routing tickets separate from authorization grants. A ticket describes where bytes go. The worker grant describes who may spend resources and which key must prove ownership. A gateway service credential cannot impersonate arbitrary users at the worker.

Round robin spreads requests but sacrifices local prefix-cache reuse. Later, optional opaque session affinity can prefer a still-eligible worker. Affinity is a performance hint and must never bypass freshness, quotas, or reservation checks. Requests always include the complete required history, so a cold worker can execute them safely.

## Multiple gateways and durable attempt ownership

Use a transactional database for reservations and attempt admission. PostgreSQL with unique constraints and row-level compare-and-set transitions is a straightforward starting point. Redis can accelerate lookups and rate limits; it must not be the only record preventing double dispatch or cross-account cancellation.

Key logical operations by `(account_handle, logical_request_id)`. Key attempts by that pair plus `attempt_id`. Each reservation names exactly one boot and carries a monotonically increasing fencing value allocated by the controller. Random external IDs use at least 128 bits of cryptographic randomness; randomness supplements authorization and does not replace it.

The worker claims an attempt exactly once, using its attested service identity. Record the claim before submitting to an engine. A network or database failure after a claim is ambiguous; it does not authorize a new GPU execution. Only authenticated confirmation that a claimed job was never submitted, together with revocation acknowledged by the original worker, can make it safely retryable. An expired lease alone cannot prove an isolated worker stopped executing.

All status, cancellation, artifact retrieval, and accounting operations check the same account, client/session ownership, worker boot, attempt, and fencing value. An old task cannot cancel, settle, or remove a replacement attempt's state. Keep a separate winner/settlement constraint so multiple attempted recoveries cannot create multiple charges for one authorized logical operation. This is admission and settlement deduplication, not a promise of exactly-once physical computation during arbitrary failures.

For the first release, keep a gateway session pinned to its owning gateway. If that gateway dies, require a new outer session and allow authenticated status/cancellation of the recorded attempt; do not resume an old response on a fresh cryptographic context. A new gateway has no authority to recover old request keys. Ciphertext replay/resumption can be a separately specified feature later.

## The worker on each machine

Deploy one confidential VM as the isolation unit, with a small supervisor and three logical services:

| Service | Public access | Function |
| --- | --- | --- |
| Rust worker frontend | Encrypted pool API only | Attestation endpoint, grant/proof verification, response encryption, accounting and cancellation |
| LLM engine | None; private socket/network | Pinned vLLM, pinned FP8 model, bounded context/output, worker-assigned job IDs |
| Image engine | None; private socket/network | Pinned image runtime and all image components; one image job initially |

Separate containers inside one confidential VM are preferable for engine filesystem and process isolation where the host supports them. A single supervised container can implement the same logical split. All three services must remain within the attested confidentiality boundary; an attested frontend forwarding plaintext to an ordinary GPU server fails the design.

Bind engines to isolated loopback/network namespaces or Unix sockets with restrictive permissions. Do not publish vLLM, `sd-server`, Open WebUI, metrics containing payloads, or filesystem output directories. Disable production SSH, notebooks, arbitrary code execution, dynamic plugin installation, and externally supplied model/adapter paths. Do not run generated code on inference workers; tool execution remains client-owned.

Model loading must not execute unpinned repository code or install dependencies at request time. Any required custom model implementation belongs in the reviewed, measured image, with its dependencies and kernels pinned. Load verified weight formats and components read-only.

Every accepted request creates an immutable `RunContext` containing the verified principal, client proof-key thumbprint, account/session scope, request/attempt/reservation IDs, fencing value, worker boot, model manifest, exact input digest, limits, deadline, cancellation handle, response crypto context, and response sink. The context owns a new internal engine job ID; it is never selected by an untrusted client ID alone.

Each engine submission owns its response stream. Validate engine response identity, operation, model, limits, and terminal state before translating events. The engine adapter can only emit through that submission's `RunContext`. Never look up a destination by a global `request_id`, mutable current-user variable, last-result slot, or caller-supplied output filename. Cryptography cannot verify that an engine computed the correct semantic result; engine correctness and these ownership rules remain trusted.

Image jobs use a private per-attempt directory or private file descriptors. Generated bytes go directly to the owning encrypted response. Remove any existing global image gallery, static output route, and default reusable output filenames. Delete scratch state after success, failure, timeout, and cancellation. No plaintext image survives in an ordinary object store or shared host volume.

## GPU, context, and cache scheduling

Start with one image generation at a time and a bounded number of LLM jobs determined by measurement. Reserve resources for both engines before admitting simultaneous work. A worker needs separate limits for active sequences, total live tokens, queued requests, input bytes, image pixels/steps, CPU RAM, and output bytes. User count alone is not a capacity measure.

The initial workload candidates are `munekazu/Huihui-Qwen3.8-27B-abliterated-FP8` for coding and the Qwen Image 2.1 Turbo Q8 stack with the uncensored encoder in [the existing image manifest](../image/config/models.json). Promote their exact content digests into release manifests; do not authorize a mutable model alias by itself.

The previous LLM trial measured 27.94 GiB of loaded weights. The image manifest contains about 16.89 GiB of weight files. These figures do not include KV state, CUDA graphs, activations, image workspaces, or all runtime allocations, and do not establish a safe shared-worker VRAM size. Qualify the actual confidential GPU, runtime, context limits, and simultaneous workload before advertising a capacity class.

Do not carry the trial's vLLM 90% GPU-memory allocation into a shared worker. Use an explicit, measured cache allocation and leave memory for the image engine and worst-case execution peaks. Admission uses the model's actual cache architecture and measured runtime consumption; conventional fixed bytes-per-token arithmetic may be wrong for hybrid models. Large requested contexts consume reservation budget even when few users are online. Validate FP8 quality at the advertised long contexts as well as memory fit.

Use these initial cache rules:

- Disable cross-request prefix caching for the first correctness/isolation qualification. Enable it only after the pinned engine passes namespace tests.
- Derive any engine `cache_salt` inside the worker from a boot-secret HMAC over the authenticated account, client proof-key thumbprint, model manifest and cache epoch. Override caller-provided cache identities. Separate browser/device proof keys therefore get separate namespaces.
- Use cryptographic cache hashing. Disable multimodal processor and encoder caches unless their complete keys are tenant-isolated; prefix salting alone does not establish isolation for every separate cache.
- Never accept client-selected multimodal UUIDs as globally unique cache identities. Generate internal identities under the verified context, or use actual content plus the tenant namespace in an implementation whose caches enforce it.
- Keep plaintext KV state in protected GPU or private confidential-VM RAM. CPU offload is optional after qualification; it trades GPU capacity for transfer latency. Disable remote KV connectors, cross-worker KV sharing, and plaintext disk spill initially.
- Do not cache plaintext completed responses across accounts. Model weights may be shared read-only; per-user inference state may not.

vLLM's official [security guidance](https://docs.vllm.ai/en/v0.29.0/usage/security/) documents prefix-cache timing leakage, optional `cache_salt`, and multimodal identity collisions. These controls must be checked against the exact deployed revision. CPU offload remains inside the confidential boundary only when the destination is protected VM memory; ordinary host RAM is outside it.

## Attestation and deployment providers

Define a common verified-worker record, with a separate verifier adapter for each supported evidence profile. The record includes CPU/GPU evidence identities, workload/configuration measurement, endorsed application keys, boot ID, model manifest, policy version, and hard expiry. Unsupported profiles fail closed.

For Tinfoil Containers, reuse the gateway's native/browser verifier packaging, nonce checks, endorsed boot keys, build provenance, and source-to-image manifest pattern. The existing CPU gateway verifier does not by itself qualify a GPU worker. Confirm that the selected GPU deployment's evidence and measured workload cover the frontend, engines, driver boundary, and protected GPU path. See [Tinfoil Containers](https://docs.tinfoil.sh/containers/overview).

Phala/dstack supports application deployment using Compose and an in-VM agent. A Phala adapter must independently validate its CPU/GPU evidence, measured deployment, and application-key custody. A socket that signs arbitrary report data is not enough on its own. See the [official dstack repository](https://github.com/Dstack-TEE/dstack).

The direct Astrea AI deployment runs the same Rust worker, vLLM and Comfy engines
in a locally built, measured SEV-SNP guest with an NVIDIA confidential GPU. Its
`axiom-snp-nvidia-v1` profile binds fresh AMD and NVIDIA evidence, the approved
boot, model inventory, worker keys and TLS identity, and each client verifies it
independently before encrypting a request. See the
[direct deployment runbook](direct-verda.md).

Select the first provider by successful evidence and key-custody qualification, then compare cost and performance. Do not translate one provider's `TEE` label into another verifier's acceptance. [NVIDIA's reference trust model](https://docs.nvidia.com/enterprise-reference-architectures/deploying-proprietary-models-confidential-compute-self-hosted-vms/latest/trust-and-threat-model.html) also makes workload approval, software measurement, key release, and network policy separate responsibilities.

Trust releases through the existing authenticated publisher/workflow and signed policy, with minimum generations, expiry, and rollback protection. Publish exact source, dependency locks, container digest, model manifest and attestation measurements for inspection. Do not add a per-commit manual approval workflow. A compromised accepted publisher or malicious accepted workload remains a trust failure; attestation proves identity, not software correctness.

## Lifetimes, operations, and failure handling

Initial policy targets are a 30-second unclaimed reservation, a grant valid for at most 120 seconds before first use, a 240-second admission/evidence epoch with refresh around 120 seconds, and a 600-second maximum execution deadline. These are starting configuration limits, not provider guarantees or universal image-generation performance targets.

A short authorization grant permits starting one bounded run; its expiry does not repeatedly authorize new work. Long-running streams must refresh accepted worker evidence and admission before the current epoch expires, retaining the same boot/key/model identity. The client performs fresh verification through a separate control exchange. Any failed refresh, policy revocation, key change, or expired hard deadline stops acceptance and cancels work. Shared hosted services require strict current vendor status; do not inherit Desktop's exceptional per-runtime NEAR OutOfDate consent.

Fresh request HPKE contexts prevent cross-request key reuse but do not provide forward secrecy against later compromise of the recipient's static boot key. Bound boot-key lifetime operationally, destroy keys on retirement, and never retain them for recovery. A later key-epoch design can add short-lived recipient keys endorsed by the measured boot identity and delete retired epochs; it needs its own custody, active-job and attestation tests before being advertised.

Deploy read-only filesystems, non-root services, private temporary storage, disabled core dumps and plaintext request logs, and minimal environment/secret exposure. Allow only fixed control-plane, attestation, and required artifact-download destinations. Never fetch a user URL or execute user-supplied templates, callbacks, or shell commands. An inference model accepting varied content does not grant the request arbitrary server execution privileges.

Apply connection/body limits and rate limits before expensive decryption or evidence collection, then enforce account quotas after proof validation. Bound pending decryptions, attestation calls, queues and backpressure globally and per worker. Return stable bounded error codes without echoing prompts or internal engine exceptions.

Record aggregate latency, queue time, token/pixel usage, failure codes, model/deployment digests, and opaque run IDs. Avoid plaintext prompts, tool results, image metadata, raw grants, private keys, body capture, and crash uploads. Restrict even metadata retention and access. Scrubbing application buffers is useful hygiene; it is not a claim of provable erasure of all GPU allocator state.

Drain a worker by rejecting new reservations, completing or cancelling owned work, expiring its admission, deleting volatile keys and scratch data, and destroying the VM. Do not reuse a boot identity after restart, clone, snapshot, or migration. A provider outage or unverifiable quote returns a bounded failure; it never selects plaintext transport.

## Repository ownership and implementation sequence

| Repository | Changes |
| --- | --- |
| `axiom-inference` | Worker frontend, admission client, scheduler, private engine adapters, model manifests, provider deployment profiles, pool wire types and adversarial integration fixtures |
| `axiom-web-gateway` | Ciphertext pool routes, reservation selection, worker registry client, streaming relay, browser pool SDK/verifier integration, measured gateway configuration |
| `axiom-desktop` | Explicit pool provider contract, local worker verification, request encryption, authenticated result parsing, worker-aware verified-material cache |
| `axiom-platform` | Authenticated reservation/grant API, proof-key binding, worker admission, durable attempt ownership, quotas, settlement, hosted UI integration |

Shared client/provider security remains in Desktop's existing libraries; avoid copying it into the gateway. Publish or pin shared pool wire types so every repository builds from declared remote dependencies, without importing a neighboring checkout. Coordinate protocol and dependency revisions; the inspected gateway currently pins Desktop revision `2b9a77bdb828afed5d8f3f522ff6f5df57e01462`.

Suggested implementation layout in this repository:

```text
crates/axiom-pool-protocol/   Typed envelopes, bindings, receipts and shared vectors
crates/axiom-worker/          Frontend, authorization, admission, scheduler and engine adapters
models/                      Content-addressed LLM and image release manifests
deploy/tinfoil/              Measured confidential GPU deployment profile
deploy/phala/                Provider adapter/profile after qualification
deploy/direct/               Measured SEV-SNP/NVIDIA guest build and boot profile
tests/adversarial/           Two-account, two-worker, hostile-relay and failure fixtures
```

The retired Vast trial launchers have been removed. The retained
`image/config/models.json` is a pinned model input; `image/qwen-smoke/` is a
separate local 4090 test harness. Promote reviewed configuration into worker
manifests and deployment profiles for confidential service operation.

Implement in this order:

1. **Contract and isolation harness.** Freeze the [wire rules](protocol.md), implement cross-language vectors and two-user hostile-relay fixtures, and establish transactional attempt ownership. Use explicitly test-only attestation fixtures.
2. **One real confidential worker, chat only.** Qualify boot-key custody, CPU/GPU evidence and model loading; add the native pool provider and encrypted gateway relay. Keep caching and automatic retry disabled.
3. **Browser and multiple workers.** Package the local verifier, bind grants to browser proof keys, test two gateways/two workers, add round robin, cancellation, expiry, draining and failure injection.
4. **Image operations and resource scheduling.** Replace the trial WebUI path with private engine integration, image framing and per-attempt scratch isolation. Qualify mixed workload memory and latency before enabling simultaneous jobs.
5. **Performance features.** Add tenant-scoped cache reuse, optional worker affinity, and protected-RAM offload individually, each with isolation and load evidence.

The [security validation plan](security-validation.md) defines the acceptance gates. The grant/admission routes referenced by the gateway were not found in the inspected platform snapshot; reconcile the actual backend contract before claiming this integration is available. No worker, deployment, or new cryptographic protocol is implemented by these design documents.
