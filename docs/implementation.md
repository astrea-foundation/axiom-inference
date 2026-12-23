# Confidential inference implementation and operation

The implemented preview routes encrypted text, inline-image understanding and image-generation
requests to a pool of GPU workers. A real H100 80 GB test completed concurrent
coding requests for two accounts and a 1024×1024 image generation. It used
explicit test keys and synthetic data. Production admission requires a signed
release and independently verified confidential CPU and GPU evidence.

The [Direct Verda runbook](direct-verda.md) describes the standalone measured
worker and its native Desktop connection. The
companion integration described below is an implementation snapshot that was
subsequently archived; it has not been restored into the current companion
checkouts. These are not claims that the hosted service is currently deployed.

## Components

| Component | Owning repository | Implemented behavior |
| --- | --- | --- |
| Wire contract and native pool client | `axiom-inference/crates/axiom-pool-{protocol,client}` | HPKE through upstream EHBP, P-256 client possession, strict JSON, authenticated streaming, worker verification and signed receipts |
| GPU worker | `axiom-inference/crates/axiom-worker` | Boot admission, model inventory checks, immutable request ownership, bounded scheduling, private vLLM and stable-diffusion.cpp adapters |
| Durable controller | `axiom-platform/backend/src/axiom_api/pool` | Real account authentication, round robin, reservations, grants, database claims, cancellation, usage settlement and gateway delegation |
| Gateway | `axiom-web-gateway/crates/axiom-web-gateway/src/service/pool.rs` | Authenticated outer encryption and opaque forwarding of the inner worker request and response |
| Browser | `axiom-web-gateway/sdk/src/pool.ts` | `GatewayClient.pool(options).run(...)`, independent Go/WASM worker verification and inner EHBP decryption |
| Native applications | `axiom-desktop/crates/axiom-secure-client/src/providers/pool.rs` | Optional installed `axiom-pool` provider, locally configured model discovery and verified provider events |
| CPU and GPU verifier | `axiom-web-gateway/verifier/gateway/pool.go` | Official pinned Tinfoil CPU/provenance verification plus NVIDIA appraisal and the publisher's signed model/build policy |

Shared new Rust crates are distributed as checked source snapshots under each
consumer's `vendor/`. `AXIOM_SOURCE.json` records their hashes. Refresh with
`python3 scripts/vendor_clients.py --desktop /path/to/axiom-desktop --gateway /path/to/axiom-web-gateway` in this repository; edited vendor files
cause the refresh to fail. Builds do not require a neighboring checkout. The
existing gateway's pinned Desktop dependencies remain pinned to their remote
source.

## Request ownership

The controller authenticates the real account before reserving a worker.
Native account sessions, inference-scoped API keys, and browser delegations
retain separate authority. A browser delegation binds its P-256 public key,
parent account session and gateway admission. It cannot create another
delegation chain. Logout invalidates subsequent delegated operations.

Account metadata admission distinguishes an exhausted shared trial budget from
an empty purchased balance. HTTP 503 with `detail.code: trial_capacity` becomes
the client's typed `TrialCapacity` error with only its public retry timestamp;
upstream diagnostic text is discarded. Authentication rejection and worker
backpressure keep their own error types. These admission errors do not relax
attestation or authorize replay of dispatched inference.

Each request reserves a worker, boot, model manifest, attempt, fencing value,
client-key thumbprint, limits and deadline before encryption. The ticket lasts
120 seconds; issuance never extends it. Grants expire within 120 seconds. The
client verifies fresh worker evidence and then seals the grant, possession
proof and complete inference input directly to the accepted worker key.

The PostgreSQL claim transaction consumes the attempt and proof nonce before
generation. Two gateways racing the same request can produce only one claim.
After any dispatch, the same account's logical request ID cannot silently start
again. Status and cancellation require the originating account. Identical IDs
in separate accounts remain separate. Reconnects and HTTP failures never cause
automatic inference replay.

The worker generates its own private engine ID, retains the response context
with that run and checks vLLM's request header, completion ID, model and usage.
Image jobs use a validated local job ID and closed polling path. Engines never
select a client destination. Before claiming, a bounded tokenizer preflight
rejects an excessive context without poisoning the shared worker.

Expired grants leave the bounded in-memory replay cache only after their
authorization is invalid; the durable claim ledger still prevents redispatch.
Image engine IDs remain unique for a boot, with a 65,536-job safety cap. Replace
the worker VM before reaching that cap.

Every response frame authenticates the exact originating binding, encrypted
request digest, sequence and response context. The terminal authenticates the
transcript, frame count, usage, signed worker receipt and preceding ciphertext
commitment. Both terminal and EOF are required. Text/reasoning callbacks are
provisional. Image output uses a bounded manifest, ordered chunks, digest and
actual PNG dimensions. Worker heartbeats support evidence refresh during a
long generation while keeping the same boot and key pinned.

## Current preview limits

The measured worker accepts conversation messages using its medium reasoning
template and PNG image generation from 256 to 1024 pixels per side in multiples
of 64, up to eight steps. The Direct native connection also supports image
understanding when both its installed configuration and freshly verified signed
release authorize `vision`. The legacy pool provider continues to expose text
chat; the lower-level native and browser pool clients also support generation
of images.

Inline images are carried inside the encrypted chat payload as bounded static
PNG/JPEG bytes, with explicit dimensions. The worker fully decodes them before
claiming work and enforces the 1024×1024 per-image bound and the exact signed
`input_image_pixels` budget. There is no aggregate image-count or fixed input-pixel
ceiling; model token/context and encrypted request-byte limits still apply.
Desktop and CLI limit uploads to ten per submitted user message, with later
messages allowed to add ten more. Tokenization and generation receive
the same multimodal messages. Authenticated terminal usage must match the
client's originating pixel count. Empty image lists and zero image-input limits
are omitted to preserve the existing text serialization. See the
[Direct vision contract](direct-verda.md#open-astrea-ai-desktop) for installation and
normalization limits.

Tool-capable signed releases accept bounded function definitions and tool-result
history. Calls remain provisional until the response transcript, signed terminal
and EOF verify; the native agent then applies its normal local permissions and
argument checks. The Direct image adapter exposes new square PNG generation up
to 1024×1024 with the measured eight-step runtime and model-selected LoRA.
Reference editing, document uploads, arbitrary sampling controls and structured
responses remain unavailable in this connection.

The only accepted price version is `pool-free-preview-v1` with a zero charge
cap. Receipts settle idempotently in the pool ledger. This path does not debit
the existing paid balance or API-key billing counters. A failed settlement
delivery can leave a completed run pending in the controller; preserve the
signed receipt for reconciliation. Paid pricing, cost approval, debit recovery
and retryable receipt delivery must be completed before charging customers.

The initial worker admission is four concurrent requests, one image job and
65,536 reserved context tokens. The LLM runtime caps each sequence at 32,768
tokens and preallocates 12 GiB of FP8 KV memory. Weight and cache allocation
are explicit; the engine does not consume an automatic percentage of the GPU
for cache. Prefix caching and RAM KV offload are disabled. A boot-secret HMAC
namespace binds future cache use to account, client proof key, model and boot.
RAM offload requires protected CVM RAM and a separate isolation/performance
qualification before enablement.

These are admission limits, not a measured production capacity guarantee.
The smoke test exercises two concurrent short coding requests. Longer context,
larger batches, queue latency and sustained image/chat overlap require load
qualification before increasing the limits.

## Production artifact and admission flow

1. Download the pinned model artifacts into `artifacts/models/llm` and
   `artifacts/models/image`. The tested LLM is
   `munekazu/Huihui-Qwen3.8-27B-abliterated-FP8` at
   `badcb1961b646b3bdf1fc9ebdd9727826a55a48f`; image artifacts and hashes are in
   `image/config/models.json`. The image runtime revision is
   `68285df319457e2d79310b48513e4ba1bf8ebe9a`.
2. Generate the complete model inventory before publication:
   `python3 scripts/model_manifest.py artifacts/models artifacts/models.json`.
   Every file, including hidden files, is covered. Runtime rejects extra files,
   modified contents, unexpected sizes, symlinks and path escapes. Bake models
   into the immutable image or use a measured integrity-protected artifact
   mount. A mutable host volume checked only at startup is insufficient.
3. In the gateway repository, build the Linux `axiom-pool-verify` artifact
   using the committed `verifier/go.mod` and `go.sum`, copy it to this
   repository's `out/`, and record its SHA-256. Build
   `deploy/worker.Dockerfile` with `AXIOM_VERIFIER_SHA256` set to that digest.
   The normal worker image excludes `test-fixture`. The Rust, CUDA and vLLM
   bases are digest pinned. Offline kernel/cache preparation for the exact
   confidential GPU must pass before publishing the resulting image.
4. Fill `deploy/worker.example.json` with independent issuer/publisher pins
   and the installed verifier digest. Put it in the measured Tinfoil
   configuration represented by `deploy/tinfoil-config.example.json`.
   Allocate one confidential GPU, fresh endorsed X25519/Ed25519 keys, protected
   temporary state and the attestation socket. Only worker ingress, attestation
   and health are public. Private engines stay on loopback; their output logs
   are discarded by the production supervisor. No SSH or WebUI is part of that
   production image.
5. Build and publish the Tinfoil configuration through its verified source
   provenance workflow. Create the workload document described by
   `PoolManifest` in the shared Go verifier: source revision, build recipe and
   lock hashes, image digest, configuration digest, code measurement, model
   manifest digest and GPU count. Create a short-lived `PoolPolicy` with a
   monotonic sequence, minimum generation, configuration repository and vetted
   NVIDIA certificate-anchor hashes. Sign both using `scripts/sign_release.py`
   and the first-party release private key kept outside the repositories.
6. Install signed public documents in the platform paths from
   `deploy/controller.example.json`, keyed by actual configuration digest.
   Workers discover the digest from local attestation collateral as a lookup
   hint, then verify it against the signed release and hardware evidence.
   This avoids embedding the configuration's own hash inside itself. Updated
   signed policies are fetched with each evidence refresh; clients enforce a
   monotonic sequence instead of per-commit approval lists.
7. Apply the platform's `pool_20261022_1` Alembic migration to the selected
   staging database, install the verifier binaries and private issuer key, and
   set `AXIOM_POOL_ENABLED=true` and `AXIOM_POOL_CONFIG_FILE`. The default is
   disabled. Enroll only fixed HTTPS worker endpoints with bounded capacity.
8. Install native client pins through `AXIOM_POOL_CLIENT_CONFIG_FILE`. Browser
   clients receive their issuer pin in trusted application configuration and
   call `gateway.pool({ issuerKey, minimumWorkerPolicySequence }).run(...)`.
   A mutable model catalog is not a source of trusted issuer or publisher keys.

The production worker opens its inference listener only after local verification
and controller admission. Each independent verifier checks a fresh CPU quote,
strict accepted TCB, measured/provenance-bound configuration, endorsed keys,
model manifest, signed identity statement and every NVIDIA GPU verdict. The
NVIDIA JWT must chain to an anchor in the signed policy, pass appraisal and
match the CPU-bound device evidence's challenge. CPU hashing of device evidence
alone does not qualify a GPU.

For NVIDIA claims v3, every detached device JWT must also have a valid vendor
signature, the same challenge, and the exact digest authenticated by the
overall token. Local policy requires secure boot, disabled debugging,
successful measurement comparison, verified report/RIM signatures and valid
unrevoked certificate chains with fresh OCSP checks. Missing claims, warnings,
errors or incomplete bundles fail closed. This follows NVIDIA's
[detached EAT verification contract](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/2.0.0/api/group__attestation__result__verification.html)
and [GPU claims definitions](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html).

On ambiguous execution, cancellation or engine failure, the worker quarantines
itself instead of returning GPU budget to new work. The supervisor stops the
whole workload, and the boot marker prevents a frontend-only restart. Replace
the complete VM to begin another production epoch. A media engine that
[confirms the end of a job](media-worker.md#when-a-lane-stays-open) leaves no
such ambiguity. Ordinary TLS or a platform boolean never substitutes for local
hardware verification.

## Test operation

Local tests use a dedicated PostgreSQL database and explicitly compiled fixture
binaries. Never point the platform test suite at a development or production
database: its cleanup truncates account and operational tables.

```sh
cargo test --workspace --all-features
cargo build -p axiom-worker --features test-fixture
cargo build -p axiom-pool-client --features test-fixture --example smoke
```

In the platform backend, set `TEST_DATABASE_URL`, `AXIOM_POOL_SMOKE_WORKER` and
`AXIOM_POOL_SMOKE_CLIENT` to the isolated database and compiled fixture binaries,
then run `uv run --python 3.12 --extra dev pytest tests/test_pool_runtime.py`.
This starts real HTTP servers, authenticates two real test accounts, verifies
separate ciphertext streams and checks three settlements. It is opt-in in the
normal suite.

The Vast rental, benchmark and synthetic fixture launchers are retired and have
been removed. Use the [Astrea AI runbook](direct-verda.md) for the supported
measured worker's development and qualification workflow.

The historical H100 run (its original JSON artifact is not retained in this
repository) passed in 74.06 seconds
once engines were ready. It reports 58,671 MiB in use after the test; that is
not a peak-memory measurement. The rental was destroyed at 18:02:52 UTC on
October 22, 2026, and the provider confirmed it absent. No confidential GPU
attestation claim is derived from that run.

## Remaining qualification

A signed staging release on real Tinfoil CPU/GPU hardware must pass native and
browser admission, key rotation, NVIDIA revocation/failure, provenance rollback,
offline startup and the hostile routing tests in the security validation guide.
The browser's direct NVIDIA JWKS endpoint returned CORS permission during this
implementation; the complete vendor POST/verification flow still needs a real
confidential-GPU browser run. The production Docker artifact and GPU Tinfoil
configuration are release inputs awaiting that qualification.

Encryption prevents one client from decrypting another client's response
context. It cannot detect a trusted engine consistently placing another
tenant's plaintext into the correct originating encryption context. Engine
ownership remains part of the TCB. Dedicated worker VMs provide a stronger
tenant boundary when required. Boot-static HPKE recipient keys also do not
provide full forward secrecy against later compromise of that boot key.
