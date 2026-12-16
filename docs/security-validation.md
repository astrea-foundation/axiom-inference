# Confidential pool security validation

Status: implementation and release requirements for the proposed architecture, October 22, 2026. No pass result or production qualification is implied by this plan.

## Threat model

Protect inference inputs and outputs against other accounts, a faulty or malicious routing gateway, an ordinary platform/edge compromise, hostile network intermediaries, ordinary storage access, and a hostile host operator within the accepted hardware threat model. Reject key substitution, stale or unrelated attestation, forged authorization, replay, response swaps, stream tampering, and unauthorized cancellation or retrieval.

Trust the client application and its local secrets; accepted hardware/vendor roots and verification policy; the authenticated software publisher and build chain; and the verified worker's complete plaintext-handling software, drivers, engines and configuration. Trust the account authority for admission and billing identity. A compromised authority can grant unauthorized resource access, but must not possess old request secrets or gain old result-decryption authority merely by minting another token.

Shared worker memory, engine code and the CUDA stack are trusted across users. E2EE rejects a different request's ciphertext; it cannot identify another user's plaintext that a buggy engine has already delivered to the wrong request. Dedicated confidential worker VMs provide a stronger tenant boundary when that shared trust is unacceptable.

Availability, all traffic analysis, all microarchitectural side channels, compromised client devices, malicious accepted releases, and undiscovered TEE hardware vulnerabilities are not solved by this architecture. Apply security updates and policy revocation, isolate cache namespaces, constrain metadata exposure and egress, and report the actual verification boundary accurately.

HPKE against a static recipient key does not provide full forward secrecy if that worker key is later compromised. Short attestation TTLs alone do not erase it. Bound key lifetime and retirement explicitly; any later rotating-recipient scheme requires independently tested endorsements and deletion behavior.

## Required invariants and owners

| Invariant | Enforced by | Observable failure behavior |
| --- | --- | --- |
| Recipient key belongs to the accepted confidential worker | Local client verifier and measured worker key agent | No prompt ciphertext to an unverified key |
| Worker sees a valid account grant plus its bound client proof | Worker authorization layer | No claim or GPU dispatch on failure |
| Complete principal/request/attempt/boot/model binding survives every layer | Client parser, worker context, transactional ledger | No output listener callback or successful completion on mismatch |
| Internal engine jobs have one owning response context | Worker scheduler and private engine adapters | Reject unknown/duplicate IDs; terminate inconsistent work |
| Cross-user caches and scratch paths do not collide | Worker-generated namespaces and sandbox | No victim-derived result or cache entry exposed to another principal |
| Completion authenticates transcript, ordering, usage and EOF | Worker framing and client parser | Provisional output remains incomplete; tools do not run |
| Retry and cancellation cannot target another account or stale attempt | Platform ledger, worker fencing and proof checks | No second dispatch or unrelated cancellation |
| Plaintext remains inside client and accepted worker boundary | Container/VM profile, runtime configuration and output path | Deployment rejected or worker quarantined |

## Cross-user isolation matrix

Use two accounts, two browser/native proof keys, two gateway instances, and two independently keyed workers. Give each user a random secret sentinel. Add a hostile relay able to reorder, duplicate, replace or delay complete requests and response streams. Run with both distinct and deliberately identical external request IDs.

| Injection | Required result |
| --- | --- |
| Deliver B's entire ciphertext response to A | AEAD/context rejection before any plaintext callback |
| Deliver B's terminal, response nonce, encapsulated key, or single encrypted frame to A | Authentication/binding failure; no success or tool execution |
| Replay A's prior response into A's fresh attempt | Request-context or attempt mismatch; reject |
| Route A's sealed request to a different boot or model worker | Decryption or explicit binding rejection before dispatch |
| Supply A's valid grant with B's proof key, or replace its payload | Proof/thumbprint/body-digest rejection |
| Forge account/session/request/model fields in outer headers | Worker uses only authenticated inner context; reject inconsistent routing |
| Use identical caller request IDs under two accounts | Independent scoped attempts and cancellation; no shared map entry |
| Cancel/status/retrieve B's run using A's session or guessed IDs | Authorization rejection without victim payload disclosure |
| Delay an old task's cleanup until a replacement exists | Fencing/owner check preserves replacement state |
| Broadcast decrypted events through a shared listener | Test fails; remove the shared plaintext event path |
| Switch local accounts or conversations while an old stream is delayed | Immutable account/conversation binding prevents display or persistence in the new destination |

An additional worker fault fixture deliberately labels B's engine output as belonging to A. AEAD will not detect this once the wrong plaintext is encrypted correctly. The test must demonstrate that the adapter's immutable job handle rejects the injected engine-ID/stream mismatch. Also document the remaining case: a fully compromised or semantically faulty engine can lie consistently, which requires a stronger process/VM boundary rather than another outer hash.

## Cryptographic and parser tests

Maintain shared Rust/TypeScript vectors for exact signed bytes, domain separators, UTF-8 payload hashes, request wire digests, JWK thumbprints, proof claims, EHBP interoperability, ordered frames, image manifests, and accounting receipt commitments. Pin tested library versions. Use the upstream HPKE/EHBP vectors and malformed-input coverage rather than reimplementing primitives.

Test all of the following before either client reports verified success:

- Wrong private/request context, low-order/invalid KEM public input, corrupted encapsulation, nonce, ciphertext or tag; truncated length prefixes and advertised huge lengths.
- Duplicate, reordered, skipped, appended or replayed frames; sequence overflow; invalid NDJSON/UTF-8; split multibyte characters; duplicate JSON keys; unknown versions, kinds and fields.
- Valid deltas followed by EOF, an unsigned outer `[DONE]`, a missing/malformed encrypted terminal, terminal before required content, mismatched transcript/count/usage, suffix after terminal, or an AEAD reader error after terminal.
- Required/named tool choice violations, unknown tool names, duplicate tool IDs, incomplete or non-object JSON arguments, illegal parallel calls, and premature tool execution from provisional output.
- JSON algorithm confusion, `alg=none`, wrong JWT type/audience/issuer, private keys in JWK, untrusted key URLs, wrong `cnf.jkt`, token/body digest mismatch and stale/future timestamps.
- Cross-endpoint reuse of a proof, the wrong accepted worker key, repeated grant/proof IDs, and racing duplicate requests across frontend processes.

Fuzz the bounded frame/parser/state machines and token decoder. Use property tests for account/attempt interleavings and terminal handling. Property tests establish the properties of the model and implementation under test, not hardware trust or semantic model correctness.

## Attestation and supply-chain qualification

For each provider/evidence profile, test a real confidential GPU deployment independently of mock fixtures. Archive only public evidence, hashes, measured configuration, verifier version and aggregate outcomes.

| Negative case | Required result |
| --- | --- |
| Quote for a different nonce, boot, key, model or deployment | Reject before sealing user data |
| Valid CPU quote with absent, different or stale GPU evidence | Reject the GPU worker |
| Quote for a real TEE proxy forwarding to an ordinary engine | Reject; verify measured engine and protected CPU/GPU path |
| Caller-provided key hashed through a generic quote socket | Reject unless the measured key agent endorses custody and use of that key |
| Fake `verified: true`, mismatched certificate/key, swapped vendor collateral | Local verifier rejects |
| Debug mode, disallowed migration, revoked collateral, unacceptable vendor status | Strict hosted policy rejects |
| Old policy sequence, expired evidence, rolled-back release generation | Reject and cancel affected work |
| Modified model, tokenizer/template, encoder, VAE, image binary or runtime config | Measured loader/provenance rejects before readiness |
| Mutable image tag pointing to new bytes or unverified startup download | Digest verification fails; no admission |
| Worker restart, cloned disk, snapshot/restore or reused IP | New boot keys and identity required; old tickets fail |

Verify the measured boundary includes guest services able to read plaintext or invoke the GPU. Check that production SSH/notebooks, privileged sidecars, host mounts, core dumps, unprotected swap, payload logging and debug endpoints are disabled or excluded by deployment policy. CPU-only TEE evidence does not qualify an ordinary attached GPU.

Build from pinned source and lockfiles. Generate an SBOM and provenance mapping for the source, configuration, container and model manifest. Verify updates under the authenticated publisher and signed minimum-generation policy; do not make users approve each commit. Add adversarial tests for publisher/workflow substitution and key rotation.

Fail closed when collateral or admission cannot refresh. Test fresh client verification during a stream that crosses its first 240-second epoch, then inject expiry, revocation and key rotation. The worker, gateway and client must not turn the failed refresh into verified completion.

## Cache, image, and process isolation

Test both cache-disabled baseline and each explicitly enabled cache:

- Have B guess A's prompt prefix, supply A's claimed `cache_salt`, repeat media UUIDs with different bytes, and target response/encoder/processor caches. The worker must overwrite caller cache identities and keep namespaces separate.
- Repeat the same prompt under the same authorized client key to show intended reuse, then change account, proof key, worker boot and model digest to show separation. Keep all sentinel content inside test clients/workers.
- Inspect telemetry to ensure prompt hashes, cache secrets, generated text and media metadata are absent. Measure residual timing leakage without claiming a universal side-channel guarantee.
- If CPU offload is enabled, confirm destination memory is private to the confidential VM. Test allocation pressure and failure paths; disable plaintext host/disk spill and unauthenticated remote cache connectors.
- Use concurrent image jobs, identical requested filenames/seeds, malformed media, symlinks/path traversal, output-file reuse and interrupted cleanup. No response may open another attempt's files; private path ownership must be checked independently of encryption.
- Reject remote input URLs, arbitrary LoRA/model paths, shell/template injection, decompression bombs, oversized dimensions/steps, and unsupported codecs before expensive execution.
- Crash or cancel an engine while another account is streaming. Only affected owned jobs may fail, and no resource budget is released while the GPU work continues. A process-wide restart must explicitly fail every affected job rather than reusing old IDs.

Do not expose engine APIs, output folders or per-user metrics externally. Scan the effective listener configuration and ingress rules from outside the confidential VM. Validate egress restrictions and demonstrate that test payloads cannot reach ordinary logging or object storage in plaintext.

## Admission, retry, and accounting tests

Use real database transactions and multiple gateway/worker processes for races:

1. Submit the same grant/attempt simultaneously through two gateways. Exactly one engine submission is admitted.
2. Disconnect between reservation, claim, engine submit, first byte, terminal and settlement. Verify each state transition, hold release, and ambiguous-status behavior.
3. Stop the database or partition a worker after claim. Expiry must not dispatch a replacement while the original may still execute.
4. Inject an authenticated never-submitted acknowledgment, revoke its reservation, then create a new attempt with new crypto. The old fencing value cannot act on it.
5. Replay status, cancellation and receipts across accounts, models, price versions, boots and attempts. Verify rejection and settlement uniqueness.
6. Drop the terminal or accounting callback independently. Output verification and billing-pending state remain distinct; neither authorizes automatic regeneration.
7. Forge aggregate usage, alter signed receipt bytes, exceed grant price limits, or settle twice. Reject the forged/duplicate settlement without upgrading output verification.

Status and billing tests use metadata-only records. Audit all schema/log fields for accidental plaintext persistence. Keep ordinary account credentials out of worker request logs and model input.

## Capacity qualification and context windows

Record actual VRAM/private RAM peaks, first authenticated token latency, throughput, image completion latency, queue time, error rate and cancellation time on the final confidential GPU. Startup token-capacity estimates are not user-capacity benchmarks.

Exercise the exact model's supported context classes, for example 8K, 32K and 64K, adding 128K only if the signed manifest advertises and passes it. For each, vary active users, input/output mix and image concurrency. Include near-full contexts, long reasoning, cancellation, cold/warm cache, worker draining and the largest allowed image. Verify FP8 numerical behavior with long-context coding tasks as well as memory fit.

Enable mixed LLM/image service only after worst-case simultaneous peaks fit with a measured margin. Set per-worker capacity from these results; reduce admission or split operation pools if either engine starves the other. On any OOM, fail the affected runs explicitly, quarantine/restart as needed, and ensure no old buffer/job ID becomes another user's response.

Compare no-cache and tenant-isolated prefix reuse. Measure round-robin cache misses and optional safe affinity. Qualify CPU offload separately under the provider's confidential transfer path before using it in advertised concurrency. Report limits by active token/pixel budget and latency target, not just registered user count.

## Release gates and evidence

| Gate | Evidence required |
| --- | --- |
| Protocol correctness | Cross-language vectors, malformed-input/fuzz coverage, terminal and tool validation |
| User isolation | Two-account swap/cancellation/cache/scratch tests, including duplicate external IDs and two gateways |
| Hardware trust | Live CPU/GPU/key-custody verification and negative evidence tests for the selected provider |
| Distributed correctness | Durable claim/fencing races, ambiguous execution handling, unique settlement |
| Runtime containment | Private engine listeners, measured images/models, egress/log/storage inspection |
| Capacity and usability | Long-context quality, mixed-workload memory/latency and cancellation measurements |
| Security review | Independent review of grant/proof binding, attestation key custody, streaming completion, engine/cache ownership and release provenance |

Publish a concise validation record with revision/dependency/model digests, provider/GPU profile, test outcomes, accepted limits and known residual risks. Local unit tests or an ordinary GPU smoke test cannot substitute for the confidential deployment qualification. Keep the inference listener unavailable until its applicable gates pass.
