# Encrypted worker pool protocol

Status: target contract for `axiom-pool-e2ee-v1`, with bounded inline vision, authenticated tool calls and five-reference image editing implemented November 3, 2026. The implemented text/vision/image preview and exact current field definitions are described in the [implementation guide](implementation.md) and shared protocol crate. Paid account integration below remains a future capability. Existing gateway v2 and provider protocols remain separate contracts.

## Security invariants

1. Only a locally verified worker key may receive request ciphertext. The gateway and platform never receive inner plaintext or request/response secrets.
2. Each exchange has a fresh HPKE sender context and a distinct request attempt. No private request context is reused, persisted on the server, or shared between users.
3. Worker authorization requires an account-scoped issuer grant **and** proof from its bound client key. Encryption to a public key alone does not authorize inference.
4. Every accepted frame belongs to the exact request, attempt, worker boot, model manifest, and authorization context expected by that client.
5. Successful completion requires authenticated ordered content, a terminal commitment, and clean framing through EOF. Transport EOF, HTTP 200, or a router assertion cannot establish success.
6. Dispatch, cancellation, status, output retrieval, and settlement enforce the same immutable attempt ownership. An ambiguous execution cannot be silently retried.

## Cryptographic profile

Reuse pinned EHBP implementations with X25519/HKDF-SHA256/AES-256-GCM HPKE. Use EHBP's request exporter, encapsulated key, response nonce, and sequence-dependent response nonces exactly as implemented by that version. Do not substitute encryption to a public client key, reuse an exporter across requests, invent response nonce arithmetic, or use a generic public-key discovery endpoint as proof of worker trust.

HPKE base mode does not authenticate the requesting account. The signed grant and client proof supply that application authorization. The client authenticates response frames using its fresh secret request context and the recipient key accepted from attestation. Third parties cannot treat symmetric response authentication as a publicly verifiable receipt. These distinctions follow [HPKE's authentication and export model](https://www.rfc-editor.org/rfc/rfc9180.html).

Follow the [EHBP transport](https://docs.tinfoil.sh/resources/ehbp) without changing its cryptographic suite. Put the complete versioned context inside the encrypted application envelope. The existing gateway implementation opens EHBP with empty additional authenticated data; this design does not assume it already authenticates custom HTTP headers as AAD.

Use P-256 ES256 proof keys, with the same strict JWK thumbprint and signature validation used by the gateway. Browser keys must be nonextractable; native keys stay in the native process or protected client keystore. Authentication keys are distinct from wallet/recovery keys and worker encryption keys.

## Worker identity and evidence

The client constructs an immutable `VerifiedWorker` only after local verification of:

- A random 32-byte client challenge, bound by the supported evidence profile.
- CPU vendor signatures, collateral, revocation, accepted TCB/security status, and production/debug policy.
- GPU evidence for every device used and the supported protected CPU/GPU configuration.
- Workload/configuration measurement and authenticated source/build provenance.
- The measured agent's endorsement and custody of the worker X25519 and Ed25519 keys.
- Worker and boot identity, exact model manifest, supported protocol, logical HTTPS origin, policy sequence, and expiry.

The effective accepted lifetime is the earliest relevant evidence, collateral, admission, and policy deadline, further bounded by the client's cache policy. Cache public verification material by `(worker_id, boot_id, encryption_key_digest, identity_key_digest, model_manifest_digest, evidence_profile, policy_digest)`. A model-only cache entry cannot represent several interchangeable workers.

Trust roots, allowed verifier code, and authenticated publisher identity are installed independently of evidence and catalogs. Do not download executable verifier code from an attester. Signed release policy supports ordinary software updates with rollback protection; there is no manual approval list for every source commit.

## Identifiers and serialization

Use random 128-bit or larger identifiers for logical requests, attempts, reservations and proof replay IDs. Use random 256-bit boot IDs and attestation challenges. Enforce exact sizes, lowercase hex where specified, bounded integer ranges, and strict UTF-8. Distinguish account identity from user-supplied request identifiers.

For signed documents, sign a domain string, a NUL separator, and the **exact supplied payload bytes**. Verify those bytes before parsing. Do not reconstruct JSON and then verify a different serialization. Reject duplicate JSON keys, unsupported fields/versions, algorithm/key-type mismatches, overflow, non-finite values, oversized strings and nested structures.

Store `binding` and `payload` as exact UTF-8 serialized JSON strings inside their enclosing envelopes. Hash those byte strings directly. This avoids requiring independent implementations to guess canonical JSON. A typed decoder still validates every security-relevant field after authentication.

The inline-vision extension adds an optional `images` list to user chat messages
and a separate `input_image_pixels` field to signed limits and authenticated
terminal usage. Empty lists and zero pixel counts are omitted, preserving the
text-only wire representation. Image MIME type, canonical base64 bytes and
dimensions are all inside the encrypted payload; the worker verifies full
decoding and resource bounds before claiming work. The Direct client requires
vision support in the signed measured release and verifies that terminal image
usage equals the originating normalized payload. A local flag or model catalog
cannot grant vision to an older release.

Tool-capable measured releases also accept bounded function definitions and
assistant/tool history. Each complete `tool_call` frame belongs to the same
encrypted transcript and remains provisional until the signed terminal and EOF
verify. The client rejects duplicate IDs, unknown tool names, incomplete tool
completion and altered transcript data. Local tool permissions and argument
validation still apply after response authentication. Empty tool history fields
are omitted, preserving the legacy text/vision wire representation.

Image generation accepts up to five ordered inline PNG references inside the
encrypted payload. Empty reference lists are omitted for legacy compatibility.
Each reference is fully decoded and dimension-checked, and its pixels count
against the signed input-image budget. The image engine receives the same
ordered bytes; its result is bound to a fresh internal job ID and a digest of
all generation parameters and references. Signed terminal input-pixel usage
must equal the originating reference payload. Output dimensions use a 32-pixel
grid, with at most 1536×1536 pixels, and are checked by full PNG decoding.
The sealed plaintext request is bounded to 36 MiB to carry five references;
the Direct HTTPS frontend separately bounds the base64 envelope to 64 MiB.

The Direct client may reuse independently verified public evidence and its
CPU-bound TLS connection only while proof expiry covers the entire new request
deadline, with a safety margin. Request keys, nonces and grants remain fresh.
Explicit verification invalidates this cache. A failed exchange discards it
without replaying inference. Admission renewal cannot shorten a longer accepted
lease for the same measured boot.

Account-owned Desktop providers renew proof and admission in the background
with extra deadline headroom. Valid foreground cache hits do not wait for
renewal network calls. Concurrent refreshes are serialized, invalidation prevents
stale refresh results from repopulating the cache, and dropping the account
provider cancels its renewal task. Cached evidence retains its original local
verification timestamp.

Define a request wire digest over decoded bytes:

```text
request_wire_sha256 = SHA256(
  "axiom-pool-wire-v1\0" ||
  u32be(length(encapsulated_key)) || encapsulated_key ||
  u64be(length(ehbp_body)) || ehbp_body
)
```

For this profile the decoded encapsulated key is exactly 32 bytes. Base64, hex spelling, HTTP chunking, and JSON property order outside the sealed bytes cannot change this digest. All lengths have strict upper bounds before allocation.

## Reservation and authorization

The client establishes an existing attested gateway session using its platform account session, CSRF protection where applicable, and client proof key. The new outer pool transport is `axiom-gateway-pool-v1`; explicitly negotiate it instead of passing worker bytes through the legacy `infer` operation.

Proposed gateway routes, all with outer EHBP except public attestation:

| Route | Purpose |
| --- | --- |
| `POST /v1/pool/reserve` | Account-authenticated model/workload reservation; returns routing ticket and challenged worker evidence |
| `POST /v1/pool/attestation` | Bounded challenge/evidence lookup for an existing eligible worker; no message data |
| `POST /v1/pool/exchange` | Carry one complete sealed worker request and relay its encrypted response |
| `POST /v1/pool/control` | Scoped status/cancel requests; never recover another request's plaintext |

The first routes reuse the gateway's outer proof, session ownership, expiry, and account quotas. Outer proofs bind exact outer payload bytes and accepted gateway key. The gateway maps only validated registry identities to endpoints; it never opens a caller-supplied URL. Disable redirects and environment proxies, prevent SSRF/private service discovery, and authenticate worker/control-plane transport identities.

A routing ticket is an issuer-signed record containing reservation ID, account/session scope, client key thumbprint, worker ID/boot/key digest, model manifest, logical worker origin, capacity class, fencing value, and expiry. The controller allocates capacity atomically. The client checks agreement with its independently verified worker; a signed ticket cannot override failed evidence.

After verification, the client requests a single-attempt grant from the platform using authenticated account ownership and proof of its key. The issuer independently validates admission and reservation state. The grant contains:

| Claim group | Required values |
| --- | --- |
| Token contract | Version, issuer, audience `axiom-pool-worker-v1`, signing key ID, issued/not-before/expiry, one-use `jti` |
| Principal | Account handle, authorized account-session scope, `cnf.jkt` client key thumbprint |
| Attempt | Logical request ID, attempt ID, reservation ID, fencing value |
| Recipient | Worker ID, boot ID, encryption-key digest, identity-key digest, logical worker origin |
| Work | Exact model manifest, operation, maximum input/output/context, image/pixel/step limits, deadline, price version and maximum charge |

Do not embed prompts, filenames, media digests, or predictable plaintext hashes in public routing metadata. Model choice, resource class, timing and ciphertext length remain visible metadata. The complete grant stays inside the worker ciphertext; the gateway retains only the routing/admission metadata needed for its role.

Issuer algorithms, keys, audiences and rotation policy are pinned by measured configuration. Ignore token-provided `jku`, `x5u`, arbitrary issuer URLs or unsigned `kid` lookups. Bound the overlap for issuer-key rotation and reject revoked or expired grants.

## Sealed request and client proof

Construct a `binding` containing the expected account/session scope, client key thumbprint, all attempt/recipient/model identifiers from the grant, grant `jti`, operation, limits and execution deadline. The client must check these against its authenticated session and intended request before sealing.

Construct `payload` as exact JSON bytes:

```json
{
  "binding": "<exact serialized Binding JSON>",
  "input": {
    "messages": [{"role": "user", "content": "<prompt>"}],
    "reasoning_effort": "medium"
  }
}
```

Image operations use a different typed `input` with prompt, supported inline image bytes, bounded resolution/steps/seed, and permitted output encoding. The operation selects a closed schema; the worker never interprets arbitrary JSON as engine arguments, paths or URLs.

The inner proof is a versioned DPoP-style application JWT signed by the grant-bound client key. Validate `typ=dpop+jwt`, `alg=ES256`, public JWK and thumbprint, `htm=POST`, `htu=<verified logical worker origin>/v1/exchange`, `iat`, a fresh `jti`, and `ath=base64url(SHA256(exact_grant_token))`. Require additional pool claims `pool_protocol`, `worker_key`, and `request_digest=hex(SHA256(exact_payload_bytes))`.

The proof targets the logical worker resource even though an outer request is physically sent to the gateway. This is an explicit application contract and must use the pool verifier; generic DPoP middleware does not check the additional binding. Standard DPoP itself does not bind a request body, so the payload digest is mandatory. See [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html).

Seal this entire envelope with a fresh EHBP sender context:

```json
{
  "protocol": "axiom-pool-e2ee-v1",
  "grant": "<issuer-signed token>",
  "proof": "<client-signed proof>",
  "payload": "<exact serialized payload JSON>"
}
```

The outer gateway request carries the routing ticket, encapsulated key and opaque EHBP body. Its own proof covers all these exact values. Never include an alternative cleartext `messages`, prompt, tool result, or image field. The worker must not accept account/recipient identity inferred solely from outer headers.

Keep the inner key and body inside the outer encrypted payload. On the gateway-to-worker hop, use explicitly configured application header names such as `Axiom-Pool-Encapsulated-Key` and `Axiom-Pool-Response-Nonce`, mapping them only at the worker crypto boundary. The deployment shim must forward those bytes without opening or stripping them. Gateway and worker use distinct keypairs, and both application envelopes enforce their own protocol version.

On receipt the worker decrypts within a bounded parser, validates the grant/proof/binding, checks the accepted boot/model/policy and actual token/pixel limits, and atomically claims the reservation. Reject repeated grant IDs, attempts and proof IDs before GPU dispatch. Replay detection spans all worker processes for that boot and survives frontend process restarts; restart with a new boot identity when replay state cannot be retained safely. Controller unavailability fails admission closed.

Enforce short proof age and bounded clock skew, with explicit profile values and negative test vectors. Cap absolute expiry claims to the locally measured maximum lifetime; clock tolerance cannot extend a reservation, admission or execution allowance. Use monotonic timers for local execution deadlines and refresh scheduling. Unverified router timestamps are not a time authority.

Attach the resulting immutable `RunContext` to the engine submission. Assign an internal unpredictable engine job ID distinct from the external request ID. The verified principal determines cache and scratch namespaces; user input cannot override them.

## Response frames and completion

EHBP encrypts the response using the originating request context. Treat response nonce headers as untrusted inputs until frame authentication succeeds. A wrong nonce, wrong key, different attempt, replay from another request, or wrong sequence must fail authentication or binding before content is delivered to application listeners.

Each decrypted NDJSON frame contains:

```json
{
  "protocol": "axiom-pool-e2ee-v1",
  "binding_sha256": "<SHA256 of exact request binding bytes>",
  "request_wire_sha256": "<digest of originating sealed request>",
  "sequence": 0,
  "kind": "text_delta",
  "data": { "text": "...", "provisional": true }
}
```

The client owns the expected binding and immutable account/conversation destination; it never selects a response destination by reading a frame's claimed user or request ID. Verify AEAD, exact expected digests, sequence and allowed kind/schema before emitting an event. Reject callbacks after logout/account changes and write only to the initiating account's storage. Do not broadcast decrypted frames to shared listeners and filter afterward.

Allowed kinds include `accepted`, `text_delta`, `reasoning_delta`, `tool_call_delta`, `image_manifest`, `image_chunk`, `usage`, `error`, and exactly one `terminal`. Counters start at zero and never wrap. Enforce a closed state machine for the selected operation.

Compute the application transcript as SHA-256 of every exact serialized nonterminal frame, including its newline. The encrypted terminal commits to that hash, nonterminal frame count, finish status, model/worker binding, final usage, any image manifest, and the worker's usage receipt. Exactly one terminal ends the application stream. Success additionally requires the parser to reach EOF without a suffix, a partial UTF-8/JSON/AEAD frame, or a transport authentication error.

Show authenticated text deltas as provisional. Do not persist them as verified or execute model-requested tools until authenticated completion and complete tool-schema validation. Image previews follow the same rule; durable image results require the final authenticated manifest and byte hashes. A worker-encrypted error is authenticated failure, not a successful completion. Gateway error strings and HTTP status are availability information only.

The outer gateway may forward inner encrypted chunks in its own ordered frames. It must preserve every inner byte. The outer terminal confirms relay completion only; the client must first complete the inner worker parser. No `upstream_response_verified` field asserted by the router can replace that check.

## Images, artifacts, and size classes

For the first image implementation, stream output bytes directly through the encrypted exchange. The image manifest binds artifact ID, supported media type, encoded byte length, dimensions, ordered chunk count, and SHA-256 of the complete encoded file. Each chunk binds artifact ID and chunk index. Reject missing, duplicated, overlapping or excess chunks, hash/length mismatch, unsupported codecs, and decompression/pixel bombs before rendering.

Use bounded chunks, for example at most 192 KiB of raw image bytes per chunk so base64 and outer wrapping remain below the existing 1 MiB frame scale. Explicitly account for both layers of base64/framing when setting transport budgets.

Initial parser budget candidates, subject to measured deployment policy:

| Budget | Chat | Image |
| --- | --- | --- |
| Complete decrypted request envelope | 3 MiB | 16 MiB |
| Decoded original media input | Not initially supported | 8 MiB, with separate decoded-pixel cap |
| Complete decrypted worker response, including framing | 16 MiB | 96 MiB |
| Total encoded outer request | 5 MiB | 24 MiB |
| Total encoded outer response | 32 MiB | 160 MiB |
| Encoded output artifact bytes | Not applicable | 64 MiB within the response budget |

Enforce whichever budget is reached first. The Direct image contract permits 1536×1536 pixels, eight steps, batch one and at most five references; live capacity qualification is recorded per measured release. Request/output token and context ceilings are independently enforced from the signed model and grant; byte budgets do not replace token budgets. Large file uploads need a separate resumable encrypted upload design rather than weakening these bounds.

If asynchronous object storage is added, store only request-encrypted artifact chunks and an authenticated manifest. Keep keys on the client/worker side, bind retrieval to the same attempt and proof key, use short retention and unguessable IDs, and make storage URLs grant only ciphertext access. Do not upload plaintext and rely on a signed URL for E2EE. The first release has no result resumption or downloadable shared output directory.

## Cancellation, retries, and state

The admission ledger uses `RESERVED → CLAIMED → EXECUTING → SUCCEEDED | FAILED | CANCELLED | TIMED_OUT | UNKNOWN`. Reservation expiry is safe only before claim. `SUCCEEDED` means the worker authenticated completion to the controller; only the client may label its received output cryptographically verified.

After dispatch, request status using a new account/proof-bound control operation for the exact attempt. A status record contains execution state and signed usage metadata, never plaintext output or an old response key. A different logged-in device may receive a separately authorized account-scoped cancellation grant; it does not thereby obtain result-decryption authority.

Cancellation checks account ownership, authorized client/control scope, attempt, boot and fencing value. Signal only that `RunContext` and its actual engine job. Do not release GPU admission budget until the engine acknowledges termination or its process is safely restarted; a dropped HTTP stream alone does not stop allocation. Delete temporary artifacts in every exit path.

Proven non-dispatch permits a new attempt, reservation and crypto context. A key change before sending requires fresh attestation and re-encryption. A POST timeout, missing terminal, broken gateway stream, expired lease or missing accounting receipt is not proof of non-execution. Never automatically repeat a possibly executed inference. Read-only status/receipt queries may have bounded retries.

Do not migrate a secret request context to a second worker or gateway. Do not resend the same sealed request with a new destination. If a browser loses its private context, the old ciphertext cannot be recovered by account login; cancellation and a deliberate new user request are separate operations.

## Usage receipts and billing

The worker signs a bounded metadata-only usage receipt using its attested Ed25519 key. The receipt includes account/attempt/reservation/fencing identities, worker boot and model manifest, grant ID and price version, request wire digest, final execution status, actual resource usage, and a response ciphertext-prefix digest.

Define that prefix digest over a domain string, the request wire digest, response nonce, and exact EHBP wire bytes of all response frames before the terminal. The terminal and its embedded receipt are excluded, avoiding a circular commitment. Specify this byte layout and domain in shared test vectors before implementation.

Send the same signed receipt inside the encrypted terminal to the client and through an authenticated worker-to-platform accounting API. The public accounting copy contains no plaintext transcript hash. The client checks agreement with authenticated usage and received ciphertext; the platform verifies the attested signing key, ownership, fencing, price/cost bounds and settlement uniqueness. Receipt signatures do not independently prove model correctness or that a client received every byte.

Keep cryptographic completion and payment reconciliation distinct. The client can authenticate a valid worker result while billing is pending, but must not mark payment settled until the corresponding signed accounting record is accepted. An unsigned backend flag cannot make output verified or establish usage. A missing receipt prevents successful protocol completion; a backend accounting outage leaves payment pending and cannot authorize replay. Settle at most once for the authorized logical request and handle cancellation/unknown usage by explicit policy, without fabricating token counts.
