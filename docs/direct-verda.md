# Astrea AI confidential workers

This branch adds a standalone operator deployment for the qualified Verda
hardware profile below, using the stable logical origin
`https://astrea-worker.invalid:8443` and an explicit `connect_ip` in the operator
client configuration. No DNS record is needed for this offline `.invalid`
operator origin: only connection routing is overridden, and TLS still verifies
this logical hostname and its CPU-bound certificate (DNS-backed staging and
production deployments use `https://worker-staging.ai.astrea.systems:8443` and
`https://worker.ai.astrea.systems:8443`). It runs the existing Rust encrypted worker, vLLM,
ComfyUI and the pinned image LoRA without a hosting-provider service or SDK dependency.
The operator's client independently appraises hardware, the exact approved
boot, the model inventory and the worker keys before sending a prompt.

Hardware qualification and successful private engine tests are separate from
full deployment qualification. A mutable SSH guest may pass the hardware
checks and run all the models, but it cannot obtain direct production
admission. Full qualification requires booting the approved image, verifying
fresh evidence from that boot, and completing authenticated inference.

## Account credentials in media queues

A native account client can supply `AccountCredentialSource` to renew its
bearer while waiting for image or video capacity. The source must stay bound
to the originating account session. Each poll uses the same signing key,
request ID and wait deadline. An authentication rejection ends the operation.
Credential renewal does not retry a dispatched request.

## Image generation profiles

The measured `AXIOM_IMAGE_MODEL_PROFILE` selects the image recipe for both the
Rust worker and Comfy. The `media-v3` profile accepts Fast (8 steps) and
Quality (25 steps). The legacy profile accepts only 8 steps. Each request must
fit its signed step and pixel budgets. Worker preflight checks the profile
before claiming the job and repeats the same checks at dispatch.

After a media worker rollout, qualify both profiles with encrypted requests.
Verify the returned PNG and the step count in each authenticated terminal
receipt. A successful reservation or transport connection alone cannot
establish that the worker accepted the requested profile.

## Capacity, overload and automatic recovery

AMD endorsement certificates and the current CRL accompany each CPU report as
untrusted public collateral. The measured collector coalesces their downloads
in a private RAM cache for at most 60 seconds, keyed by chip/TCB. Every verifier
still authenticates AMD's exact root, chain, signatures, validity dates, CRL,
firmware and the fresh nonce/workload/key/GPU/TLS binding. Accepted proof expiry
is capped by the earliest manufacturer certificate/CRL expiry as well as the
existing GPU/statement/policy limits. No prompt, response, account, request nonce
or private key enters this cache. This avoids an AMD KDS download storm when
independent customers connect to the same CPU.

The worker stores signed receipts before attempting delivery. Each controller
has its own outbox. The retry loop processes up to 32 eligible receipts per
pass with four concurrent deliveries. A failed or interrupted delivery backs
off for 15 seconds, doubling up to 240 seconds. Restart clears the in-memory
delay and retains the committed file. The same signed receipt can reach the
controller again after a lost acknowledgement, so settlement must remain
idempotent.

The guest relay streams request bodies to the worker in chunks of at most
64 KiB. Its exchange limit remains 288 MiB for both ciphertext formats.
The relay allows 1 KiB for an attestation challenge, 16 KiB for admission
or maintenance, 64 KiB for control and no body for health checks. Four
control slots and four slots for health checks remain separate from the
sixteen exchange slots. An exchange owns its slot from start to end. The other
routes take a slot only while the worker answers them: the relay first reads
the complete request and later delivers the buffered answer without a slot, so
slow connections cannot keep others from evidence, admission or health checks.

Every wait on a client has a limit:

| Wait | Limit | Result |
| --- | --- | --- |
| complete request headers, or an idle connection | 120 seconds | closed |
| body of the control routes | 15 seconds in total | `408` |
| next part of an exchange upload | 30 seconds | `408` |
| complete exchange upload | 150 seconds | `403` |
| client that takes no response data | 60 seconds | closed |

An upload may be slow while it keeps moving. A request proof is valid for at
most 120 seconds, so an upload that reaches the total limit could not be
accepted. It gets the same `403` as one that the worker refuses for an expired
proof.

The worker still materializes bounded ciphertext for authenticated processing.
When it is not admitted or is under maintenance it discards the body before
answering, so the client receives that `503` instead of a relay failure.

The collector has two FIFO slots shared by public verification and renewal.
A virtual-time scheduling test models four simultaneous public checks followed
by a renewal. With each slot occupied for 14.3 seconds (the historical full
transport setup time below), the public checks finish within 28.6 seconds
and renewal waits 28.6 seconds and finishes at 42.9 seconds. These fit the
70-second client timeout and normal 90-second renewal margin in this model.
Vendor latency and host capacity require separate deployment measurements.

Concurrent admission preparation waits within the bounded control ingress.
The worker reuses its own successful full appraisal only when that appraisal
covers the entire newly signed lease. Client lease expiries align to ten-second
boundaries without shortening request coverage. A lease that would outlive the
verified evidence forces full fresh appraisal. Each customer's independent
CPU/GPU verification and request/grant/response checks remain enabled.

The capacity branch reserves a chat's trusted tokenizer count plus its maximum
output tokens, within the signed admission budget. The physical engine remains
limited to four sequences, a 32,768-token context per chat, and 65,536 total
reserved tokens. Long chats can therefore reduce simultaneous generation to two.
Image jobs have one image lane and share the global sequence/token budget.

At most twelve validated requests wait in private RAM for up to 30 seconds
and never beyond their request deadline. Each authenticated account can own up
to nine active or waiting jobs on one worker, subject to the controller's
plan limits. The oldest request that fits capacity runs first. A
waiting image cannot block an otherwise runnable chat. Requests are claimed
only after all resources are owned. A disconnected active request drains inside
its original allocation until the engine actually completes; its output is
discarded and no completion is delivered. Other customers keep running. A
queued disconnect releases its waiting ticket before claim. Unknown engine
ownership and execution failures still quarantine the complete worker;
accounting failures quarantine their issuing controller. A full
queue or queue timeout returns an
E2EE request-bound refusal, with clean EOF, without an inference claim, output,
or charge. The account controller separately admits up to 100 image tickets
for up to 30 minutes when image queueing is enabled, and up to 60 video tickets
for up to 70 minutes. These waits precede execution authorization. The controller
stores routing and ownership metadata for those tickets. Workers keep
queued payloads, images, prompts and outputs in protected memory. An ambiguous
exchange ends the attempt without a replay. Account fairness depends on
platform-issued account-bound grants. Local operator admission is scoped to
operator use.

`/livez` reports worker/ledger health independently of admission lease expiry
and of a controller that is temporarily suspended.
The guest supervisor checks all child processes plus text, image and worker
liveness. A process exit or three failed checks causes complete shutdown and
key destruction. It never replaces a single engine behind an existing worker.
Evidence/admission/liveness have ingress capacity separate from inference.

Verda CVMs require API Shutdown/Start to obtain a fresh measured boot; an
in-guest reboot cannot recover them. `scripts/verda_watchdog.py` runs outside
the GPU VM with a pinned instance UUID/IP, public release/model/publisher pins
and cloud credentials. It holds no publisher or grant-issuer private key. It
fully verifies public CPU/GPU/workload evidence, pins the CPU-bound TLS leaf,
and checks liveness. Vendor/appraisal failures are indeterminate and do not
authorize power actions. Three unavailable observations trigger recovery.
The TLS-pinned liveness probe consumes the complete small response, capped at
16 KiB after its status line, before closing the connection. This prevents unread
application data during TLS shutdown from turning a healthy response into a
false outage. The response deadline and exact bound TLS certificate still apply.
By default the watchdog resolves `axiom-direct-verify` on its executable path.
To pin an installation, supply a `verifier` object containing exactly `binary`
(an absolute executable path) and `binary_sha256` (64 lowercase hex digits).
The watchdog checks this pin at startup and again for each appraisal.

Each boot gets 20 minutes by default to load its models and start its engines.
For a larger inventory, set `startup_grace_seconds` in the watchdog's worker
configuration to cover its measured cold start (up to three hours). A
verified healthy probe ends the grace period immediately. Recovery is limited
to three cycles per hour. An unresponsive graceful shutdown gets one force shutdown
after two minutes. Every power intent is persisted before its single API
submission, and subsequent transitions require observed provider state.

The measured loader retains the stock first-boot fallback. Admission commits
the exact candidate and permits three subsequent recovery starts, resetting on
each newly admitted boot. Repeated startup failures fall back to stock rescue
and require operator intervention. The host-side counter affects availability
only: root integrity, launch measurement and fresh CPU/GPU/key verification
still decide whether inference is allowed. A cold start copies about 45 GiB
of public weights into private RAM for the chat and image worker, or 56.70 GiB
(60,883,611,791 bytes) for the image and video worker. Historical full downloads for the chat and
image worker took about ten minutes. A second ready, independently attested worker can
serve requests while the first recovers.

On a small boot disk, operators can seed an additional ext4 data volume with
the exact public model files from the workload lock. The required layout is
one regular file at the volume root per SHA-256, named by its lowercase hex
digest. Attach it as the first additional disk (`/dev/vdb`) and give its
filesystem the label `AXIOM-MODELS`. The measured loader mounts it read-only
with journal replay disabled. Each file is copied into private RAM and checked
against its signed size and hash before use. For missing or invalid objects
the worker tries its ordinary boot-disk cache and the pinned model sources.

Before staging, manually shutting down, or changing boot artifacts, create
`maintenance` in the watchdog state directory and confirm the watchdog reports
maintenance. Remove it only after the intended boot is independently verified.
Either the `blocked` sentinel or the persisted blocked phase stops power
actions. Investigate and restore the instance, stop the watchdog, then run
the same command with `--recover`. It requires a running instance, fresh
verified health and no maintenance marker. It resets consecutive failures,
retains the hourly restart count and clears both blocking records without
submitting a power action. Retry this command after interruption, then restart
the watchdog. Leave the state files under watchdog control. For planned
maintenance of an admitted candidate, use the publisher-approved `boot-stock-next`
transition below, then one provider Shutdown/Start after customer work drains.

The watchdog must run on an always-on host for unattended availability. A Mac
LaunchAgent is useful for development but only runs while the Mac is awake and
the user is logged in. Provider host loss, deletion, exhausted credit, or unavailable
capacity still require replacement infrastructure; the watchdog never deletes
instances or disks or silently selects another machine.

The production watchdog is the `axiom-verda-watchdog` Docker container on the
**production API server**. Its independent Compose project is
`axiom-production-monitoring`, configured privately in
`/etc/axiom-verda-watchdog/compose.json`. Public operator source is pinned under
`/opt/axiom-verda-watchdog/scripts`; configuration and the Cloud API credential
stay under `/etc/axiom-verda-watchdog`, and persistent state stays under
`/var/lib/axiom-verda-watchdog`. The container runs as a dedicated user with a
read-only root filesystem, bounded resources and logs, and `unless-stopped`
restart behavior. Publisher and grant-issuer private keys are not mounted.
Backend deployments do not recreate this separate monitoring project.

Use `/var/lib/axiom-verda-watchdog/maintenance` on the production API server for
the maintenance procedure above. Confirm the container reports `maintenance`
before a manual power operation. Before enabling recovery after a host handoff,
confirm the previous watchdog service is stopped and disabled; an unreachable
machine is not proof that its recovery loop has stopped. Keep the production
watchdog in maintenance until the handoff and intended GPU boot are verified.

## Current deployment and verified results

On 2026-11-16 production moved to generation **18** / permanent policy **25**
with the uncensored image LoRA temporarily disabled. Generation, editing and
regeneration use the base model, including older clients that send
`uncensored: true`. The measured engine skips the adapter loader and rejects
runtime policies that try to re-enable it. Its verified model inventory retains
the artifact so installed client model pins remain compatible.

The deployment digest is
`c5255faf165a4d0e702de625347074b68491735ea8c18634d800379fbdbbd6bb`,
with SNP measurement
`8ac20268a265f88a9c707cff2f16771c8b23bf0df5de03bba765fd00b64b1e67bb4bfcc80e3e84bae1742e6e8b5b42ef`.
Its measured source is `04eba84e2ed67dad26ad72689135dafa6a24f3f3`, with source
inventory SHA-256
`6783b04ed7f805b67887d0c1c37db1149e94f0a97f6d806cc4858ad8e1fed102`.
The model manifest remains
`70f4574bcec58ecc53c5e30680eaed1b29423de013ad743474781252fefeb4fe`.

Fresh independent AMD/NVIDIA/workload verification passed before admission;
the separate production-server probe also verified the live CPU-bound TLS key.
Both controllers are healthy with admission enabled, signed policy 25, and
renewing leases for the same generation-18 boot. Their concurrent security
update image and runtime environment, including publisher and verifier pins,
were preserved; only the GPU policy floor and approved release files changed.
Live encrypted chat, a 2048-square legacy tagged image request and a
2048-square reference edit authenticated and settled on this boot.
The [LoRA-pause qualification record](qa/generation18-lora-paused-production-2026-11-16.json)
records the exact deployment, image digests, test scope and admission state.

The production API server's `axiom-production-monitoring` project now pins
deployment `c5255faf…d6bb` / policy 25. Maintenance is removed; its normal loop
reports `healthy`, with no automatic restarts during qualification. Generation
17 and stock recovery boot files remain preserved under
`/var/lib/axiom-release/history/generation17-before-18-20261116`. The already
revoked generation-16 image and one verified public model-cache artifact were
retired for upload space; their metadata was retained. The production host was
not rebooted. The local Desktop native runtime was rebuilt with a base-only
image policy; no new Desktop or CLI release was published, and the public
0.1.22 release catalog is unchanged.

### Earlier generation 17 activation

On 2026-11-16 production moved to generation **17** / permanent policy **24** at
`https://worker.axiom.stream:8443`. The deployment digest is
`aaa59ec94b2634132b069292f194a837b39ee68ddfdbaf0b9e6b9873e2880d0a`,
with SNP measurement
`2d7d45626b9cf0594559654a8defb4ff442a8d3a8dee6ad1e6315e176c8b9e59e69987bf3ad4dce39d3b78af9bc6e25c`.
Its measured source is `ba2e6e4d3a9f9c9256c674eb667193b435191441`, with source
inventory SHA-256
`43bd217fb1f00e33a9cd63b3e6eee70f358f586d4f710527b945b342f20322bb`.
The model manifest remains
`70f4574bcec58ecc53c5e30680eaed1b29423de013ad743474781252fefeb4fe`.

Independent fresh AMD/NVIDIA/workload verification passed before admission.
Both the production primary controller and staging additional controller serve
signed policy 24 and the generation-17 manifest, and renew leases for the same
verified boot. Live encrypted chat and a 2048-square image authenticated and
settled through production gateway `v0.1.12` (generation 11). Image generation
relayed authenticated intermediate step progress and completed in about
17 seconds. The [production qualification record](qa/generation17-production-2026-11-16.json)
contains the accepted boot identity, image digest, progress observations and
service verification scope.

The production API server's independent `axiom-production-monitoring` Compose
project now monitors deployment `aaa59ec9…0d0a` / policy 24. Its fresh hardware,
workload and pinned-TLS probe passed, maintenance is removed, and its normal
loop reports `healthy`. Monitoring source is pinned to
`170a99cff0e32c6227803b44ecc69e170390dc95`, including the bounded TLS-response
drain that prevents a successful health reply from being classified as an
outage during TLS shutdown. The operator explicitly authorized activation
while the legacy LAN monitor host remained unreachable. Provider audit logs
showed only the four planned power submissions; stopping and disabling that
legacy service remains unconfirmed.

Generation 16's public root and metadata were preserved under
`/var/lib/axiom-release/history/generation16-before-17-20261116`, together with
the stock recovery boot. Only hash-verified public model caches and obsolete
boot candidates were evicted for upload space. Policy 24 revokes generation 16;
recovery to a different approved workload requires a new signed policy, rather
than lowering the client's observed policy floor. This services rollout did
not publish Desktop or CLI installers; the public native release remains
0.1.22 with the same release-catalog digest.

### Previous production qualifications

On 2026-11-09 the production GPU moved to generation 15 / permanent policy
sequence 22 (deployment `54af3acfad3c169bbe5fa6035c57f1096699ae31d3d2d8f2a98630fc8e5decbb`,
measurement `e700b722…6446`). It keeps `https://api.axiom.stream` as its primary
account controller and adds `https://api-staging.axiom.stream` as an additional
controller, so staging shares the production GPU. The maintenance window ran
07:34–07:54 UTC (shutdown to worker liveness). Independent attestation reported
`hardware_verified` and `workload_binding_verified`; both controllers hold
renewing leases; a staging chat and a staging DeepSeek→image request settled
only with the staging ledger. Both backends serve policy 22 and the release
manifest, and the watchdog pins this deployment and policy. On the rental,
generation 14 is archived (hard-linked image) under
`/var/lib/axiom-release-history/g14-s21-before-additional-controllers`; the
revoked generation 12/13 images were deleted to make upload space (metadata kept).
Clients that have seen policy 22 refuse generation 14, so rollback means a new
release. This and the records below describe previous generations.

Production previously used generation 13 / permanent policy sequence 20 at
`https://worker.axiom.stream:8443`, with account authorization from
`https://api.axiom.stream`. Its deployment digest is
`8153d3ba60fa14e3491a7f2d74d054b4f3c4f63bdf883ee1cc801300e7cde5ba`;
the measured workload source remains `70909982dc978035ffd120c5c47aba6cc9f9f127`.
The policy has explicit `expires_at: null`; fresh independent CPU/GPU/workload,
nonce, key and response checks remain mandatory.

The browser at `https://auth.axiom.stream/chat/` uses the verified generation-6
gateway and the same account-authorized GPU. Encrypted chat, vision,
five-reference 1536-square images, saving, viewing and regeneration passed in
the hosted UI. Two accounts completed requests concurrently; other-account
access and zero-credit dispatch were denied, and replayed receipts added no
second charge. Twelve metadata-only reservations were admitted, the next got
HTTP 429 with Retry-After, and all twelve were cancelled without inference or
balance changes. The final API startup guard was installed after a fenced
zero-request drain and is healthy. The enabled external watchdog now verifies
the production origin and policy 20; its private Cloud API credential stays
outside the GPU. The account issuer private key stays on the service.

Signed Desktop and AxiomCLI 0.1.18 are published at `https://axiom.stream/downloads`,
with the signed public feed identifying native source `5d520d672b2303f15fbd14ee0862c28ad5af9154`.
Discovery combines four NEAR models, seven Tinfoil models and AstreaAI. The
actual downloaded Mac package verified all twelve offerings and completed
encrypted requests with each provider using its bundled configuration and
verifier. The public browser passed the same three-provider checks against
gateway `v0.1.6`, generation six, source
`dafefddf7e5044277954091cdfe2fcd8c9dfe16e`, image
`sha256:54b4df478373912390225b2d1f918d019660fc2191fdda41cacb93f9d5fec081`.
The [mixed-provider record](qa/provider-catalog-production-2026-11-05.json)
identifies the catalog, browser request-control and verified-completion fixes,
fresh gateway proof and actual distributed-byte acceptance.
All eight installer records and public lengths were independently checked; the
publisher verified both complete mirrors. Installed Mac launch passed on Intel
and Apple Silicon, and retained signed Windows bytes passed x64/ARM64 installation.
The actual Mac package completed encrypted production inference using only its
bundled verifier and automatic public configuration in an isolated QA profile.
The unpublished 0.1.16 candidate was superseded after a relative bundle-path error.
The earlier reviewed assembly tag `v0.1.17-packaging.3` established insertion of
complete signed runtimes after the universal merge, preserving their exact
inventories and nested plist bytes. The normal 0.1.18 release retains that
assembly behavior. The permanent workload policy is unchanged.
The [production record](qa/direct-astreaai-production-2026-11-05.json) identifies
the precise completed scope and limits. The single shared GPU was drained out
of staging before production enrollment; redundant ready capacity and sustained
customer throughput remain separate work.

### Prior generation-12 operator qualification

Generation 12 / permanent policy sequence 18 was qualified at `203.0.113.10:8443`
on instance `a4ff5f03-e65d-4dbb-9162-e51531bad6ca`, using logical origin
`https://axiom-worker.invalid:8443`. Its launch measurement is
`368b74af7147ae7b5dcdcf89707e62217c08b9af1ad74afedf46afbf25920ba2d8953c0e81f9d8871b9b9ab193c0631d`.
The measured source is `b42c988`; the native client source is `9fd7ac4`.

Four independent clients completed authenticated requests with distinct matching
canaries. A burst of 14 independent clients produced eight authenticated
completions, two authenticated full-queue refusals, and four authenticated queue
timeouts. There were no attestation failures or mismatched successful canaries.
The isolated Desktop account displayed the authenticated busy result with
Thinking On and its verified-TEE badge. Active disconnection drained under its
original allocation; another customer completed on the same boot. The normal
image path retained five ordered references, the 1536-square default and
Thinking On with authenticated completion.

A controlled VM power-off was recovered by `axiom-verda-watchdog.service` on
`builder@192.0.2.10`, enabled at boot with user lingering. It detected the failure
and submitted Start without a Mac start action. The new boot had different boot,
encryption and signing keys, passed fresh full verification, and completed a
new encrypted request. Start was submitted 85.6 seconds after the forced failure;
model loading and readiness took another 548.4 seconds (633.9 seconds total).
That historical LAN deployment stored only the Cloud API credential there,
with state under `/home/builder/.local/state/axiom-verda-watchdog`;
publisher/issuer private keys remained on the operator Mac. Production monitoring
now lives on the production API server as described above. The earlier LAN
service must be stopped and disabled before the production recovery loop is
enabled. Monitoring remains independent of a temporary image builder.

The [capacity and recovery qualification record](qa/direct-verda-capacity-recovery-2026-11-04.json)
contains the signed release/policy/boot receipt, per-request results, limits and
recovery evidence. It qualifies the private operator connection. Production
account-owned grants/routing and signed installer enrollment remain rollout
gates. Cold model loading takes about nine minutes, and the first generation
can take an additional roughly 24 seconds of kernel warmup. A warmed request
in this run reached first text in 2.6 seconds. Redundant ready workers are needed
to serve through a complete VM recovery.

## Earlier release qualifications

Generation 9 / policy sequence 14 was qualified at `203.0.113.10:8443` on instance
`a4ff5f03-e65d-4dbb-9162-e51531bad6ca`, an on-demand
`1RTXPRO6000.30V.CC` in FIN-03. Clients retain the logical HTTPS origin above
and route it with `connect_ip: "203.0.113.10"`. The endpoint requires
authenticated protocol requests. Use the native operator client or the explicit
Desktop connection below.

**Release approval has no expiration date.** The signed policy explicitly has
`expires_at: null`. It stays approved until the operator replaces or revokes
it. The per-boot, CPU-bound TLS certificate also has no operational expiry
deadline. Fresh attestation and short request/admission lifetimes continue to
be checked automatically for each request; no weekly policy or TLS renewal is
required.

The real measured guest passed fresh independent native attestation under
policy 14 on 2026-11-03 UTC. Hardware and workload/key binding verified against
the locally calculated launch measurement
`f427dac97ad36ef9cdf35d21a60586ad52e058282a7593d76adfd5bcdd5bc42807ec36c53290cc5ff20ee3403d315f43`.
Its signed capabilities are `chat`, `image`, `tools` and `vision`. New images
default to 1536×1536 square. The encrypted image request supports up to five
ordered references, with authenticated input-pixel usage and full PNG output
validation. A normal composer request with no size arguments produced a
1536×1536 image and an authenticated final reply; the image operation took
12,014 ms. Qualification uses a fresh account in a separate named QA profile,
without opening the operator's existing conversations.

Five attached references produced an authenticated 1536×1536 image in
30,041 ms. Editing that generated image with one reference took 8,758 ms;
the original five-reference Regenerate action preserved the exact source IDs,
their order and output dimensions, completing in 21,657 ms. Thinking stayed On.
The signed release, policy, boot-build receipt, image hashes and test results
are in the [reference-image qualification record](qa/direct-verda-reference-images-2026-11-03.json).

A fifth live case attached five references and omitted all size/aspect arguments.
It also produced 1536×1536 (21,768 ms), verifying that a smaller reference does
not reduce the default output size. This final sizing correction is client-only;
the approved generation-9 guest and policy 14 remain the same.

On generation 8, a normal Desktop composer request displayed an authenticated
1024×1024 image and then invoked `view_image`. Image execution took 9,539 ms.
A separate normal chat with Thinking On,
335 seconds after the initial proof, produced its first visible text in
1,788 ms and authenticated completion in 1,893 ms. The renewed proof predated
that request, confirming background preparation after idle time. Admission
exercised the guest's own full verifier and committed the approved boot
selection. The signed policy, release, boot-build receipt, timings and response
receipts are in the [tools and latency qualification record](qa/direct-verda-tools-latency-2026-11-03.json).

The exact checkpoint remains
`munekazu/Huihui-Qwen3.8-27B-abliterated-FP8`, revision
`badcb1961b646b3bdf1fc9ebdd9727826a55a48f`. The app identifies it as
**Qwen3.8 Uncensored** and applies its bundled uncensored model policy. Vision
delivery and response authentication passed on generation 7, but both six-digit
OCR canaries misread a digit. Color ordering and shape count passed, including image context
retention. Exact OCR accuracy is not qualified by these results.

The [generation-7 vision record](qa/direct-verda-vision-2026-11-03.json),
[generation-6 permanent-policy record](qa/direct-verda-permanent-policy-2026-11-02.json),
[policy-9 record](qa/direct-verda-2026-11-02.json) and
[earlier signed receipts](qa/direct-verda-completions-2026-11-02.json) remain
historical records of previous deployments.

On this operator workstation, run from the original workspace root:

```sh
cd .local/direct-snp/worktree
target/release/examples/direct ../client-attest.json
target/release/examples/direct ../client-chat.json
target/release/examples/direct ../client-image.json
```

The configurations now require policy 14 or newer and pin the updated
independent verifier. They and the private issuer key remain outside tracked
source. The image configuration writes to
`.local/direct-snp/verified-image.png` under the original workspace. Each new
request requires sufficiently fresh evidence covering its full deadline;
the archived results are historical snapshots.
SSH is intentionally unavailable in the approved guest.

Admission rejected several otherwise valid operator leases before inference
dispatch. The exact same signed lease was subsequently accepted; the
underlying guest rejection cause was not established. The native client now
allows at most three admission attempts, with one- and two-second waits.
Each attempt repeats the guest's full checks. Both encrypted operations passed
with the updated client; inference requests are sent once.

All three disks affected by the earlier zero-balance deletion have been
restored and are preserved detached: the original 70 GB OS disk, original
100 GB data disk, and repaired 70 GB OS clone. The current VM uses its own
50 GB OS disk. The clone's filesystem UUIDs duplicate the new stock OS, so
keep it detached during boot. No publisher or issuer private key was placed
on a rental disk. Only this one compute instance remains. Compute is billed
at USD 2.7244/hour, with storage billed separately.

The earlier policy-8 startup failed because locked FlashInfer tried to create
`/root/.cache` on the read-only root. The measured loader supplies
`HOME=/run/axiom-home` and `FLASHINFER_WORKSPACE_BASE=/run/axiom-cache`.
Policy 9 first qualified both complete engines and encrypted inference; policy
10 replaced that timed approval with permanent approval. Policy 12 authorized
the vision-capable guest; policy 13 retains permanent approval and authorizes
the measured guest with authenticated tool calls. Policy 14 authorizes the
larger image output and five-reference request path.

## Open Astrea AI Desktop

### Account-authorized staging

The staging implementation supports a separate account controller selected with
`scripts/direct_deploy.py --controller-origin https://api-staging.ai.astrea.systems`.
Its issuer public key is part of the measured worker authority. Generate a new
service issuer on the staging server; distribute only its public key to the
trusted build and clients. The existing release publisher remains local. Neither
publisher credentials nor an operator's private issuer key belong on a client,
gateway, GPU guest or unrelated host.

The measured `account_controller` mode registers fresh full SNP/NVIDIA evidence
and schedules successful lease renewals 90 seconds before lease expiry (clamped
to 1–120 seconds, with a 20-second retry interval on failure). It claims execution only
after the private tokenizer and bounded scheduler admit the request. Claims
revalidate the grant's parent account session; a definitively fenced, unclaimed
request does not affect another customer's work. A claim that the controller
does not answer never reaches the engine. The worker reports that attempt as
failed, repeating an unanswered report for about two minutes, and keeps serving.
The controller releases an attempt it never hears about shortly after its
deadline. Signed receipt metadata is queued in private RAM and sent
to the durable controller ledger, with the verified client able to reconcile the
same receipt. Identical receipts settle once; inference is never replayed.

### Sharing one GPU between production and staging

`prepare --additional-controller https://api-staging.ai.astrea.systems=<issuer key>`
measures a further account controller into the worker configuration (at most
three, account-controller mode only, origins distinct from the worker and each
other). Each controller has an independent registration/renewal loop, lease,
claim ledger and private receipt outbox. A grant is accepted only from the
configured controller whose key signed it *and* whose origin it names, so
controllers that share an issuer key still settle separately; it is claimed,
cancelled and settled only with that controller. Registration and renewal remain independent background
loops for each controller; a failed renewal never extends its signed lease.
Request-status polls run separately from encrypted events, with a five-second
attempt timeout and two-second retry interval. Transport errors, HTTP 429 and
5xx preserve only the existing signed authorization. A healthy engine is not
retired for an account API outage.

The worker keeps these results apart:

- A request deadline, a customer cancellation or a refusal of one attempt ends
  that attempt only. The controller marks such a refusal with
  `detail.code=attempt_refused`.
- Any other definitive refusal, or an expired registration, suspends that
  controller. Its lease is dropped, no further grants are accepted, and its
  running work drains without authenticating success. Other controllers stay
  available.
- A local accounting failure quarantines that controller until the next boot.
- Engine failures and shutdown quarantine the whole boot. With separate media
  engines an unknown outcome closes only [that lane](media-worker.md#when-a-lane-stays-open).

A suspended controller recovers only through a new registration that the worker
starts after the denial, with a fresh challenge and complete evidence. A lease
presented to `/v1/admission`, a renewal, or a registration already under way
cannot reopen it, and work from before the suspension never resumes. The next
registration starts as soon as 20 seconds have passed since the previous one.
`/livez` stays successful while a suspended controller can register again,
because the account service checks it before registering a worker. If every
controller is still closed ten minutes after suspension, `/livez` fails and the
guest shuts down for a fresh boot.

Only the primary's first verified lease commits the boot. The
shared engine capacity is enforced locally, so concurrent controllers queue or
receive an authenticated busy refusal rather than overcommitting the GPU.

An installed Direct client can select `account` with the exact account API
`origin`, `issuer_key`, immutable `chat_price` and `image_price` snapshots, and
`maximum_charge_microusd`. This mode requires its signed-in account credential
and an empty `issuer_key_file`; it cannot fall back to operator signing. It keeps
the existing independent hardware/workload/key/TLS appraisal and sends message
ciphertext directly to that worker. The account API receives request limits,
account-owned reservations and signed usage, never message plaintext. Native
usage includes exact costs and distinguishes a verified receipt from confirmed
ledger settlement. These implementation checks do not replace live staging
qualification with independent accounts, image references, cancellation and
recovery.

The companion Desktop branch `feat/direct-verda` registers the measured worker
through the reusable `axiom_pool_client::direct::DirectClient`. It retains the
same independent verifier, boot/workload/model/key/TLS checks, encrypted grant
and response protocol, signed receipt and completion requirements as the
qualified operator client. It sends inference once. No provider API credential
or private signing key is copied into the renderer or the guest.

The customer-facing provider name is **Astrea AI**. Stable model/provider IDs
(including existing `astreaai` / `AstreaAI` compatibility identifiers) and
local profile paths retain their existing values so stored conversations continue
to select the same model. Cloud-specific deployment identifiers remain internal.

This connection currently issues free, locally signed operator grants with random
account/session identifiers. Its signed token/image receipts measure usage but
do not debit an authenticated customer balance. Paid rollout still requires
account-owned reservations, service-owned grant issuance, versioned prices and
idempotent ledger settlement. The backend pool schema also needs the current
reference-input pixel field, 36 MiB request bound and 2,359,296-pixel image limit
before that settlement path can accept the current receipts and reservations.
Native chat/image usage display
must preserve the full verified accounting metadata; a free image result marked
`settled` is not evidence of a customer debit.

Build the feature branch's native `axiomcli` and development Electron assets.
Prepare a private `desktop-direct.json` in the operator state directory by
selecting `origin`, `connect_ip`, `model_manifest`, `issuer_key_file` and
`verifier` from the installed operator configuration. Do not copy the CLI's
operation/prompt fields. Set `vision: true`, `tools: true` and
`image_generation: true` for the qualified generation-9 installation.
Keep permissions at `0600`. The verifier may be an
independently built, digest-pinned client revision; it does not replace the
verifier inside the measured guest or change its release policy.

With the existing isolated HTTPS account backend running, launch:

```sh
python3 scripts/direct_desktop.py \
  --state /absolute/private/direct-state \
  --desktop /absolute/feature-desktop-checkout \
  --account-state /absolute/private/axiom-dev
```

The launcher constructs a small environment without inherited preview settings
or cloud/registry credentials. The native sidecar receives only the local
configuration path. Its ordinary isolated profile still uses real account
authentication. Select **Qwen3.8 Uncensored** under **Astrea AI** in the app. Development builds retain
the existing version and do not publish installers.

This Desktop connection supports streaming text with a 32,768-token context,
up to 4,096 output tokens, and only the deployed worker's medium reasoning
template. Background titles use local labels. The legacy installation defaults
to `vision: false`. A vision installation sets `vision: true` only after installing
a digest-pinned verifier that returns `vision` from the freshly verified, signed
release capabilities. The native client checks this before reading the operator
key, admitting work or encrypting an image request. An old release cannot gain
vision from a catalog advertisement or the local flag alone.

Vision image bytes remain inside the request's encrypted payload. Uploads are
normalized locally to bounded static PNG/JPEG images within 1024×1024. The
worker decodes them again, checks their authenticated dimensions, and enforces
the exact signed `input_image_pixels` budget, without a separate image-count
or aggregate-pixel ceiling. Desktop and CLI allow ten uploads per submitted user
message; retained history and tool observations share the normal token/context
and encoded-byte budgets. Five generation references remain the per-call limit.
The tokenizer and generator receive the same multimodal content and medium
template. The signed terminal usage must match the originating image pixel
count. Empty image lists and zero input-image budgets retain the text protocol's
wire representation.

The pinned vLLM 0.32.0 engine requires a finite nonnegative image count:
[omitting it defaults to 999; zero disables the modality](https://github.com/vllm-project/vllm/blob/v0.32.0/vllm/config/multimodal.py).
`deploy/direct/engines.json` sets `image.count` equal to `--max-model-len`
(32,768), with an invariant test to keep both values aligned. Every valid Qwen
image contributes [positive visual tokens](https://github.com/vllm-project/vllm/blob/v0.32.0/vllm/model_executor/models/qwen3_vl.py),
so the token budget necessarily binds before this count. This is a context-derived
engine setting, not a conversation limit. Width/height profiling options and
`video: 0` remain unchanged. vLLM's [encoder profiler](https://github.com/vllm-project/vllm/blob/v0.32.0/vllm/multimodal/encoder_budget.py)
separately caps dummy items by the token/encoder budget, so it does not allocate
32,768 full-size dummy images. This source/configuration change requires normal
GPU deployment qualification; local regression tests do not exercise a live engine.

The qualified installation supports authenticated model tool calls through
the existing native tool permissions. Desktop image generation uses the same
attested Direct client, including image preview, save and regeneration. New
images default to 1536×1536 square, including reference-based generation with
no size/aspect arguments. Other supported aspect ratios use a
32-pixel grid within 2,359,296 pixels, with eight steps. Up to five ordered
references can come from attachments or generated images in the same
conversation. References are normalized to bounded PNGs before encryption,
rechecked in the worker, and counted in signed terminal input-pixel usage.
The image engine's result is bound to all generation parameters and ordered
reference bytes. Each engine generates a fresh 192-bit random namespace and
appends a checked 64-bit sequence to form each private job ID. Cancellation
never reuses a number. Across engine restarts uniqueness is probabilistic.
Both regular uploads and references apply image orientation before resizing
and remove the source metadata. The image LoRA is temporarily disabled for every chat model;
generation, editing and regeneration use the base image model.
Document uploads remain unavailable.

Each account-owned Direct provider shares its verified public proof and
CPU-pinned TLS transport across conversations and image operations. A
background task checks every 20 seconds and prepares proof and admission for
210 seconds, leaving 30 seconds of headroom above the normal request deadline.
Valid foreground cache hits do not wait for the background network request.
Both proof and admission must still cover the full new request deadline with
a safety margin; keys, grants and nonces are fresh for every inference.
A failed verification clears the cache. Worker transport errors invalidate
the matching connection only. Request validation, admission capacity, caller
cancellation and callback errors leave a usable connection available. After a
worker is replaced, a cached proof can therefore delay the switch until it no
longer covers a new request, at most 55 seconds for the normal 180-second chat.
Explicit Refresh invalidates it and dropping the account provider cancels
renewal. Inference is never replayed automatically.
The privacy report retains the proof's original local verification time.

For Direct clients, the installed `minimum_policy_sequence` is the floor for
each independent verification. A publisher update must preserve or raise that floor. The
application must save the updated configuration for the new floor to survive
a restart. An observed policy sequence belongs to the verified proof. When a
video or quality image outlives its proof, the renewed proof's sequence must
be at least the previous one. Observations
alone do not rewrite the installed floor. The separate Pool client also
raises its in-memory minimum after successful verification and shares that
value across clones. Constructing a new Pool client initializes the minimum
from its installed configuration.

The Rust clients and worker accept `medium` and `none` for chat reasoning.
The latter disables thinking on the medium template. Other modes return
`unsupported reasoning effort` before the client requests a reservation.
Thinking remains On for the user's normal chats. Initial verification and
admission still have startup costs: the transport check took 14.3 seconds to
prepare, and the first engine request after this boot took 22.2 seconds to
produce text. Subsequent transport canaries reached text in 261–263 ms with
Thinking Off solely to isolate setup overhead; the real Desktop Thinking On
result above is the relevant user-facing measurement.

The [historical vision qualification record](qa/direct-verda-vision-2026-11-03.json)
records authenticated image delivery, retained image context, the actual
generation/policy/launch measurement, native and protocol checks, and the
observed OCR errors. The [earlier Desktop text record](qa/direct-verda-desktop-2026-11-03.json)
records two authenticated turns on generation 6. Environment verification and
terminal reply authentication are recorded separately.

AMD's public collateral service can return HTTP 429 with `Retry-After: 10`.
The measured collector coalesces endorsement/CRL downloads in RAM and retries
public collateral GETs for bounded throttling or service failures. Independent
clients verify the supplied manufacturer's signatures, validity, revocation,
chip/firmware identity and their own fresh quote bindings. An unknown engine
execution still quarantines the complete worker; normal subscriber loss drains
inside the original allocation. The external watchdog performs fresh-boot
recovery. Clients cannot clear quarantine or replay inference automatically.

## Qualified target and prerequisites

- 30 virtual CPUs, AMD EPYC Turin, virtual CPUID signature `0xb00f00`.
- SEV-SNP v5 evidence at VMPL 0; debug and migration agents disabled;
  platform alias checking complete. The signed AMD policy fixes a firmware
  minimum and the independently installed AMD root.
- One RTX PRO 6000 Blackwell Server Edition, approximately 96 GiB GPU memory,
  GPU confidential computing enabled in production mode, developer tools off.
- Ubuntu kernel `7.0.0-38-generic`, NVIDIA open driver `595.91.07`, virtio root
  `/dev/vda1` and separate ext4 boot partition `/dev/vda13`.
  The trusted builder installs the kernel, precompiled module and NVIDIA
  userspace from the [Ubuntu archive snapshot](https://snapshot.ubuntu.com/)
  at `20261102T093000Z`. Ubuntu replaces older driver packages in the live
  indexes. The snapshot applies only to these two installation steps.
  Install the kernel first so the NVIDIA package can update its initramfs.
  When qualifying a new driver, review the kernel and module together with
  the userspace versions, then test a clean build and an attested GPU boot.
- Approximately 87 GiB guest RAM. The 44.94 GiB pinned model inventory lives in
  a 52 GiB private tmpfs; there is no swap or persistent prompt/output cache.
  Untrusted persistent storage may cache only public, hash-pinned model bytes.
- A tenant-controlled Docker host that can execute AMD64 Linux containers,
  Rust, and Python 3.12–3.14. The first build downloads roughly 20 GiB of engine
  software. Keep at least 60 GiB available in Docker and 20 GiB for local
  artifacts; a disposable 120 GiB builder disk avoids wheel unpacking peaks.
  Apple Silicon builds use emulation and take longer. An isolated Docker
  context can be selected with `DOCKER_CONTEXT`; no default context change is
  required. `--known-hosts /absolute/path/to/pinned-hosts` selects a dedicated,
  already verified SSH host-key file for all staging transfers.
- Root SSH access to the stock guest for staging, and Verda console/API access
  for **Shutdown, then Start**. An in-guest reboot does not select new boot
  artifacts on this provider. The approved guest intentionally has no SSH.

The current boot layout and CPU geometry are deliberately restricted to this
qualified instance. A different instance requires reviewing the profile and
independently recalculating its launch digest; do not enroll a digest copied
from an observed quote.

The original instance at `203.0.113.12` was initially preserved offline. Its first
activation failed before the measured loader ran: activation had created root
aliases and absolute targets on a separate boot filesystem. The repaired
layout has no root aliases and uses relative links inside `/boot`.
Verda rejected detaching its OS volume while merely offline (`Instance must
be DISCONTINUED to detach OS Volume`), so a clone was repaired on a temporary
CPU VM and used for the replacement CVM. The temporary CPU VM and its own boot
volume have been removed. The original GPU reservation and both original
volumes were retained. They subsequently moved to deleted storage when Verda
enforced the zero-balance shutdown; all three affected disks have since been
restored and preserved detached as described above.

A stock-image calibration on the replacement independently matched the
hardware-signed launch measurement using the known kernel/initrd, published
OVMF, exact append string, 30 vCPUs and virtual signature `0xb00f00`. This is a
check of measurement inputs; the stock OS is not an approved workload.

## Credentials and instance control

Keep real credentials in an owner-only file outside the build checkout. The
operator file in this workspace is `.local/direct-snp/.env.verda` (mode `0600`,
ignored by Git). `deploy/direct/verda.env.example` lists the supported field
names without credentials. The Cloud API and registry credentials stay on the
operator's computer; neither is needed in the measured guest.

```sh
providers/direct/.venv/bin/python scripts/verda_instance.py status \
  --env-file /absolute/private/path/.env.verda --ip 203.0.113.10
```

The helper requires an exact, unique IP match and sends a power action once.
Use `shutdown`, wait until `status` reports `offline`, then use `start`.
An accepted API request is asynchronous and is not proof of a successful boot.
The helper displays selected instance metadata and never prints tokens or
provider response bodies. It does not create, delete or discontinue instances.

## What the verifier establishes

1. `deploy/direct/trusted-builder.Dockerfile` builds the Rust binary and Linux
   userspace on the tenant's Docker host. Official OS/toolchain images are
   pinned by digest. The kernel and precompiled GPU modules come from signed
   Ubuntu repositories, Python wheels have locked hashes, and ComfyUI is pinned
   to a commit. No executable or root filesystem is copied from the rental.
   The release records the builder image ID, recipe hash and source inventory
   digest. The publisher approves this output; these records are provenance,
   not a claim that arbitrary Docker hosts are remotely attested.
2. The local builder seals a read-only squashfs root with a SHA-256 dm-verity
   tree. A custom initramfs embeds its root hash, public authority keys,
   release manifest and worker configuration. It replaces the stock startup
   path, requires integrity verification, disables interactive recovery, and
   starts no provider metadata or guest-exec agent. Disk corruption fails
   closed. Untrusted writable host storage is mounted `noexec` and read-only
   during service operation.
   The measured loader supplies a read-only resolver configuration and an
   explicit IPv4 readiness gate before attestation or model downloads.
   Unneeded systemd generators and host credential imports are disabled, so
   firmware-provided units, drop-ins, mounts, tmpfiles and automatic swap
   cannot replace the approved startup path. The supervisor requires no active
   swap and disables service core dumps.
3. The operator independently computes the expected SNP launch measurement
   from the published, pinned Verda OVMF image, locally built kernel/initramfs,
   exact command line, vCPU count, virtual CPU signature and guest features.
   The signed policy approves that digest, with a sequence floor, release
   generation, explicit permanent approval or optional expiry, and revocations.
   The verifier never treats an observed
   measurement as approval of itself.
4. At startup the guest verifies its own CPU/GPU evidence against the signed
   policy before enabling GPU use and loading models. Every pinned model
   file is checked by length and SHA-256, then the private model mount becomes
   read-only. The Rust worker checks the complete model inventory again before
   declaring its identity.
5. A fresh challenge is bound to the complete worker identity, its in-memory
   X25519 encryption and Ed25519 signing keys, the exact NVIDIA evidence, and
   the ephemeral TLS certificate through SNP `REPORT_DATA`. The identity
   includes the signed deployment digest, model manifest, origin and boot ID.
   The public collector accepts challenges; it exposes no arbitrary
   report-data or worker-key signing API.
6. The independent verifier validates the AMD signature, pinned certificate
   chain, chip/TCB extensions, collateral dates and revocation list. It obtains
   fresh NVIDIA NRAS v4 appraisal with claims v3, validating both JWT
   signatures, detached evidence digest, nonce, approved roots, secure boot,
   disabled debug, measurements, RIM/report signatures and certificate/OCSP
   requirements. Vendor/network failure rejects admission.
7. The first TLS request sends only a public challenge. After full evidence
   verification the client trusts the CPU-bound certificate, issues a short
   operator-signed admission lease, and uses the existing HPKE/DPoP request
   and authenticated response-frame protocol. The worker independently repeats
   full appraisal before accepting the lease. Output is released only after
   verifying the terminal and signed receipt. Rejected admission leases can
   be retried at most three times, with one-
   and two-second waits. Every attempt repeats the guest checks, before any
   grant or inference ciphertext is constructed. Inference requests are never
   automatically replayed after an ambiguous failure.

The publisher and issuer private keys stay on the operator's computer. Only
their public keys enter the image. Boot keys and TLS keys are newly generated
in confidential RAM; prompts, model state and results are not written to the
host disk. Engine logs are disabled in the approved runtime. Recent signed
accounting metadata is bounded and retained in private tmpfs.

The hardware/driver, AMD/NVIDIA firmware and attestation authorities, the
tenant's builder, publisher and client verifier remain part of the trust
assumptions. Availability, traffic sizes/timing, guest kernel vulnerabilities
and physical or architectural side channels are not eliminated by this
profile. There is no claim of formal verification or an external security
audit.

## Build and stage

Run from this branch's checkout. Keep state outside the source tree or in an
ignored directory; it contains the private operator keys. Do not commit it or
mount the whole state directory into a container. The example below prepares
a subsequent release on a stock maintenance boot or replacement guest; the
currently approved guest has no SSH. Existing policy-14 artifacts are already
uploaded and running.

```sh
uv sync --project providers/direct --extra build --group dev --locked
providers/direct/.venv/bin/python scripts/direct_deploy.py prepare \
  --ssh root@203.0.113.10 \
  --state /absolute/private/path/axiom-direct-state \
  --origin https://astrea-worker.invalid:8443 \
  --generation 10 --policy-sequence 15 --policy-lifetime 0
```

`prepare` creates local Ed25519 publisher/issuer keys on first use, records a
source inventory, builds in local Docker, seals the image, signs the release,
builds its initramfs and calculates the expected SNP measurement locally.
Only public files enter Docker. It uploads the public image and signed policy,
and generates `client-attest.json`, `client-chat.json`, `client-image.json`
and a digest-pinned verifier in the state directory. It leaves boot links and
the running guest unchanged. Reusing a state directory requires a higher
policy sequence; previous locally signed candidates are revoked in the new
policy. The example's generation/sequence must be increased for later releases.

The firmware file may be transported from the target, but its exact hash must
match the independently published Verda build:
`fea1855b6c983324246e6d3fb6642be200c0a38fd17b94884a45130ffb0b3a81`.
No trust is placed in the transport. Target layout inputs are strictly
restricted; arbitrary kernel command lines are refused.

If initramfs packaging needs correction after the root has been sealed, repeat
`prepare` with `--candidate /absolute/path/to/state/candidates/gN-sN-ID`.
The candidate must have a locally signed `local-oci` release and its original
source inventory. All sealed runtime inputs, authority keys, model inventory,
Docker recipe and CPU geometry must still match. Only the files explicitly
excluded by `root_inputs()` may differ: the loader/initramfs builder, operator
client and deployment tools, credential template, build-context exclusions,
documentation and tests. An origin revision is signed as a new deployment
and measured into a new initramfs; the root itself embeds only the immutable
authority, so its verified bytes can be reused.
The command reuses the exact signed root and original builder image, builds
the boot artifacts locally and independently measures them again. It never
imports a root from the rental. A successful previous preparation requires
increasing the policy sequence. The original release source hash identifies
the root build; `boot-source-inventory.json` and the signed
`boot-build-receipt.json` identify the boot revision, file hashes, builder and
expected launch measurement. The policy approves the final measured bytes.

Local preparation also supports `prepare --no-upload --boot-input-file ...`.
It needs no SSH target when the reviewed boot inputs and independently pinned
OVMF file are already local. It builds and signs artifacts and client settings
without contacting or changing a rental; `connect_ip` stays unset until an
upload selects a target. Increment the policy sequence when preparing again.
Use `--candidate ...` to retain a previously signed root after permitted boot
changes. Changes to sealed runtime inputs still require a fresh root build.

An interrupted transfer can be retried with `direct_deploy.py upload --ssh ...
--state ...`. This checks the existing signed policy and local artifact hashes
and recomputes the approved measurement before uploading. Large public files
use 8 KiB rsync block matching and an atomic rename, preserving the basis
image until completion. Allow one extra image of temporary space. The boot
remains unactivated during transfer.

For slow transfers, stage the public disk on a small on-demand CPU instance
before attaching it to a confidential GPU instance. A resumed candidate can
use `--boot-input-file /absolute/path/to/reviewed/boot-input.json`; this file
must exactly match the original candidate's qualified target geometry. It
describes the eventual 30-vCPU CVM, not the staging CPU. The build still occurs
locally, verifies the original signed root and all unchanged runtime inputs,
and independently computes the CVM measurement. A CPU staging VM cannot pass
SNP admission. Keep the stock boot selected while staging; validate the
prepared disk in a confidential VM before activating the measured image.

A deployment attempt on 2026-11-02 was evicted during upload. Verda's journal
recorded `evicted_by_on_demand`; the prepared OS volume survived detached.
At the time, the API advertised Spot capacity for this confidential SKU and
no on-demand capacity. The disk was completed on a CPU staging VM and then
reattached to a GPU CVM. The stable logical origin lets the operator change
`connect_ip` in the three local client configurations after replacement,
without changing the approved workload. Always require fresh full evidence:
new boots generate new worker and TLS keys. This does not prevent Spot
eviction or provide automatic failover.

`deploy/direct/prepare.sh` is a private-engine diagnostic/bootstrap helper for
the stock SSH guest. A snapshot of that guest is **not** an approved build.
`build_guest.py` and `build_boot.py` are run only inside the operator-controlled
disposable OCI builder, which may run on the Mac or the native LAN machine.
Never place a publisher key on the target to bypass this rule.

## Native x86-64 builder

The operator machine at `builder@192.0.2.10` has 32 CPUs and approximately 64 GiB
RAM. Its rootless Docker 29.9.2 installation is private to the `builder` account:
`/home/builder/.local/share/axiom-native-builder/axiom-docker`. The named user
service is `axiom-native-builder.service`; it is stopped after validation and
is not enabled at boot. The pinned trusted builder and worker images are
cached there with their original image IDs. No provider credentials or private
publisher/issuer keys were copied to this machine.

A real native resumption test rebuilt the measured initramfs using
`--builder-storage container`, returned the artifacts to the Mac, independently
calculated the SNP digest there, and signed locally. Test policy 11 was not
uploaded or activated. It is reserved in signed operator history; the next
production policy must now be **15 or newer**, after live policies 12–14.
Preparation checks current,
candidate and archived signed policies before allocating another revision.

Start the owned builder service, then keep an SSH Unix-socket forward open:

```sh
ssh builder@192.0.2.10 systemctl --user start axiom-native-builder.service
ssh -N -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes \
  -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/absolute/private/path/native-builder-known-hosts \
  -L /absolute/private/path/native-docker.sock:/run/user/1000/axiom-native-builder/docker.sock \
  builder@192.0.2.10
```

In a second local terminal, set `DOCKER_HOST` only for the build command and
select container-owned output storage. This avoids mounting Mac paths on the
remote engine and sends only public build configuration into containers:

```sh
DOCKER_HOST=unix:///absolute/private/path/native-docker.sock DOCKER_BUILDKIT=0 AXIOM_NATIVE_BUILD_JOBS=8 \
  providers/direct/.venv/bin/python scripts/direct_deploy.py prepare \
  --builder-storage container --no-upload \
  --boot-input-file /absolute/path/to/reviewed/boot-input.json \
  --state /absolute/private/path/axiom-direct-state \
  --origin https://astrea-worker.invalid:8443 \
  --generation 10 --policy-sequence 15 --policy-lifetime 0
```

The Docker client transfers the public source context. Root and verity outputs
return over the Docker API, and signing keys stay on the Mac. Staging and
activation still require the qualified rental's stock maintenance boot.
Stop the SSH forward and run
`ssh builder@192.0.2.10 systemctl --user stop axiom-native-builder.service` after
building. The ordinary local builder remains available with the default
`--builder-storage bind`.

## Activate, qualify and recover

Local preparation and upload stage the public source and candidate files.
A clean stock SSH guest also needs the activation interpreter. After upload,
run `bash /opt/axiom-src/deploy/direct/prepare.sh activation-runtime` on the
stock guest as root. This stage provisions Python 3.12.16 and installs the
hash-locked attestation dependencies in `/opt/axiom/attestation`. An existing
`dependencies` installation already includes this runtime. Activation checks
that the interpreter can import the required modules before staging boot links.

After inspecting the locally signed artifacts and completing the loader
checks, stage the boot links:

```sh
providers/direct/.venv/bin/python scripts/direct_deploy.py activate \
  --ssh root@203.0.113.10 --state /absolute/private/path/axiom-direct-state
```

Preserve a prior `previous-boot.json` alongside its release history before
activation. The link writer refuses to overwrite an existing rollback record.
Wait for a successful `boot_staged: true` result with the intended policy
sequence before restarting the VM.

Then use the Verda console/API to shut the instance down and start it. Keep
the same 30-vCPU geometry. Open only TCP 8443 for clients. Engine ports
10101/8080 and Rust port 8005 bind exclusively to guest loopback.

Model loading verifies fresh private copies on each boot. It prefers the
persistent content-addressed cache and fetches missing/corrupt objects from
pinned sources; compilation can still take several minutes. Port 8443 appears
only after the engines and worker are
ready. Check fresh attestation first, then test authenticated text and image:

```sh
cargo run --locked --release -p axiom-pool-client --example direct -- \
  /absolute/private/path/axiom-direct-state/client-attest.json
cargo run --locked --release -p axiom-pool-client --example direct -- \
  /absolute/private/path/axiom-direct-state/client-chat.json
cargo run --locked --release -p axiom-pool-client --example direct -- \
  /absolute/private/path/axiom-direct-state/client-image.json
```

The attestation result must report `workload_binding_verified: true` and the
expected deployment digest and policy sequence. An engine health check or a
raw NVIDIA report is insufficient. The example client verifies frame hashes,
binding and terminal accounting before printing text or saving the image.

On first entry, the measured loader restores the old boot symlinks before
mounting the protected root. After that restoration, a failed first boot can
return to the stock SSH system on the next Verda Start. Kernel or early storage
failures before that point require console/disk recovery. The first fully verified operator admission
re-arms the exact current measured image for later starts. `attest` alone
does not commit the boot; `chat` or `image` performs admission. This recovery
path changes only boot links on untrusted storage and cannot alter the
approved image or authorize an unexpected measurement.

The stock kernel/initramfs files are retained. The qualified layout keeps
`/vmlinuz` and `/initrd.img` absent; `/boot/vmlinuz` and `/boot/initrd.img` use
relative targets. Activation and admission use the same link writer, and the
loader restores this layout for recovery. `previous-boot.json` records the
original link targets.

For planned maintenance after admission, first create the watchdog's
`maintenance` sentinel. Use the native `direct` example with a copy of the
existing attestation client configuration: set `operation` to `boot-stock-next`
and `publisher_key_file` to the existing local publisher PEM. Keep the installed
publisher key, model digest, verifier digest/sequence floor, origin and optional
connect IP from that configuration. For example, run the already built client:

```sh
cargo run --locked -p axiom-pool-client --example direct -- /path/to/client-maintenance.json
```

The client verifies fresh CPU/GPU/release/TLS evidence before signing a
120-second approval for that exact worker/boot, encryption/signing keys, model
inventory, origin and deployment. The worker accepts only the measured
publisher authority and at most a five-minute lifetime. Admission and recovery
are serialized; the first accepted approval is consumed once per boot, closes
new dispatch for every controller, and prevents later lease renewal from
re-arming the candidate. Existing exchanges retain their original completion,
cancellation and settlement paths. Wait for customer work to finish before
power actions; maintenance does not cancel or replay it.

The fixed helper verifies the retained stock kernel/initramfs against hashes in
measured boot control, removes the candidate recovery marker and atomically
replaces each boot alias. A successful response is signed by the attested boot
identity and binds the approval nonce, `stock_next`, `admission_closed` and
`rebooted: false`. Only after checking that acknowledgement and draining work,
perform one provider Shutdown then Start. No endpoint reboots the VM. Stock is
an administrative recovery environment and cannot obtain a measured worker's
keys or admission. Stage and independently approve a new measured candidate
there before returning to inference.

A timeout, lost acknowledgement, failed helper or partial disk write leaves
this boot closed to new admission. Do not automatically repeat the approval or
power-cycle on an uncertain result: reconcile console/boot storage state first;
disk/provider recovery remains necessary when the retained stock files or
storage are damaged. The old timed four-boot crash-loop procedure is no longer
the planned maintenance mechanism. Existing admitted-boot retry counters remain
an availability fallback for unexpected failures, and never authorize keys or
workloads. This transition requires a newly built and approved measured guest;
source changes alone do not add it to an already running release.

## Hostname Cutover Runbook

Follow this phased sequence to migrate direct workers and installed clients onto
`*.ai.astrea.systems` hostnames without breaking SEV-SNP attestation,
sealed-root provenance, or active client availability:

### Phase 0 — Pre-cutover prerequisites (non-disruptive)

1. **DNS-only Cloudflare `A` records (`proxied = false`)**:
   Configure Cloudflare DNS-only (`proxied = false`) `A` records for
   `worker.ai.astrea.systems` and `media.ai.astrea.systems` pointing directly to
   each Verda CVM's IPv4 address (and `worker-staging.ai.astrea.systems` /
   `media-staging.ai.astrea.systems` for DNS-backed staging hosts). Workers bind
   directly on TCP `8443` with an ephemeral per-boot self-signed ECDSA P-384
   (`secp384r1`) leaf certificate whose SHA-256 digest is bound into SEV-SNP
   `REPORT_DATA` (`tls_certificate_sha256`). Cloudflare proxying (`proxied = true`)
   terminates TLS at the edge and breaks CPU-bound leaf verification and port
   `8443` direct exchange.
2. **Measured gateway egress prerequisite**:
   Deploy the measured `axiom-web-gateway` release configured to allow egress
   to `worker.ai.astrea.systems` and `media.ai.astrea.systems` **before**
   switching either worker's measured `origin`.
3. **Primary, legacy, and staging controller pre-flight (and enrollment gating)**:
   `crates/axiom-worker/src/direct.rs` requires the measured **primary**
   controller (`index == 0`) to admit the boot first before any
   `--additional-controller` (`index > 0`) registration loop can exit its
   `index > 0 && core.is_none()` wait and register. Before changing a worker's
   primary controller to `https://api.ai.astrea.systems`, verify on
   `https://api.ai.astrea.systems`:
   - Its active issuer key matches the primary `issuer_key` already sealed into
     the guest authority (`authority.json`).
   - It pins the same `publisher_key` and is configured to verify the target
     `release.json` / `policy.json` schema once enrollment opens.
   - Its registration, claim, and settlement endpoints respond directly with
     **zero HTTP redirects** (`reqwest::redirect::Policy::none()` in the worker).
   - It can issue valid short-lived admission certificates.
   - Legacy `https://api.axiom.stream` preserves its independent configuration
     and registration path (and if `https://api-staging.ai.astrea.systems`
     also shares a GPU, verify its issuer/publisher pins as well).
   - **Gate controller enrollment before boot**: Because an
     `account_controller` worker's background loops immediately call
     `/api/v1/pool/internal/challenges` and `/api/v1/pool/internal/register` on
     startup, **keep controller enrollment for the replacement origin
     paused/gated** (do not set `routes[worker_id].endpoint` to the new origin on `api.ai.astrea.systems` or `api.axiom.stream`, do not
     raise `minimum_policy_sequence`, and do not touch
     `GET /api/v1/pool/direct-config`) until Phase 2 Step 1 independent
     appraisal and live DNS+TLS verification pass.
4. **Check `root_inputs()` compatibility BEFORE draining production**:
   Do **not** weaken `root_inputs()` (`scripts/direct_deploy.py`). Worker
   `origin` lives in the signed release manifest (`release.json`), and
   controller origins (`controller_origin`, `additional_controllers`) live in
   measured `worker.json` (which also embeds `deployment_digest`);
   `deploy/direct/build_boot.py` copies both into the measured initramfs while
   `root.squashfs` embeds only immutable authority keys (`authority.json`),
   engine binaries/environments, and `models.json`.
   However, `prepare --candidate <prior>` requires exact equality between
   `root_inputs()` of `<prior>/source-inventory.json` and the current checkout.
   Because commits modifying Rust pool crates (such as
   `crates/axiom-pool-client/src/{direct,lib}.rs` and
   `crates/axiom-pool-protocol/src/direct_config.rs`) change `root_inputs()`,
   inspect `<prior>/source-inventory.json` **before** acquiring watchdog locks
   or draining a live worker and choose one of two supported paths:
   - **Path A (Initramfs-only `--candidate` reuse)**: Run
     `prepare --candidate <prior>` from a checkout at `<prior>`'s exact
     matching `root_inputs()` source revision using the original builder image,
     preserving `root.squashfs` and rebuilding only `release.json`,
     `worker.json`, `policy.json`, and the measured initramfs.
   - **Path B (Fresh sealed root from this updated checkout)**: Build, seal, and
     measure a fresh `root.squashfs`, verity tree, and initramfs from this
     checkout (omit `--candidate`, and increment `--generation` and
     `--policy-sequence`).
5. **Coordinate database-wide `worker_policy` across all CVMs & preserve prior state**:
   Understanding the controller database and guest runtime layout prevents
   accidental outages:
   - **Database-wide `worker_policy` counter**: In `axiom-platform`,
     `PoolStore.register` maintains a single global PostgreSQL
     `pool_counters["worker_policy"]` counter shared across **all** workers in
     that database (both the Worker CVM and Media CVM). If one CVM registers at
     `policy_sequence = N + 1` while a sibling CVM sharing that database is
     still renewing at `N`, the sibling's next renewal fails immediately with
     `"worker policy rollback"`. Likewise, registering a new boot with the same
     `worker_id` deactivates prior `pool_workers` rows for that `worker_id`
     (`active = False`, causing subsequent lookups of the superseded boot to
     raise `"worker admission expired"`).
   - **Shared-DB maintenance window vs isolated-DB overlap**: Separate local
     state directories do **not** isolate two workers sharing the same
     production controller database:
     - *Shared-DB production cutover (standard topology)*: Announce a scheduled
       maintenance window, drain **both** Worker CVM and Media CVM before either
       advances `worker_policy`, coordinate both CVMs onto a common target
       `--policy-sequence` (using separate per-CVM state directories at the same
       target `--policy-sequence`, or draining both until every CVM sharing the
       database reaches `>= worker_policy`), and verify both before reopening
       production client traffic.
     - *True zero-downtime overlap*: Requires an **isolated** controller
       database (e.g. a dedicated staging controller `api-staging.ai.astrea.systems`
       with its own database and `worker_policy` counter, or a separate parallel
       production environment) — never registering an experimental boot into the
       active production database while older workers still renew there.
   - **Runtime paths inside the measured guest**: `scripts/direct_deploy.py`
     writes `release.json` and `policy.json` to `/var/lib/axiom-release/` during
     stock SSH staging and copies `release.json` (plus `worker.json`) into the
     measured initramfs (`deploy/direct/init`). Inside the running measured
     guest, `axiom-worker` reads `release.json` from `/run/axiom-release/release.json`
     (from the initramfs—replacing `/var/lib/axiom-release/release.json` on host
     disk alone never updates an already-booted guest) and reads `policy.json`
     from `/run/axiom-host/var/lib/axiom-release/policy.json` (the host stock
     `/var/lib/axiom-release/policy.json` mounted read-only at `/run/axiom-host`).
   - **Backup prior state & stage client-config specs offline**: Back up active
     production `release.json`, `policy.json`, `previous-boot.json`, and prior
     candidate metadata outside the working state directory before running
     `prepare` (which places prior candidates/releases found in `state` into
     `policy['revoked_deployments']`). Keep per-API-origin
     `axiom-direct-client-config-v1` inputs offline until Phase 4.

### Phase 1 — Per-CVM watchdog isolation, stock transition, build & activate

Run this sequence for each CVM sharing the production controller database
(Worker CVM and Media CVM) inside the coordinated cutover window (or first run a
dedicated **staging-primary** qualification boot on an isolated staging DB/CVM
with `--controller-origin https://api-staging.ai.astrea.systems` using staging's
own state directory and sealed issuer authority before preparing the
production-primary image). Because
`scripts/verda_watchdog.py` monitors one pinned `instance_id`/`ip`/`origin`/
`deployment_digest`, loads its JSON config once at startup, and acquires an
exclusive `flock` per `--state-dir`, maintain **separate watchdog configs,
process/container instances, state directories, lock files, and `maintenance`
sentinels** for each CVM (e.g. `/etc/axiom-verda-watchdog/worker.json` +
`/var/lib/axiom-verda-watchdog/worker/maintenance` vs
`/etc/axiom-verda-watchdog/media.json` +
`/var/lib/axiom-verda-watchdog/media/maintenance`; single-worker hosts may use
`/var/lib/axiom-verda-watchdog/maintenance` for the worker CVM).

1. Create each CVM's `maintenance` sentinel and confirm each `axiom-verda-watchdog`
   process logs `'maintenance'` before changing VM power state.
2. Drain active inference on all CVMs sharing the production database, run the
   `boot-stock-next` maintenance transition above, issue Verda `Shutdown`, wait
   until `verda_instance.py status` reports `offline`, and issue Verda `Start`
   to enter stock SSH mode. Confirm controller enrollment (`routes[worker_id].endpoint`
   for the replacement origin) remains **disabled/gated** on the controllers.
3. Run `scripts/direct_deploy.py prepare` per CVM (using Path A `--candidate`
   from the candidate's exact matching source revision, or Path B fresh root
   build from this checkout), passing the **coordinated target `--policy-sequence`**
   across all CVMs sharing the same controller database:

   ```sh
   providers/direct/.venv/bin/python scripts/direct_deploy.py prepare \
     --ssh root@203.0.113.10 \
     --state /absolute/private/path/axiom-direct-state \
     [--candidate /absolute/private/path/axiom-direct-state/candidates/<prior>] \
     [--profile media] \
     --origin https://worker.ai.astrea.systems:8443 \
     --controller-origin https://api.ai.astrea.systems \
     --additional-controller https://api.axiom.stream=<issuer_key> \
     --generation <generation> --policy-sequence <coordinated-sequence> --policy-lifetime 0
   ```

   Use `--origin https://media.ai.astrea.systems:8443 --profile media` for the
   media CVM, and include `--additional-controller
   https://api-staging.ai.astrea.systems=<staging_issuer_key>` if staging also
   shares that GPU (noting that on a production-primary boot, staging as an
   additional controller waits until production primary admits the boot first).
   `prepare` stages `release.json` and `policy.json` onto the CVM's host disk
   (`/var/lib/axiom-release/`) and embeds `release.json` / `worker.json` into
   the new initramfs without touching controller routes or `direct-config` feeds.
4. **Archive the existing `previous-boot.json` alongside its release history** on
   the CVM before activation (`deploy/direct/activate_boot.py` refuses an
   existing rollback record).
5. Run `scripts/direct_deploy.py activate --ssh ... --state ...` and verify
   `boot_staged: true`, the expected SNP launch measurement, and the expected
   `policy_sequence`.
6. Perform the required **second** power transition: issue Verda `Shutdown`,
   **wait for observed `offline` status**, then issue Verda `Start`. (`activate`
   only stages boot symlinks and never shuts down the stock guest; issuing
   `Start` while running cannot trigger a fresh measured launch.) Because
   controller enrollment for the new origin is still gated, the worker boots and
   waits in registration retry without ratcheting `pool_counters["worker_policy"]`.

### Phase 2 — Independent appraisal & live DNS+TLS verification BEFORE controller admission

Do **not** open controller enrollment (`workers[].endpoint`), bump
`minimum_policy_sequence`, or publish `direct-config` client feeds until Step 1
succeeds on every target CVM:

1. **Independent hardware, DNS & live pinned-TLS appraisal (before controller enrollment!)**:
   With the replacement CVM booted and serving its staged `/run/axiom-release/release.json`
   and `/run/axiom-host/var/lib/axiom-release/policy.json`, set `connect_ip` to
   `null` in `client-attest.json` so real Cloudflare DNS-only `A` record
   resolution is exercised, and run independent attestation verification:

   ```sh
   cargo run --locked --release -p axiom-pool-client --example direct -- \
     /absolute/private/path/axiom-direct-state/client-attest.json
   ```

   Because `examples/direct` (`operation == "attest"`) fetches `/v1/attestation`
   with `danger_accept_invalid_certs(true)` and exits after `axiom-direct-verify`
   without opening a pinned TLS connection back to the worker, immediately follow
   it with a live DNS-resolved, CPU-bound pinned TLS handshake against `/livez`
   (matching `scripts/verda_watchdog.py` without `connect_ip` override):

   ```sh
   providers/direct/.venv/bin/python - <<'PY'
   import asyncio, base64, json, secrets, ssl, time
   from pathlib import Path
   from urllib.parse import urlsplit
   import httpx
   from axiom_direct.strict import decode_json
   from axiom_direct.verify import verify

   cfg = json.loads(Path("/absolute/private/path/axiom-direct-state/client-attest.json").read_text())
   if cfg.get("connect_ip") is not None:
       raise SystemExit("unset connect_ip so DNS resolution is tested")
   host = urlsplit(cfg["origin"])
   port = host.port or 443
   challenge = secrets.token_hex(32)

   async def main():
       async with httpx.AsyncClient(verify=False, trust_env=False, follow_redirects=False, timeout=15) as http:
           resp = await http.post(f"https://{host.hostname}:{port}/v1/attestation", json={"challenge": challenge})
           resp.raise_for_status()
           evidence = decode_json(resp.content, 8 * 1024 * 1024)
       accepted = await verify({
           "evidence": evidence,
           "nvidia": [],
           "context": {
               "challenge": challenge,
               "origin": cfg["origin"],
               "publisher_key": cfg["verifier"]["publisher_key"],
               "model_manifest": cfg["model_manifest"],
               "minimum_policy_sequence": cfg["verifier"]["minimum_policy_sequence"],
               "now": int(time.time()),
           },
       }, cfg["verifier"])
       expires_at = int(accepted["expires_at"])
       remaining = expires_at - time.time()
       if int(time.time()) >= expires_at or remaining <= 0:
           raise SystemExit("attestation appraisal expired before pinned TLS check; restart qualification with a fresh challenge")
       der = base64.b64decode(evidence["document"]["tls_certificate"], validate=True)
       ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
       ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))

       async def check_pinned_tls():
           reader, writer = await asyncio.open_connection(host.hostname, port, ssl=ctx, server_hostname=host.hostname)
           try:
               if writer.get_extra_info("ssl_object").getpeercert(binary_form=True) != der:
                   raise SystemExit("presented peer leaf certificate mismatch")
               writer.write(f"GET /livez HTTP/1.1\r\nHost: {host.netloc}\r\nConnection: close\r\n\r\n".encode())
               await writer.drain()
               if await reader.readline() != b"HTTP/1.1 200 OK\r\n":
                   raise SystemExit("unexpected /livez status over pinned TLS")
               while await reader.read(4096):
                   pass
           finally:
               writer.close()
               try:
                   await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
               except (TimeoutError, OSError):
                   pass

       await asyncio.wait_for(check_pinned_tls(), timeout=min(15.0, remaining))
       if int(time.time()) >= expires_at:
           raise SystemExit("attestation appraisal expired during pinned TLS check; restart qualification with a fresh challenge")
       print(json.dumps({"dns_tls_pinned": True, "origin": cfg["origin"], "deployment_digest": accepted["worker"]["deployment_digest"]}))

   asyncio.run(main())
   PY
   ```

   Confirm `workload_binding_verified: true`, AMD SEV-SNP v5 appraisal, NVIDIA
   NRAS v4 / claims v3 appraisal, expected `deployment_digest` and
   `policy_sequence`, and `"dns_tls_pinned": true` (if the appraisal expires
   before or during the pinned TLS handshake, restart qualification with a
   fresh challenge).
   - **Important**: Do **not** run operator-mode `client-chat.json`,
     `client-image.json`, or `client-media.json` against an `account_controller`
     worker—those files carry `issuer_key_file` and sign operator grants with
     `issuer = cfg.origin`, which `crates/axiom-worker/src/runtime.rs`
     (`verify_grant`) rejects when the worker is configured for account
     controllers.
   - If independent appraisal or DNS+TLS verification fails here, **stop without
     enabling controller routes**: while gated registration retries still insert
     and consume `pool_nonces` challenge records, `pool_counters["worker_policy"]`
     and prior active `pool_workers` admission records remain untouched.
2. **Open controller enrollment (primary first, then additional controllers) & verify leases**:
   Only after Step 1 passes on every CVM sharing the database:
   - Enable the replacement `workers[].endpoint` routes (`https://worker.ai.astrea.systems:8443`
     and `https://media.ai.astrea.systems:8443`) on the primary controller
     `https://api.ai.astrea.systems` (`index == 0`) first, then on additional
     controllers (`https://api.axiom.stream` and, if configured,
     `https://api-staging.ai.astrea.systems`, which both wait until primary
     admits the boot and initializes `state.core`), keeping live `direct-config`
     client feeds unchanged and delaying any controller `minimum_policy_sequence`
     bump until Step 3 and Phase 3 pass.
   - Verify directly on **primary first**, then on **every additional controller**,
     that all CVMs sharing the database have registered at the coordinated
     `policy_sequence` and hold active renewing admission leases with zero
     `"worker policy rollback"` errors (do **not** rely solely on `/livez`, which
     returns HTTP `200` on an idle boot even before an admission core exists).
3. **Account-authorized end-to-end inference & settlement (`direct-account`)**:
   Qualify authenticated inference, DNS-only routing (`connect_ip` omitted /
   `null`), and signed receipt settlement through **both**
   `https://api.ai.astrea.systems` and `https://api.axiom.stream` (plus
   `https://api-staging.ai.astrea.systems` if configured) using account-authorized
   configurations (`DirectClient::new_account`, `issuer_key_file` omitted, and a
   private `0600` bearer `credential_file`) via `examples/direct-account` and
   measured `axiom-web-gateway`:

   ```sh
   cargo run --locked --release -p axiom-pool-client --example direct-account -- \
     /absolute/private/path/account-qualify-astrea-api.json
   cargo run --locked --release -p axiom-pool-client --example direct-account -- \
     /absolute/private/path/account-qualify-legacy-api.json
   ```

   For the media CVM, exercise account-authorized image/video requests through
   `DirectClient::new_account` / measured `axiom-web-gateway` as well, and
   confirm end-to-end browser inference succeeds on both API origins before
   proceeding.

### Phase 3 — Watchdog config update, mandatory restart & maintenance release

1. Update that CVM's dedicated watchdog configuration (e.g.
   `/etc/axiom-verda-watchdog/worker.json` or the separate media watchdog config)
   with the new `origin`, `deployment_digest`, and `minimum_policy_sequence`.
2. **Restart or recreate** the `axiom-verda-watchdog` container/service for that
   CVM so it loads the updated configuration (`scripts/verda_watchdog.py` reads
   its config file once at startup), and confirm the restarted watchdog reports
   `'maintenance'` (proving the updated process started cleanly while still
   locked against power actions).
3. Verify `client-attest.json` and controller leases are healthy (`scripts/verda_watchdog.py`
   returns `'maintenance'` immediately without calling `probe()` while the
   `maintenance` sentinel exists), **then remove only that CVM's `maintenance`
   sentinel**.
4. Observe the next watchdog tick after removing `maintenance` and **require
   `'event': 'healthy'`** (confirming the watchdog's own TLS-pinned attestation
   and `/livez` probe succeeded against the reloaded configuration).

### Phase 4 — Per-API-origin `axiom-direct-client-config-v1` rollout & forward recovery

1. Only **after** Phase 2 and Phase 3 succeed, raise the configured
   `minimum_policy_sequence` floor on the controllers (matching the qualified
   deployment's `policy_sequence`) and sign and publish per-API-origin
   `axiom-direct-client-config-v1` documents to
   `GET /api/v1/pool/direct-config`.
   `DirectConfig::apply_signed_update` enforces exact `account_origin ==
   installed_account.origin` and `account_issuer_key ==
   installed_account.issuer_key` equality, so clients installed on
   `https://api.axiom.stream` reject documents naming
   `https://api.ai.astrea.systems` and vice versa.
2. Publish every required variant in the **API-origin × worker-profile ×
   client-version** matrix (`DirectClientConfigDocument` enables
   `#[serde(deny_unknown_fields)]`, so `axiom-platform` selects the matching
   versioned payload via `Axiom-Direct-Config-Version` / `Axiom-Video-Presets`
   request headers with monotonically increasing `sequence` and non-decreasing
   `minimum_policy_sequence`):

   | API origin | Worker profile | Client-version schema variants | Signed `origin` target |
   |---|---|---|---|
   | `https://api.axiom.stream` | `worker` (chat/vision/tools/image) | Legacy `v1`–`v4` variants served by API | `https://worker.ai.astrea.systems:8443` |
   | `https://api.axiom.stream` | `media` (image/video) | `v1` (base), `v2` (`+video_multi_aspect`), `v3` (`+video_presets`, `reference_webp`, `binary_exchange`), `v4` (`+image_quality_modes`, `image_ultra_enabled`, per-second `video_price`) | `https://media.ai.astrea.systems:8443` |
   | `https://api.ai.astrea.systems` | `worker` (chat/vision/tools/image) | Legacy `v1`–`v4` variants served by API | `https://worker.ai.astrea.systems:8443` |
   | `https://api.ai.astrea.systems` | `media` (image/video) | `v1`–`v4` variants as above | `https://media.ai.astrea.systems:8443` |
   | `https://api-staging.ai.astrea.systems` (when shared) | `worker` / `media` | Matching staging variants | Corresponding staging/shared worker origin |

   Sign each variant offline using `scripts/direct_deploy.py sign-client-config`:

   ```sh
   providers/direct/.venv/bin/python scripts/direct_deploy.py sign-client-config \
     --state /absolute/private/path/axiom-direct-state \
     --client-config-input client-config-for-api-axiom-stream-v4.json \
     --client-config-output direct-config-legacy-api-v4.json \
     --client-config-sequence <next-sequence>

   providers/direct/.venv/bin/python scripts/direct_deploy.py sign-client-config \
     --state /absolute/private/path/axiom-direct-state \
     --client-config-input client-config-for-api-ai-astrea-systems-v4.json \
     --client-config-output direct-config-astrea-api-v4.json \
     --client-config-sequence <next-sequence>
   ```

3. **Forward-moving recovery (gated registration & no sequence/policy rollback)**:
   Because `pool_counters["worker_policy"]` and client `minimum_policy_sequence`
   floors are monotonically non-decreasing (`worker_policy` accepts equal target
   sequences across sibling CVMs while rejecting lower sequences) and client
   `sequence` is strictly increasing, and `prepare` revokes prior deployments
   in the same state directory, never attempt recovery by re-serving an older
   `policy.json` or `direct-config` sequence. Instead, recover forward with the
   same enrollment gate:
   - First **pause/gate controller enrollment** (`workers[].endpoint` disabled or
     removed from the replacement origin) before booting the recovery CVM, and
     coordinate the higher target `--policy-sequence` across any sibling CVM
     sharing the same controller database so the sibling does not fail renewal
     with `"worker policy rollback"`.
   - Prepare, archive `previous-boot.json`, activate, and perform the two-step
     `Shutdown` -> `offline` -> `Start` transition on the replacement CVM with the
     higher `--policy-sequence`.
   - Run Phase 2 Step 1 independent `client-attest.json` + DNS-resolved pinned
     TLS verification **before** re-enabling controller `workers[].endpoint`
     routes (so a bad recovery boot cannot auto-register and ratchet
     `pool_counters["worker_policy"]`).
   - Then re-open controller routes (primary first, then additional controllers),
     verify `direct-account` inference/settlement and Phase 3 watchdog health,
     raise controller `minimum_policy_sequence`, and sign and publish a strictly
     higher `--client-config-sequence` document per API origin keeping
     `minimum_policy_sequence` at or above the highest floor already served.

### Phase 5 — Live qualification evidence gate (`ASTAI-8`)

Offline repository CI tests use synthetic fixtures and mocks and cannot prove
live CVM readiness. Capture and archive qualification records verifying every
row below for both production endpoints before closing `ASTAI-8`:

| Qualification check | `worker.ai.astrea.systems:8443` | `media.ai.astrea.systems:8443` |
|---|---|---|
| Cloudflare DNS-only (`proxied = false`) `A` record resolution | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Production routing without `connect_ip` override | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Fresh AMD SEV-SNP v5 appraisal & approved launch measurement | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Fresh NVIDIA NRAS v4 / claims v3 appraisal | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Bound ephemeral ECDSA P-384 TLS leaf verification | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Primary (`api.ai.astrea.systems`) + legacy (`api.axiom.stream`) leases renewing | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Authenticated inference & receipt settlement via both API origins | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Measured `axiom-web-gateway` egress & end-to-end browser inference | Required in `ASTAI-8` | Required in `ASTAI-8` |
| Independent per-CVM watchdog restart & recovery check | Required in `ASTAI-8` | Required in `ASTAI-8` |

## Public model cache and pinned retrieval

The measured supervisor temporarily remounts host storage writable during model
loading, before starting private engines or admitting a workload, and restores
it read-only before inference. Its optional content-addressed cache lives at
`/run/axiom-host/var/cache/axiom-models` in the guest (the stock filesystem's
`/var/cache/axiom-models`). It contains public model files only. If storage is
unavailable or lacks space, verified private copies still load from the pinned
sources; available cache capacity can retain a subset across cold starts.

Each boot opens cache directories without following symlinks, copies bytes into
fresh private tmpfs files and checks exact size and SHA-256 while copying. A
corrupt/missing/symlink cache object is a miss. Cache writers use unique staging
files, fsync and atomic rename; an interrupted write cannot become an accepted
model. Engines never mmap a host/cache file. The final private model mount is
read-only and the Rust worker independently checks the complete inventory.

The immutable download lock permits up to three HTTPS `mirrors` per repository
record, plus a bounded `artifact_urls` list for public artifacts. Add a reviewed
mirror URL to the lock and rebuild/publisher-approve the measured release; URLs
never replace the hash/size identity. The loader tries sources in order, with
two rounds, at most five redirects and a 15-second connect/120-second read timeout.
Files of 512 MiB or larger use up to six concurrent 8 MiB byte ranges per file
when the source supports ranges. Each response must match the requested offsets
and total length. The loader verifies the SHA-256 of the assembled private
file before accepting it. Servers returning a complete response use sequential
verification. A source attempt has 30 minutes to two hours, scaled by file size.
Cache and source failures never
relax model verification. No second public mirror of the entire 45 GiB inventory
is asserted here; operators can provide their own reviewed immutable mirror.

The trusted build retrieves the LoRA from its existing immutable Git commit
and bundles its verified public bytes; repository credentials stay on the build
host. [Adapter provenance and deterministic fetch](../models/loras/README.md)
preserve its checksum, original filename, author/source and usage terms. The
ordinary source tree no longer carries the binary; the immutable image retains
the verified runtime bundle.
The file/hash inventory remains identical, so retrieval changes do not silently
change model identity. Cold boots still need access to a pinned source for any
object not retained on persistent storage.

## Current operating limits

The legacy single-worker **free operator** mode signs zero-charge leases and
grants locally and rejects paid grants. It retains the same encryption, proof,
scheduling and receipt checks. It remains an explicit operator option.

Account-authorized staging instead installs public controller and issuer pins,
versioned chat/image prices and a spending ceiling in the client. Its private
issuer stays on the account service. The measured worker self-registers and
uses the controller's one-time claims and receipt settlement. The ordinary
backend receives authorization and usage metadata while inference content goes
directly to the verified worker as ciphertext.

Native callers use `DirectClient::execute_with_options` to carry an existing
32-character lowercase hexadecimal request ID into the signed reservation,
encrypted execution and final authenticated receipt. The native accounting
identity check remains strict. Standalone callers can keep using `execute_with`,
which generates a fresh identity for each new request. Invalid identities fail
before attestation, authorization or inference dispatch.

The [G13 account qualification](qa/direct-astreaai-account-staging-2026-11-04.json)
records independently verified text, vision, tools, five-reference 1536-square
generation, actual account charges, duplicate-receipt idempotence, another
account's denial and an insufficient-credit refusal before input dispatch.
Two live account requests completed concurrently. The always-on watchdog also
recovered a real stopped VM, followed by fresh hardware/key verification.
The example `direct-account` exercises these operations using a private token
file and public worker configuration. The engine retains its pinned LoRA policy;
its public bytes are staged by the trusted build and checked again at boot.
On 2026-11-05, the production controller and the measured browser gateway also
passed live account-isolation, signed billing, five-reference generation,
1536-square viewing/saving and image-only regeneration checks. The production
worker uses generation 13 and permanent policy 20. The initial browser qualification
used `v0.1.3`; later [mixed-provider qualification](qa/provider-catalog-production-2026-11-05.json)
promoted `v0.1.6` after fresh attestation and verified replies from all providers.
Native installer publication retains its separate exact-revision CI,
live model evaluation, signing and installed-artifact acceptance gates.

Signed approval defaults to permanent approval: `--policy-lifetime 0` writes
an explicit signed `expires_at: null`. The lower-level `sign-policy` command
also defaults to `--lifetime 0`. Optional timed approvals retain their expiry
checks and accept lifetimes from 300 to 604,800 seconds. Omitting the signed
expiration field is invalid; permanent approval must be explicit.

Fresh full evidence and admission leases still last at most a few minutes.
The client renews them automatically before reuse can exceed their bounds, so
they require no scheduled operator renewal. CPU/GPU signatures, vendor collateral dates,
nonces, the approved measurement and key binding remain mandatory. Permanent
release approval does not make an old hardware proof reusable.

Each boot generates a new CPU-bound TLS leaf with the no-defined-expiration
value specified by [RFC 5280 section 4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5).
The client trusts that leaf only after fresh full verification; it is not a
public Web PKI certificate. There is no seven-day TLS rotation deadline.

Code and policy updates still use a maintenance boot and a freshly signed,
higher-sequence release; this branch has no live update API. Preserve a
durable client sequence floor when distributing a new policy so revoked
releases cannot be reintroduced with an older signed policy. Permanent
approval removes the forced renewal schedule while retaining explicit
revocation, release-generation and revision checks.

The worker allows at most four sequences and 65,536 reserved tokens; vLLM has
a 32,768-token context limit and fixed 12 GiB KV budget. Trusted input token
count plus the requested maximum output determines the reservation, allowing
four shorter chats while two near-full contexts can fill the token budget.
Image requests reserve 8,192 tokens and one image lane within the global limits.
The [worker queue](#capacity-overload-and-automatic-recovery) bounds the wait
after controller admission. The qualified independent-client
burst is recorded above. Production additionally passed two real account
requests and twelve metadata-only reservations; sustained customer throughput
remains unqualified. The legacy `direct` smoke
example requests 768 output tokens and 512-square images. `direct_capacity`
uses Thinking On and a 4,096-token output budget; Desktop defaults to 1536-square
image generation with up to five references. The public endpoint has no
distributed denial-of-service service; provider firewall restrictions remain
useful for this operator deployment.

## Validation and primary references

```sh
uv run --project providers/direct --extra build --group dev --locked pytest providers/direct/tests
cargo test --workspace --all-features --locked
cargo check --workspace --examples --locked
cargo clippy --workspace --all-targets --all-features --locked -- \
  -D warnings -A clippy::too_many_arguments
```

The clippy exception covers existing engine/runtime APIs. Tests exercise
signed CPU/GPU fixtures, binding/challenge swaps, policy rollback/revocation,
unexpected launch measurements, expired collateral, disabled security claims,
malformed inventory and absent-CEC capacity handling. Real post-boot
qualification still supplies evidence that synthetic tests cannot establish.

- [Verda confidential computing and measured direct boot](https://docs.verda.com/cpu-and-gpu-instances/confidential-computing/)
- [Linux SEV guest report interface](https://docs.kernel.org/virt/coco/sev-guest.html)
- [NVIDIA supported confidential GPU platforms](https://docs.nvidia.com/confidential-computing/virtual-machines/dev/supported-platforms)
- [NVIDIA attestation deployment guide](https://docs.nvidia.com/confidential-computing/virtual-machines/dev/deployment-guide/attest)
- [NVIDIA GPU claims guide](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html)
- [NVIDIA confidential computing threat model](https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model)
