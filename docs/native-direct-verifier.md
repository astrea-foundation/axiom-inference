# Native Astrea AI attestation verifier

`crates/axiom-direct-verifier` owns the Rust library and `axiom-direct-verify`
executable for `axiom-snp-nvidia-v1`. The stdin/stdout contract, installed publisher
key, sequence floor and executable digest remain the same as the previous
verifier. Successful output contains the bound worker, hard expiry, policy
sequence, release generation and signed capabilities. Failure prints only
`direct workload attestation rejected` to stderr and exits unsuccessfully.
No provider-selected diagnostics or message content is emitted.

The implementation uses [VirTEE sev](https://github.com/virtee/sev) to decode the
SNP ABI, RustCrypto P-384 and Ed25519 for signatures, and
[x509-parser](https://docs.rs/x509-parser/0.18.1/x509_parser/) with ring for X.509
and CRL signatures. SNP signatures are checked against the original 672 signed
bytes rather than a reserialized report. The verifier has no Python, PyInstaller
or OpenSSL runtime dependency. Python remains in the measured collector and boot
helpers; those are separate from independent client attestation verification.
The operator CLI and watchdog use a bounded subprocess adapter to the same native
verifier. The former Python appraisal lives only in the test reference module
for equivalence qualification; it is no longer an installed verifier entry point.

## Preserved acceptance policy

The caller installs the publisher key and minimum policy sequence. The signed
release must bind the exact worker, origin, model manifest, verity root, source,
engine configuration, measured boot description and pinned tenant-controlled
build. Signed approval still enforces rollback floors, release revocations and
approved launch measurements. Explicit permanent policy approval (`expires_at:
null`) retains its existing semantics; timed policies keep their original
maximum lifetime. Key custody and policy-bootstrap expiry are unchanged.

The identity statement must match the complete worker and caller challenge and
expire within its original 240-second lifetime. The hardware report remains
restricted to Turin SNP v5, VMPL0, VCEK without masking, completed alias checks,
matching current/reported/committed/launch TCBs and the signed minimum firmware
floors. Debug, migration agents and CXL remain forbidden. AMD chain signatures,
installed ARK hash, certificate/CRL dates, revocation, chip identity, product and
SPL extensions must all pass. The SHA-512 report-data binding retains the exact
Python canonical JSON encoding of challenge, worker, GPU evidence digest and TLS
certificate digest, including ASCII escaping and sorted keys.

NVIDIA appraisal uses fixed HTTPS NRAS v4 endpoints with claims v3. The installed
signing anchors, certificate chain/validity/path constraints, ES384 signature,
issuer, nonce, token dates at the final post-I/O appraisal time, overall/device digest binding, secure boot, disabled
debug, measurements, report/RIM signatures and fresh revocation claims remain
mandatory. Warnings and errors fail closed. The final expiry is the minimum of
identity, vendor verdict, every overall/detached signer-chain certificate deadline, AMD collateral, timed policy and the original 240-second
proof limit. Evidence expiring during appraisal is rejected.

## Input and transport bounds

Input JSON is at most 8 MiB and rejects duplicate fields recursively, unknown
schema fields and invalid numbers. Signed payloads are canonical base64url and
at most 128 KiB; signatures and keys use fixed lowercase hexadecimal lengths.
GPU report/certificate and TLS certificate bounds match the original profile.
Supplied AMD collateral is at most 1 MiB total and is independently verified.
NVIDIA responses are at most 2 MiB each, chains have two to four certificates,
and policies bound release, revocation, anchor and capability counts. The
verifier disables environment proxies and redirects, sends only bounded public
hardware metadata to fixed vendor URLs, and bounds appraisal to 55 seconds.
The CLI also bounds stdin acquisition. Outer consumers retain cancellation,
process timeouts, output bounds and installed executable digest checks.
The native pool client launches the verifier with an isolated environment. On
Windows it sets `SystemRoot` from the Windows Known Folders API so Winsock can
resolve the NVIDIA appraisal endpoints.

## Build and qualification

```sh
cargo test -p axiom-direct-verifier --locked
cargo clippy -p axiom-direct-verifier --all-targets --locked -- -D warnings
cargo run -p axiom-direct-verifier --locked -- --self-test
```

Use the managed heavy-command gate when working in a managed audit batch.
`providers/direct/tests/export_rust_fixtures.py` regenerates the checked-in
synthetic equivalence corpus by running the original Python verifier with
mocked vendor transport. It saves no private fixture keys and makes no provider
calls. Rust tests check both accepted output equivalence and rejection cases at
the fixture's historical clock, without weakening the production clock check.
The corpus covers valid EC and RSA-PSS AMD chains and negative CPU/GPU, nonce,
TLS, workload, provenance, model, rollback, revocation and expiry bindings.

Desktop and backend receive inventoried standalone Rust source and its lockfile
through `scripts/vendor_clients.py`. The standalone `Cargo.lock` is kept in the
crate for this compatible vendor export; workspace builds use the root lock.
The Desktop builder keeps its existing command and bundle inventory, builds a
native binary, runs cryptographic/rejection self-tests with a clean environment,
and records dependency licenses and the executable digest. Gateway preparation
resolves the source from its locked remote Desktop pin and vendors both locked
Rust graphs before offline container compilation. A source pin update needs its
own separately authorized measured deployment before production behavior changes.

The signed timing corpus separately records Python post-I/O timing equivalence:
old tokens aging past 120 seconds during vendor I/O fail, and tokens freshly
issued during a delay pass at the final appraisal time. Signer, intermediate and
root certificates expiring during I/O fail. Reusable evidence is also capped by
the earliest authenticated certificate `notAfter` across overall and detached
chains. That expiry cap intentionally tightens the former Python behavior, which
checked certificates at appraisal but retained only JWT expiry afterward. The
fixtures preserve the original Python outputs and label that stricter lifetime
rule explicitly. Policy-negative CPU fixtures mutate VMPL, signer selection,
TCB equality and the alias-complete bit before signing with the synthetic VCEK;
separate cases corrupt signatures/padding. Required named valid cases must
remain positive in both the exporter and native test.

## NEAR worker CPU evidence

The separate `--near-snp` mode verifies the CPU portion of the NEAR
`near-snp-nvidia-gateway-v1` contract. It takes one bounded JSON object on
stdin containing `model`, `nonce`, `signing_public_key`, `tls_fingerprint`,
`app_compose`, `dstack_attestation` and `amd_collateral`. It returns the verified
measurement, OS image hash, application ID, manifest digest and earliest AMD
expiry. There is no network access in this mode. Each caller must independently
verify the Intel gateway, GPU, peer set, transport and signed reply.

The Turin firmware floor and root come from the reviewed values in
`deploy/direct/vendor-roots.json`. The NEAR profile binds the Ed25519 key and
worker TLS fingerprint to the caller's 32-byte challenge, authenticates the
canonical dstack V0 SNP envelope, recomputes the launch and checks HOST_DATA
against the exact MrConfigV3 document. The measured application must declare
the expected model on the uncensored proxy. The OS identity comes from
[dstack OS 0.6.8](https://github.com/Dstack-TEE/dstack/releases/tag/os-v0.6.8).

`src/dstack_sev.rs` is the unmodified Apache-2.0
[upstream SNP module](https://github.com/Dstack-TEE/dstack/blob/5c93a28b3ee73f0da5c74686d4d80425afcf78bf/dstack/dstack-mr/src/sev.rs),
including its measurement tests. `vendor/dstack-types` and `vendor/size-parser`
hold the unmodified `src/` of the two packages it needs, from the same revision.
Their manifests only spell out values that upstream inherits from its workspace.
Do not replace them with a Git dependency: Cargo would also check out upstream's
submodules, whose paths are too long for Cargo on Windows.
For upgrades, review the release, update these sources and the digests in
`scripts/vendor_clients.py`, and keep the revision and OS identity in sync.
Run the verifier tests in both workspaces, refresh both consumer packages
and qualify new signed executable digests before deployment.
