# Local Axiom integration

The current backend and native client include the pool integration. The local
backend runs at `https://127.0.0.1:9443`, with a separate PostgreSQL cluster on
port 54419. The native preflight verifies local HTTPS and installed issuer/model
pins, then requires full application/key attestation before sending a prompt.
The production pool gate remains closed. The attested Astrea AI worker has its
own local Desktop launcher, described in the
[direct deployment runbook](direct-verda.md).

## Local credentials without Keychain prompts

The local launcher explicitly opts an unpackaged Unix debug build into
`AXIOM_DESKTOP_LOCAL_CREDENTIALS=1`. Native account tokens use origin-scoped
files under the isolated native data root, with directory mode 0700 and file
mode 0600. This avoids new Keychain approval dialogs after debug rebuilds.
The opt-in is rejected for remote API/auth origins and release native builds;
packaged Desktop keeps Keychain. It does not read or migrate production tokens.
Account sign-in, provider TEE verification and inference E2EE remain required.

## What is connected

`axiom-platform` owns pool routes, PostgreSQL ownership/fencing, one-time claims,
grants, owner cancellation, metadata and opaque exchange routing. Its migration
is `platform_20261024_pool`. The restored optional pool gateway delegation uses
`/pool/web-gateway` so it cannot shadow the existing `/web-gateway` API.

`axiom-desktop` owns the `axiom-pool` secure provider, independently vendored
protocol/client snapshots, installed local discovery pins, native HTTPS trust,
and an isolated `Axiom Local` profile. Only a verified worker can provide
recipient keys or authenticated model output. A boolean from the backend or a
hardware diagnostic cannot create a qualified pool worker.

The local end-to-end protocol test uses compiled Rust fixtures and two test
accounts. It exercises encrypted coding and image traffic through the actual
backend; it does not establish real TEE trust.

## Local state

The local PostgreSQL cluster is `.local/axiom-dev/postgres`, bound to
`127.0.0.1:54419`; development and test databases are `axiom_dev` and `axiom_test`.
It was initialized for this work and has no hosted account data. Files under
`.local/axiom-dev` are ignored and private. `scripts/direct_desktop.py` reads
the local API origin from `local.json` and the local HTTPS CA from
`relay-ca.pem`; it installs no OS CA. The earlier helper that generated and
started this profile depended on the retired Chutes provider and a pool
admission mode the backend no longer accepts, so it was removed.

Desktop supports `AXIOM_DESKTOP_LOCAL_PROFILE=1`, `AXIOM_BASE_URL`,
`AXIOM_AUTH_URL`, `AXIOM_POOL_CLIENT_CONFIG_FILE` and
`AXIOM_LOCAL_RELAY_CA_FILE`. The local profile is limited to unpackaged builds
and loopback origins and separates Electron/native state from the normal
profile. Provider endpoints, Intel/NVIDIA policy and worker verification are
not relaxed by a local API CA. These settings do not change the
qualified pool gate.

## Local test account

For first sign-in, start the native login in the isolated Desktop, save its
non-token authorization metadata privately, and run
`scripts/axiom_local_account.py --authorization-file PATH` with the local
backend interpreter and its local-only environment. It creates a test account
using in-memory mail delivery and approves that native authorization.
Desktop completes the real one-time PKCE flow and writes its own rotating
refresh token into macOS Keychain. No email is sent and no token is written to
a plaintext file. Rebuilding an unsigned debug native binary can invalidate its
Keychain access; a subsequent local native sign-in must use the new binary.
