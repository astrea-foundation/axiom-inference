# Staging deployment qualification

The requirements below govern the independent Rust pool's workload-admission
profile. The pool worker, backend and native client support priced, encrypted
text and image requests. A green CPU/GPU check alone cannot admit a worker: the
evidence must also endorse the exact Axiom application, model inventory and
application keys together. The attested Astrea AI direct worker has its own
qualification records in the [direct deployment runbook](direct-verda.md).

## Required deployment inputs

1. Qualify the provider's measured-workload/key-custody evidence chain to the
   exact image, launch configuration, model inventory and application keys.
   Preserve strict CPU/GPU appraisal, challenge freshness and ordered
   authenticated completion. Publishing or signing source alone cannot satisfy
   this step, and no operator Boolean or arbitrary nonce may bypass it.
2. Configure controller/gateway/worker HTTPS origins, admission-verifier pins,
   model manifests, issuer keys and private secret mounts. Apply backend
   migrations through `platform_20261024_pool_billing`. Use the explicit
   [versioned prices and native cost ceiling](pricing-and-metering.md).
   Test database upgrades independently before restarting a staging controller.
3. Keep worker engines on loopback inside the confidential boundary. Retain
   the protected runtime, model hash enforcement, account cache salt,
   per-request encryption contexts, bounded scheduling and signed receipts.
   Protect the receipt outbox and monitor backlog; never log body contents.
4. Qualify the real admitted worker through the gateway and native client with
   two accounts, text and image requests, price changes, duplicate receipts,
   cancellation, replacement, swapped responses and interrupted streams. The
   desktop must show an actual fresh full report and only authenticate success
   after terminal verification.

## Local acceptance evidence

The PostgreSQL tests run actual compiled Rust worker/client processes through
the backend in free and priced modes, with two accounts and text/image engines.
They use a clearly marked synthetic attestation fixture, not fabricated vendor
evidence. They check account isolation, token/cache/reasoning counts, exact
signed costs, wallet debits, a price-cap rejection before dispatch, and image
usage. Separate tests cover concurrent settlement, price immutability, credit
holds, signature tampering, interrupted accounting delivery and worker expiry.

Build both binaries with the synthetic engine for this mixed chat and
image harness. Do not enable `--all-features` here. It also enables the
`media-only` deployment restriction, which rejects the chat fixture.
Use a dedicated local PostgreSQL test database.

```sh
cargo build --locked -p axiom-worker -p axiom-pool-client --features test-fixture --bins --example smoke

# In axiom-platform/backend; do not point this at a live database.
TEST_DATABASE_URL=postgresql+psycopg://axiom@127.0.0.1:54419/axiom_staging_test \
AXIOM_POOL_SMOKE_WORKER=/absolute/path/to/axiom-inference/target/debug/axiom-worker \
AXIOM_POOL_SMOKE_CLIENT=/absolute/path/to/axiom-inference/target/debug/examples/smoke \
.venv/bin/python -m pytest tests/test_pool.py tests/test_pool_billing.py \
  tests/test_pool_runtime.py -q
```

The synthetic client bounds its job deadline by the freshly verified worker
expiry. A fixed ten-minute deadline outlives the controller's four-minute
admission window and makes a healthy local fixture appear to have no capacity.
The local fake image engine implements the current authenticated private Comfy
NDJSON exchange, including job/request binding and PNG digest, rather than the
retired SDCPP polling API. Its synthetic token and fixture verifier never enable
production admission.

Ordinary production builds exclude fixture verification. Unqualified evidence
profiles remain closed in both native establishment and controller admission.
No fallback may send unverified requests or debit a customer. Production
capacity/lifetime policy must be configured explicitly during actual staging
deployment.
