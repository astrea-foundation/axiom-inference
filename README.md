# Astrea AI Inference (internal codename: Axiom)

Client-to-worker encrypted inference, confidential worker admission, durable
account-scoped routing, and private LLM/image engines. The native and browser
clients authenticate the worker independently of the routing service.

The internal codename `Axiom` remains frozen across measured SEV-SNP guest/host
paths (such as `/opt/axiom`, `/run/axiom-*`, `/var/lib/axiom-*`), Cargo crates
and binaries (`axiom-direct-verify`, `axiom-worker`, `axiom-pool-protocol`,
`axiom-pool-client`), the `axiom-direct` Python package, and signed
manifest/policy/protocol schemas so installed clients and launch measurements
remain compatible.

The direct Verda deployment implements text and image engines in a locally built,
verity-protected SEV-SNP guest with independent AMD and NVIDIA verification.
See the [direct deployment runbook](docs/direct-verda.md) for its trust chain,
deployment commands, first-boot qualification and operating limits. This path
uses no hosting-provider SDK, evidence service, controller or inference endpoint.

The generation-6 / policy-10 guest is running on the on-demand Verda CVM at
`203.0.113.10`. Signed approval has no expiration date, and the CPU-bound TLS
certificate has no operational renewal deadline. Fresh independent CPU/GPU
and workload/key attestation passed, followed by encrypted text and image
requests with authenticated completion and verified signed receipts. The
[permanent-policy qualification record](docs/qa/direct-verda-permanent-policy-2026-11-02.json)
contains the signed policy, approved artifacts and real results. A native
x86-64 builder on the operator's LAN has also passed measured boot packaging
with local signing. This is a single-worker operator deployment; existing
application UI, account routing and paid billing integration remain separate
work.

The earlier text/image preview passed local isolation tests and an H100 runtime
test. The existing Tinfoil verification path remains available for its own
qualification.

Start with the [implementation and runbook](docs/implementation.md),
[architecture](docs/architecture.md), and [documentation index](docs/README.md).
Development work uses the `dev` branch.
See [pricing and metering](docs/pricing-and-metering.md) for configurable rates
and signed accounting, and [staging qualification](docs/staging.md) for the
remaining pool admission requirements.

```sh
cargo test --workspace --all-features
uv run --project providers/direct --extra build --group dev --locked pytest providers/direct/tests
```

`test-fixture` binaries require explicit runtime opt-in, use synthetic keys and
cannot establish production hardware trust. Ordinary builds exclude those
verification paths. The retired Vast rental and benchmark launchers have been
removed; historical GPU measurements remain in [the documentation](docs/README.md).

Licensed under [Apache-2.0](LICENSE).
