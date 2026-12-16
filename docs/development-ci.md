# Development validation

The [development CI workflow](../.github/workflows/ci.yml) runs for pushes to
`dev`, pull requests targeting `dev` or `main`, and manual dispatches. Superseded
runs for the same branch or pull request are cancelled. Its token has read-only
repository access. It runs source checks and offline fixtures without contacting
live workers, renting GPUs, building measured images or deploying services.

The Rust lane checks formatting and strict Clippy across the workspace, then runs
both ordinary and explicitly enabled fixture tests. Workspace membership includes
the native attestation verifier when it is integrated. The Python lane checks
syntax and runs the locked direct-worker suite with the measurement build extra;
hardware evidence and external services in that suite use synthetic fixtures or
mocks. Retired provider smoke scripts and benchmarks are outside CI.

Run the same checks locally from the repository root. `rust-toolchain.toml` pins
Rust 1.97.1, rustfmt and Clippy to the CI versions; Python checks use Python 3.12
and the committed uv lockfile:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
cargo test --workspace --all-features --locked --no-fail-fast
python3 -m compileall -q providers/direct/axiom_direct scripts
uv run --project providers/direct --extra build --group dev --locked pytest providers/direct/tests
```

Cross-repository native installer candidates are validated by Desktop's
[`desktop-packages.yml`](https://github.com/astrea-foundation/axiom-desktop/blob/dev/.github/workflows/desktop-packages.yml)
workflow after its normal CI passes for the selected source revision. It builds
the vendored verifier using Desktop's bundle builder, packages unsigned Desktop
and CLI installers, validates their source/version/target inventory and hashes,
and retains private Actions artifacts. Verifier changes must update the compatible
vendor inventory in the consuming repository before that candidate is built.
Candidate validation uses the existing product version and has no publication or
deployment step. It does not establish real hardware acceptance or replace
separately authorized signed release qualification.
