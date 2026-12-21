#!/usr/bin/env bash
# Prepare artifacts; boot activation is a separate, explicit final stage.
set -euo pipefail
src=${AXIOM_DIRECT_SOURCE:-/opt/axiom-src}
uv=/opt/axiom-bootstrap/bin/uv
export DEBIAN_FRONTEND=noninteractive UV_PYTHON_INSTALL_DIR=/opt/axiom/python
case "${1:?stage required}" in
activation-runtime|dependencies)
  apt-get update -qq
  packages=(python3-venv ca-certificates)
  if [[ "$1" == dependencies ]]; then
    packages+=(build-essential cmake ninja-build git curl pkg-config libssl-dev squashfs-tools cryptsetup-bin initramfs-tools rsync jq)
  fi
  apt-get install -y --no-install-recommends "${packages[@]}"
  if [[ ! -x "$uv" ]]; then
    python3 -m venv /opt/axiom-bootstrap
    /opt/axiom-bootstrap/bin/python -m pip install uv==0.13.6
  fi
  "$uv" python install 3.12.16
  python=/opt/axiom/python/cpython-3.12.16-linux-x86_64-gnu/bin/python3.12
  environments=(attestation)
  if [[ "$1" == dependencies ]]; then environments+=(vllm comfy); fi
  for environment in "${environments[@]}"; do
    if [[ ! -x "/opt/axiom/$environment/bin/python" ]]; then "$uv" venv --python "$python" "/opt/axiom/$environment"; fi
  done
  "$uv" pip install --python /opt/axiom/attestation/bin/python --require-hashes -r "$src/deploy/direct/requirements.lock"
  if [[ "$1" == activation-runtime ]]; then
    "$uv" pip check --python /opt/axiom/attestation/bin/python
    exit 0
  fi
  "$uv" pip install --python /opt/axiom/vllm/bin/python --require-hashes -r "$src/deploy/direct/vllm-requirements.lock"
  "$uv" pip install --python /opt/axiom/comfy/bin/python --index-strategy unsafe-best-match \
    --extra-index-url https://download.pytorch.org/whl/cu130 --require-hashes -r "$src/deploy/direct/comfy-requirements.lock"
  for environment in attestation vllm comfy; do "$uv" pip check --python "/opt/axiom/$environment/bin/python"; done
  if [[ ! -d /opt/ComfyUI/.git ]]; then git clone --filter=blob:none https://github.com/Comfy-Org/ComfyUI.git /opt/ComfyUI; fi
  git -C /opt/ComfyUI checkout 19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab
  git -C /opt/ComfyUI rev-parse HEAD > /opt/ComfyUI/AXIOM_REVISION
  mkdir -p /opt/axiom/bundled
  cp "${AXIOM_MODEL_ARTIFACTS:?stage verified public model artifacts on this build host}/uncensored.safetensors" /opt/axiom/bundled/uncensored.safetensors
  rsync -a "$src/providers/direct/axiom_direct/" /opt/axiom/axiom_direct/
  cp "$src/deploy/direct/engines.json" /opt/axiom/engines.json
  cp "$src/deploy/direct/models.lock.json" /opt/axiom/models.lock.json
  cp "$src/deploy/direct/vendor-roots.json" /opt/axiom/vendor-roots.json
  PYTHONPATH=/opt/axiom /opt/axiom/attestation/bin/python - <<'PY'
from pathlib import Path
from axiom_direct.models import inventory
from axiom_direct.artifacts import verify_file
from axiom_direct.wire import decode_json
lock=decode_json(Path('/opt/axiom/models.lock.json').read_bytes())
Path('/opt/axiom/models.json').write_bytes(inventory(lock))
for item in lock['files']:
    if 'bundled_source' in item: verify_file(item,Path('/opt/axiom/bundled/uncensored.safetensors'))
PY
  python3 "$src/scripts/build_direct_tools.py" --python /opt/axiom/attestation/bin/python --output /usr/local/bin
  ;;
code)
  mkdir -p /opt/axiom/bundled
  cp "${AXIOM_MODEL_ARTIFACTS:?stage verified public model artifacts on this build host}/uncensored.safetensors" /opt/axiom/bundled/uncensored.safetensors
  rsync -a --delete "$src/providers/direct/axiom_direct/" /opt/axiom/axiom_direct/
  cp "$src/deploy/direct/engines.json" /opt/axiom/engines.json
  cp "$src/deploy/direct/models.lock.json" /opt/axiom/models.lock.json
  cp "$src/deploy/direct/vendor-roots.json" /opt/axiom/vendor-roots.json
  PYTHONPATH=/opt/axiom /opt/axiom/attestation/bin/python - <<'PY'
from pathlib import Path
from axiom_direct.models import inventory
from axiom_direct.artifacts import verify_file
from axiom_direct.wire import decode_json
lock=decode_json(Path('/opt/axiom/models.lock.json').read_bytes())
Path('/opt/axiom/models.json').write_bytes(inventory(lock))
for item in lock['files']:
    if 'bundled_source' in item: verify_file(item,Path('/opt/axiom/bundled/uncensored.safetensors'))
PY
  python3 "$src/scripts/build_direct_tools.py" --python /opt/axiom/attestation/bin/python --output /usr/local/bin
  ;;
worker)
  export RUSTUP_HOME=/var/lib/axiom-build/rustup CARGO_HOME=/var/lib/axiom-build/cargo
  mkdir -p /var/lib/axiom-build
  if [[ ! -x "$CARGO_HOME/bin/cargo" ]]; then
    curl --fail --silent --show-error https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init -o /var/lib/axiom-build/rustup-init
    curl --fail --silent --show-error https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init.sha256 -o /var/lib/axiom-build/rustup-init.sha256
    python3 - <<'PY'
from pathlib import Path
import hashlib
p=Path('/var/lib/axiom-build')
assert hashlib.sha256((p/'rustup-init').read_bytes()).hexdigest()==(p/'rustup-init.sha256').read_text().split()[0]
PY
    chmod 0755 /var/lib/axiom-build/rustup-init
    /var/lib/axiom-build/rustup-init -y --profile minimal --default-toolchain 1.98.1 --no-modify-path
  fi
  export PATH="$CARGO_HOME/bin:$PATH"
  cd "$src"
  cargo build --locked --release -p axiom-worker -p axiom-direct-verifier -j "${CARGO_BUILD_JOBS:-2}"
  cp target/release/axiom-worker /usr/local/bin/axiom-worker
  cp target/release/axiom-direct-verify /usr/local/bin/axiom-direct-verify
  ;;
root)
  python3 "$src/deploy/direct/build_guest.py" "${2:?public build configuration required}"
  ;;
boot)
  python3 "$src/deploy/direct/build_boot.py" "${2:?signed release bundle required}"
  ;;
*) echo 'unknown direct preparation stage' >&2; exit 2 ;;
esac
