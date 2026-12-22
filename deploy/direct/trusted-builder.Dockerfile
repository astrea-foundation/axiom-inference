# syntax=docker/dockerfile:1
# The tenant-controlled builder never copies software from the rental VM.
FROM --platform=linux/amd64 docker.io/library/rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS worker
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# GNU ld avoids LLVM lld crashes under AMD64 emulation on Apple Silicon.
ENV RUSTFLAGS="-C link-arg=-fuse-ld=bfd"
ARG AXIOM_BUILD_JOBS=2
ARG AXIOM_PROFILE=legacy
RUN set -eu; case "$AXIOM_PROFILE" in media) set -- --features axiom-worker/media-only ;; legacy) set -- ;; *) exit 1 ;; esac; \
    cargo build --locked --release -p axiom-worker -p axiom-direct-verifier "$@" -j "$AXIOM_BUILD_JOBS"

FROM --platform=linux/amd64 docker.io/library/ubuntu:26.04@sha256:6a06111c3b0a8600feadb270aec771dc239bf407b25625f93f44ab00e11f4d3c AS dependencies
ENV DEBIAN_FRONTEND=noninteractive UV_PYTHON_INSTALL_DIR=/opt/axiom/python UV_LINK_MODE=copy UV_NO_CACHE=1
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod 755 /usr/sbin/policy-rc.d \
 && apt-get update -qq --error-on=any && apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg python3 python3-venv build-essential cmake ninja-build git pkg-config libssl-dev \
    systemd systemd-sysv udev dbus netplan.io chrony iproute2 kmod busybox-initramfs initramfs-tools \
    squashfs-tools cryptsetup-bin rsync jq cpio gzip zstd util-linux
# Ubuntu replaces earlier driver builds in the live package indexes. Resolve
# the qualified kernel and matching NVIDIA stack from the same signed snapshot.
# The normal archive above supplies ca-certificates for the HTTPS snapshot.
RUN snapshot=20261102T093000Z \
 && apt-get -S "$snapshot" update -qq --error-on=any \
 && apt-get -S "$snapshot" install -y --no-install-recommends \
    linux-image-7.0.0-38-generic=7.0.0-38.38 \
 && ln -sfn vmlinuz-7.0.0-38-generic /boot/vmlinuz \
 && ln -sfn initrd.img-7.0.0-38-generic /boot/initrd.img \
 && apt-get -S "$snapshot" install -y --no-install-recommends \
    linux-modules-nvidia-595-server-open-7.0.0-38-generic=7.0.0-38.38+2 \
    libnvidia-compute-595-server=595.91.07-0ubuntu0.26.04.2 \
    nvidia-utils-595-server=595.91.07-0ubuntu0.26.04.2 \
    nvidia-compute-utils-595-server=595.91.07-0ubuntu0.26.04.2
# NVIDIA's independently authenticated repository supplies the same compiler
# family used in the real GPU qualification; CUDA toolkit does not set drivers.
RUN curl -fsSLo /tmp/cuda-keyring.deb https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/cuda-keyring_1.1-1_all.deb \
 && echo 'f7f474b5f6a4adf987aa587920df00e713285958ef6a913dda1945a544a3099e  /tmp/cuda-keyring.deb' | sha256sum -c - \
 && dpkg -i /tmp/cuda-keyring.deb && apt-get update -qq \
 && apt-get install -y --no-install-recommends cuda-toolkit-13-4 \
 && python3 -m venv /opt/axiom-bootstrap \
 && /opt/axiom-bootstrap/bin/python -m pip install uv==0.13.6 \
 && /opt/axiom-bootstrap/bin/uv python install 3.12.16
ARG AXIOM_PROFILE=legacy
COPY deploy/direct/requirements.lock deploy/direct/vllm-requirements.lock deploy/direct/comfy-requirements.lock deploy/direct/media/comfy-video-requirements.lock /build/
RUN set -eu; case "$AXIOM_PROFILE" in legacy) extra=vllm ;; media) extra=comfy-video ;; *) exit 1 ;; esac; \
    for environment in attestation comfy "$extra"; do \
      /opt/axiom-bootstrap/bin/uv venv --python /opt/axiom/python/cpython-3.12.16-linux-x86_64-gnu/bin/python3.12 /opt/axiom/$environment; \
    done; \
    /opt/axiom-bootstrap/bin/uv pip install --python /opt/axiom/attestation/bin/python --require-hashes -r /build/requirements.lock; \
    if [ "$extra" = vllm ]; then \
      /opt/axiom-bootstrap/bin/uv pip install --python /opt/axiom/vllm/bin/python --require-hashes -r /build/vllm-requirements.lock; \
    else \
      /opt/axiom-bootstrap/bin/uv pip install --python /opt/axiom/comfy-video/bin/python --index-strategy unsafe-best-match \
        --extra-index-url https://download.pytorch.org/whl/cu130 --require-hashes -r /build/comfy-video-requirements.lock; \
    fi; \
    /opt/axiom-bootstrap/bin/uv pip install --python /opt/axiom/comfy/bin/python --index-strategy unsafe-best-match \
      --extra-index-url https://download.pytorch.org/whl/cu130 --require-hashes -r /build/comfy-requirements.lock; \
    for environment in attestation comfy "$extra"; do /opt/axiom-bootstrap/bin/uv pip check --python /opt/axiom/$environment/bin/python; done
RUN git clone --filter=blob:none https://github.com/Comfy-Org/ComfyUI.git /opt/ComfyUI \
 && git -C /opt/ComfyUI checkout 19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab \
 && git -C /opt/ComfyUI rev-parse HEAD > /opt/ComfyUI/AXIOM_REVISION
RUN apt-get update -qq --error-on=any && apt-get install -y --no-install-recommends nvidia-modprobe
RUN if [ "$AXIOM_PROFILE" = media ]; then \
      apt-get update -qq && apt-get install -y --no-install-recommends ffmpeg \
      && git init -q /opt/ComfyUI-video \
      && git -C /opt/ComfyUI-video fetch --depth=1 https://github.com/Comfy-Org/ComfyUI.git 5ed33eab17f850482deb13e58f15949d65bdbe5c \
      && git -C /opt/ComfyUI-video checkout --detach FETCH_HEAD \
      && git -C /opt/ComfyUI-video rev-parse HEAD > /opt/ComfyUI-video/AXIOM_REVISION; \
    fi

FROM dependencies
ARG AXIOM_PROFILE=legacy
COPY --from=worker /src/target/release/axiom-worker /usr/local/bin/axiom-worker
COPY --from=worker /src/target/release/axiom-direct-verify /usr/local/bin/axiom-direct-verify
COPY providers/direct/axiom_direct /opt/axiom/axiom_direct
RUN mkdir -p /opt/axiom/bundled
COPY deploy/direct/vendor-roots.json artifacts/models/uncensored.safetensors* /opt/axiom/bundled/
RUN mv /opt/axiom/bundled/vendor-roots.json /opt/axiom/vendor-roots.json
COPY deploy/direct /opt/axiom-src/deploy/direct
COPY scripts/build_direct_tools.py /opt/axiom-src/scripts/build_direct_tools.py
COPY providers/direct/axiom_direct /opt/axiom-src/providers/direct/axiom_direct
RUN set -eu; \
    if [ "$AXIOM_PROFILE" = media ]; then \
      cp /opt/axiom-src/deploy/direct/media/engines.json /opt/axiom/; \
      PYTHONPATH=/opt/axiom /opt/axiom/attestation/bin/python -c \
      "from pathlib import Path; from axiom_direct.models import manifest_inventory; from axiom_direct.wire import decode_json; manifest=decode_json(Path('/opt/axiom-src/deploy/direct/media/models.manifest.json').read_bytes()); Path('/opt/axiom/models.json').write_bytes(manifest_inventory(manifest))"; \
    else \
      cp /opt/axiom-src/deploy/direct/engines.json /opt/axiom-src/deploy/direct/models.lock.json /opt/axiom/; \
      PYTHONPATH=/opt/axiom /opt/axiom/attestation/bin/python -c \
      "from pathlib import Path; from axiom_direct.models import inventory; from axiom_direct.artifacts import verify_file; from axiom_direct.wire import decode_json; lock=decode_json(Path('/opt/axiom/models.lock.json').read_bytes()); Path('/opt/axiom/models.json').write_bytes(inventory(lock)); [verify_file(item,Path('/opt/axiom/bundled/uncensored.safetensors')) for item in lock['files'] if 'bundled_source' in item]"; \
    fi \
 && python3 /opt/axiom-src/scripts/build_direct_tools.py --python /opt/axiom/attestation/bin/python --output /usr/local/bin \
 && mkdir -p /var/lib/axiom-release /var/lib/axiom-build /config \
 && printf 'local-oci\n' > /opt/axiom/trusted-builder-kind \
 && dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' > /opt/axiom/os-packages.tsv \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /root/.cache /tmp/cuda-keyring.deb
CMD ["sleep", "infinity"]
