# syntax=docker/dockerfile:1
# Model bundle and verifier are release artifacts, checked before publication.
FROM docker.io/library/rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS rust-build
RUN apt-get update && apt-get install -y --no-install-recommends cmake make perl pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release -p axiom-worker

FROM vllm/vllm-openai:v0.32.0@sha256:befccf0e7e4089aa23926bb6f887a85c0d46c2a99e6de5c5ffdf5cb7957c5b34
ARG AXIOM_VERIFIER_SHA256
COPY out/axiom-pool-verify /usr/local/bin/axiom-pool-verify
RUN test -n "$AXIOM_VERIFIER_SHA256" && printf '%s  /usr/local/bin/axiom-pool-verify\n' "$AXIOM_VERIFIER_SHA256" | sha256sum -c -
COPY --from=rust-build /src/target/release/axiom-worker /usr/local/bin/axiom-worker
RUN /usr/local/bin/axiom-worker >/dev/null 2>&1; test $? -eq 1
RUN apt-get update && apt-get install -y --no-install-recommends git python3-venv && rm -rf /var/lib/apt/lists/*
RUN git clone --filter=blob:none https://github.com/Comfy-Org/ComfyUI.git /opt/ComfyUI && git -C /opt/ComfyUI checkout 19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab && git -C /opt/ComfyUI rev-parse HEAD > /opt/ComfyUI/AXIOM_REVISION
COPY deploy/direct/comfy-requirements.lock /opt/axiom/comfy-requirements.lock
RUN python3 -m venv /opt/axiom/comfy && /opt/axiom/comfy/bin/python -m pip install --extra-index-url https://download.pytorch.org/whl/cu130 --require-hashes -r /opt/axiom/comfy-requirements.lock && /opt/axiom/comfy/bin/python -m pip check
COPY providers/direct/axiom_direct /opt/axiom/axiom_direct
ENV PYTHONPATH=/opt/axiom
COPY artifacts/models /models
COPY artifacts/models.json /opt/axiom/models.json
COPY deploy/start-llm.sh deploy/start-image.sh deploy/supervise.py /opt/axiom/
USER 10001:10001
EXPOSE 8005
ENTRYPOINT ["python3", "/opt/axiom/supervise.py"]
