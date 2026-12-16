#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

revision="$(python3 -c 'import json; print(json.load(open("config/models.json"))["runtime"]["revision"])')"
if [[ ! -d runtime/.git ]]; then
  git init --quiet runtime
  git -C runtime remote add origin https://github.com/leejet/stable-diffusion.cpp.git
fi
if ! git -C runtime cat-file -e "${revision}^{commit}" 2>/dev/null; then
  git -C runtime fetch --quiet --depth 1 origin "$revision"
fi
git -C runtime checkout --quiet --detach "$revision"
git -C runtime submodule update --init --depth 1 ggml

cmake -S runtime -B runtime/build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=/usr/bin/gcc-14 \
  -DCMAKE_CXX_COMPILER=/usr/bin/g++-14 \
  -DCMAKE_CUDA_COMPILER=/opt/cuda/bin/nvcc \
  -DCMAKE_CUDA_HOST_COMPILER=/usr/bin/g++-14 \
  -DCUDAToolkit_ROOT=/opt/cuda \
  -DCMAKE_CUDA_ARCHITECTURES=89 \
  -DSD_CUDA=ON -DSD_WEBP=OFF -DSD_WEBM=OFF \
  -DSD_SERVER_BUILD_FRONTEND=OFF
cmake --build runtime/build --target sd-cli --parallel 8
python3 scripts/download_models.py
