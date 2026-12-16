#!/usr/bin/env bash
set -euo pipefail
export HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 DO_NOT_TRACK=1 TOKENIZERS_PARALLELISM=false
export FLASHINFER_NO_DOWNLOAD=1
unset VLLM_API_KEY
exec vllm serve /models/llm \
  --served-model-name Qwen3.8-27B-Uncensored \
  --host 127.0.0.1 --port 8000 --kv-cache-dtype fp8 \
  --kv-cache-memory-bytes 12884901888 \
  --max-model-len 32768 --max-num-seqs 4 --max-num-batched-tokens 2048 \
  --no-enable-prefix-caching --enable-request-id-headers \
  --no-enable-log-requests --no-enable-log-outputs --enable-prompt-tokens-details \
  --language-model-only --reasoning-parser qwen3 --enforce-eager \
  --default-chat-template-kwargs '{"reasoning_effort":"medium"}'
