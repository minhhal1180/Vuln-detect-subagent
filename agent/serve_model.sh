#!/bin/bash
# Serve the Qwen-v6 detector over an OpenAI-compatible endpoint for the agents.
# Run this in a GPU env with vLLM installed; leave it running, then start agent/run.py.
set -e
MODEL="${MODEL:-Mizhhall/qwen2.5-coder-3b-memsafe-v6}"
PORT="${PORT:-8000}"
# For strict reproducibility add: VLLM_ENABLE_V1_MULTIPROCESSING=0 (seed alone is not enough).
exec vllm serve "$MODEL" \
  --served-model-name qwen2.5-coder-3b-memsafe-v6 \
  --port "$PORT" \
  --max-model-len 4096 \
  --dtype bfloat16 \
  --gpu-memory-utilization 0.90
