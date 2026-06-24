"""AutoGen + Mem0 agent stack around the Qwen-v6 C/C++ memory-safety detector.

Three content-triggered agents:
  Qwen_Analyzer     — the only LLM agent (vLLM-served Qwen-v6, .up6 contract)
  Context_Retriever — non-LLM; on INSUFFICIENT_CONTEXT, greps the repo for the [MISSING] symbol
  Mem0_Archivist    — non-LLM; on a decided verdict, persists [MATH]/[DECISION] to Mem0

See agent/README.md.
"""
