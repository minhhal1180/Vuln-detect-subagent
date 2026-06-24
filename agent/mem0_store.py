"""Mem0 (OSS self-hosted) store for analysis experiences.

Design (verified):
  - the searchable `memory` body is a short natural-language key ("CWE-119 analysis of
    function dvb_usbv2_resume_common") so semantic recall works;
  - the must-be-exact [MATH]/[DECISION] block goes in `metadata` and is stored with
    infer=False so Mem0's LLM never rewrites it.

Fully local: a sentence-transformers embedder (no external API) + FAISS. The LLM is pointed
at the same vLLM endpoint but is effectively unused because add(infer=False) skips extraction
and plain search() is vector-only.
"""
from mem0 import Memory

from agent.config import (VLLM_BASE_URL, SERVED_MODEL, MEM0_USER, MEM0_AGENT, MEM0_RUN,
                          MEM0_EMBED_MODEL, MEM0_EMBED_DIMS, MEM0_FAISS_PATH)


def init_memory() -> Memory:
    return Memory.from_config({
        "llm": {"provider": "openai", "config": {
            "model": SERVED_MODEL,
            "openai_base_url": VLLM_BASE_URL,
            "api_key": "EMPTY",
        }},
        "embedder": {"provider": "huggingface", "config": {
            "model": MEM0_EMBED_MODEL,          # local sentence-transformers, no API
        }},
        "vector_store": {"provider": "faiss", "config": {
            "collection_name": "cpp_experiences",
            "path": MEM0_FAISS_PATH,
            "embedding_model_dims": MEM0_EMBED_DIMS,   # MUST match the embedder output dim
        }},
    })


def add_verdict(mem: Memory, function: str, cwe: str, verdict: str, tags: str) -> None:
    """Persist one decided analysis. The verbatim tag block lives in metadata (never LLM-touched)."""
    mem.add(
        messages=[{"role": "user", "content": f"{cwe} memory-safety analysis of function {function}"}],
        user_id=MEM0_USER,
        agent_id=MEM0_AGENT,
        run_id=MEM0_RUN,
        metadata={"cwe": cwe, "function": function, "verdict": verdict, "tags": tags},
        infer=False,          # store raw; skip LLM extraction + dedup
    )


def search_context(mem: Memory, query: str, k: int = 5) -> list[dict]:
    """Recall prior experiences for a function/file name. Returns [{memory, score, metadata}]."""
    res = mem.search(query=query, filters={"user_id": MEM0_USER}, top_k=k)
    results = res.get("results", []) if isinstance(res, dict) else (res or [])
    out = []
    for h in (results or []):
        out.append({"memory": h.get("memory", ""), "score": h.get("score"),
                    "metadata": h.get("metadata", {}) or {}})
    return out
