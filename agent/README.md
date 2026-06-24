# Agentic C/C++ memory-safety analyzer (AutoGen + Mem0 + Qwen-v6)

A 3-agent loop that turns the Qwen-v6 detector's **calibrated abstention** into a
self-completing pipeline: when the model can't decide from a fragment, it names the
**`[MISSING]`** symbol, a retriever greps the repo for it, and the model re-analyzes — and
every decided verdict's reasoning is archived to long-term memory.

```
                         ┌──────────────────────────────────────────────┐
   C/C++ fragment ──────▶│  Qwen_Analyzer  (vLLM, .up6 contract, LLM)    │◀────┐
                         └──────────────┬───────────────────────────────┘     │
              [CONCLUSION]: INSUFFICIENT_CONTEXT + [MISSING]: `adapter`        │ [CONTEXT...] re-analyze
                                        │                                      │
                         ┌──────────────▼───────────────┐                      │
                         │ Context_Retriever (no LLM)    │──────────────────────┘
                         │ cpp_symbol.find_definition()  │   greps repo: Adapter adapter[4]; #define MAX 8
                         └───────────────────────────────┘
              [CONCLUSION]: VULNERABLE / NOT_VULNERABLE
                                        │
                         ┌──────────────▼───────────────┐
                         │ Mem0_Archivist (no LLM)       │  stores [MATH]+[DECISION] -> Mem0, TERMINATE
                         └───────────────────────────────┘
```

## The three agents

| Agent | LLM? | Trigger | Action |
|---|---|---|---|
| **Qwen_Analyzer** | yes (vLLM) | start / `[CONTEXT…]` | emits the 9-tag `.up6` analysis; Mem0 recall is injected into its system prompt |
| **Context_Retriever** | no | `[CONCLUSION]: INSUFFICIENT_CONTEXT` | regex-cuts `[MISSING]`, `cpp_symbol.find_definition(repo, sym)`, posts `[CONTEXT…] re-analyze` |
| **Mem0_Archivist** | no | `[CONCLUSION]: VULNERABLE/NOT_VULNERABLE` | extracts verbatim `[MATH]`+`[DECISION]`, `mem0.add(infer=False)`, emits `TERMINATE` |

Routing is deterministic (`agent/routing.py` `selector_func` on the last message's content) —
the non-LLM agents never call a model. Termination = `TERMINATE` (archivist) **or**
`HOP_LIMIT` messages (hard cap against an analyzer that keeps abstaining).

## Setup

```bash
pip install -r agent/requirements.txt          # AutoGen 0.7.x + Mem0 2.0.7 + faiss + sentence-transformers
# ripgrep must be on PATH (the retriever backend). tree-sitter is an optional precision boost.

# 1) serve the model (GPU env with vLLM) — leave running
bash agent/serve_model.sh                       # -> http://localhost:8000/v1

# 2) run the pipeline on a fragment, pointing --repo at the C/C++ codebase to grep
python -m agent.run agent/examples/fragment_adapter.c --repo agent/examples/repo
```

## Demo walk-through (`agent/examples/`)

`fragment_adapter.c` indexes `d->adapter[i]` in a loop bounded by `MAX_NO_OF_ADAPTER_PER_DEVICE`
but the array's capacity is declared elsewhere. Expected flow:

1. **Qwen_Analyzer** → `[CONCLUSION]: INSUFFICIENT_CONTEXT`, `[MISSING]: the declared capacity of \`adapter\``.
2. **Context_Retriever** greps `agent/examples/repo` → finds `Adapter adapter[4];` and `#define MAX_NO_OF_ADAPTER_PER_DEVICE 8` → posts both back.
3. **Qwen_Analyzer** re-analyzes: `i` can reach 7 but capacity is 4 → `[CONCLUSION]: VULNERABLE CWE-125`.
4. **Mem0_Archivist** stores the `[MATH]`/`[DECISION]` and ends. Next run on the same function recalls it.

## Config (env vars, see `agent/config.py`)

`VLLM_BASE_URL`, `SERVED_MODEL`, `CPP_REPO_PATH`, `HOP_LIMIT` (default 12), `MEM0_USER`,
`MEM0_EMBED_MODEL`/`MEM0_EMBED_DIMS` (default all-MiniLM-L6-v2 / 384).

## Gotchas (verified)

- **AutoGen lineage:** this is `autogen-agentchat` 0.7.x (Microsoft). `register_reply` is v0.2/AG2
  only and is **not** used. Do not mix `pyautogen`/`ag2` with these imports.
- **`on_messages` may receive an empty list** — the non-LLM agents keep their own buffer and
  reverse-scan it; routing is decided at the team level.
- **Mem0 stores raw** via `infer=False` (the `[MATH]`/`[DECISION]` live in `metadata`, never
  rewritten). The embedder is **local sentence-transformers** (the spec's `text-embedding-3-small`
  would need a real OpenAI/embedding endpoint — vLLM only serves the chat model). `embedding_model_dims`
  **must** equal the embedder dim (384) or storage silently no-ops.
- **`model_info` is mandatory** for the custom served-model name, else autogen-ext raises.
- **`Mizhhall/qwen2.5-coder-3b-memsafe-v6`** is public on HuggingFace; set `HF_TOKEN` only if you mirror it privately.
- **Determinism:** `seed=0` + `temperature=0` is reproducible-ish; for bit-exact add `VLLM_ENABLE_V1_MULTIPROCESSING=0`.
