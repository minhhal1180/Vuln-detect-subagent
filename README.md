# C/C++ Memory-Safety Detector Sub-agent

A memory-safety detection stack for C/C++ built around one idea: a small model is allowed to
reason, but it is never trusted to do the arithmetic. A PiSSA-SFT fine-tune of
`Qwen/Qwen2.5-Coder-3B-Instruct` performs a structured analysis and emits raw operands; a
deterministic Python checker does every multiply/compare and independently re-derives every
operand from the source, so its `confident-*` verdicts are deterministic with a load-bearing
invariant: **confident-wrong = 0**.

The stack is three layers, usable together or à la carte:

1. **Model (SFT v7.1)** — structured 7-step analysis → `VULNERABLE / NOT_VULNERABLE /
   INSUFFICIENT_CONTEXT` + CWE, with **calibrated abstention** (commits a verdict only when the
   deciding size/bound/lifetime is establishable from the visible fragment).
2. **v8 neuro-symbolic checker** (`agent/bounds_checker.py`, `agent/hybrid_decide.py`) — owns a
   NARROW, verifiable slice (bounds + use-after-free with resolvable operands). When it fires, the
   verdict is deterministic (confident-wrong = 0); otherwise it fails open to the model/abstain tier.
3. **Agent + verifier sub-agent** (`agent/`, `service/`) — structure-driven cross-function context
   resolution, a 3-tier triage, and a client-side tool a bigger orchestrator LLM (Claude / Codex)
   calls so private code never leaves your infra.

> **Model & dataset on HuggingFace** (code + docs here on GitHub):
> - Model (latest): <https://huggingface.co/Mizhhall/qwen2.5-coder-3b-memsafe-v7.1>
> - Dataset (latest): <https://huggingface.co/datasets/Mizhhall/cpp-memsafe-v7>

## Why this design

The frontier ceiling on this task is low, so chasing F1 is a
race to mediocrity. The one axis a free local 3B can win is **confident-tier precision**: a small,
checker-gated finding set that is deterministic and never wrong. The model reads declarations well
but mis-applies the `*sizeof` multiply, so the model emits ONLY raw facts (`BUF / ELEM_SIZE / CAP_ELEMS / ACCESS`) and the
checker does the math and the independent cross-check.

## The confident tier — hardened to confident-wrong = 0

The deterministic tier was hardened over **four multi-agent adversarial red-team rounds**; every
candidate exploit was executed against the real checker and confirmed breaks were fixed at the
**class level**. Break counts fell 14 → 22 → 16 → 8 as ~60 confident-wrong classes were closed
(aliasing, multi-word/wide/`__int128`/`_Complex` types, multi-dim arrays, shadowing, pointer-arith
and compound writes, macro precedence, control-flow-guarded UAF, multi-buffer tunnel vision, …).
Full account + methodology: **[RESULTS_HARDENING.md](RESULTS_HARDENING.md)**.

The guarantee comes from **fail-open + a narrow scope**: the confident tier fires only on canonical,
single-buffer, fully-modeled shapes and abstains on everything it cannot prove. The cost is
coverage (recall), not soundness — the intended trade-off. Regression gate (70 cases, no GPU):

## The verifier sub-agent (the product surface)

A bigger orchestrator LLM calls a single local tool; the model + checker run on your infra.

```bash
# serve the verifier (needs a vLLM OpenAI endpoint for the model)
SERVED_MODEL=v7.1 VLLM_BASE_URL=http://localhost:8000/v1 python service/verifier_app.py --serve

# one fragment (token-minimal "brief" form) or a whole batch:
curl -s localhost:8731/verify  -d '{"code":"char b[8]; memcpy(b,s,16);","brief":true}'
curl -s localhost:8731/triage  -d '{"items":[{"id":"f1","code":"..."}, ...]}'
```

`/verify` returns `{verdict, confidence, tier, cwe, evidence, missing, meta}` where `verdict` is one
of `confident-vulnerable` / `confident-safe` (TRUST — deterministic), `model-opinion-*` (an
unverified hint), `needs-context` (with the exact callees/types/globals to resolve), or
`insufficient`. `/triage` runs a batch, **clears** the deterministic cases into a terse ledger the
orchestrator trusts verbatim, and **escalates** only the residual, packed token-minimally
(`service/triage.py`). Provider-agnostic tool definitions + reference loops for Claude (direct or
Bedrock) and OpenAI/Codex are in `service/tool_schema.py` and `examples/`.

## Results

- **Deterministic tier:** confident-wrong = 0 across 70 adversarial cases + 4 red-team rounds; on
  held-out synthetic bounds the confident slice is 90–100 % at confident-wrong = 0.
- **Real CVEs (SecVulEval slice):** structure-driven symbol enumeration hits the gold cross-function
  context **71 %** of the time vs the model's `[MISSING]` **4 %** — so retrieval is structural, not
  model-asked. The deterministic confident tier's *coverage* on real CVEs is ~0 (real bugs are
  parser/logic, not clean bounds/lifetime shapes); the lift there comes from model + resolved
  context, and the checker correctly abstains rather than guessing.
- **Model tier (detection), `.up6` contract** — real-world PrimeVul/DiverseVul buffer-family, 3-way
  scored. **DECIDED** = acc/P/R/F1 over rows it commits a verdict on; **CONSERVATIVE** counts
  abstain-on-a-true-vuln as a risk-flag (the security-triage metric). v7.1 trades recall for
  **precision** (DECIDED P 0.71–0.81) — consistent with the precision-first design; high-trust output
  is the deterministic checker, so the model tier is tuned conservative.

| model | split | DECIDED acc / P / R / F1 | CONSERV R / F1 | dec% / abst% |
|---|---|---|---|---|
| **v7.1** | realworld_test | 0.443 / **0.71** / 0.22 / 0.339 | 0.79 / 0.618 | 22 / 78 |
| **v7.1** | realworld_bench | 0.540 / **0.81** / 0.32 / 0.459 | 0.81 / 0.614 | 23 / 76 |
| **v7.1** | validation | 0.876 / 0.86 / 0.93 / **0.896** | 0.93 / 0.774 | 79 / 21 |

- **Actionable abstention (`[MISSING]`):** of abstained rows ~99 % emit `[MISSING]`, **60–87 %
  name the specific in-code symbol** that decides safety, and 62–91 % give a conditional verdict
  ("safe IFF `dst` covers `len`"). Inference specificity (60–87 %) exceeds the deterministic training
  labels (56 %) — the model generalized the pattern.
- **Held-out Juliet** (NIST Juliet 1.3, 556 balanced, `.up5`): DECIDED acc 0.70 / P 0.78 / F1 0.692;
  CONSERVATIVE catches **88 %** of true vulns. ~25 % are stubs the model correctly abstains on;
  possible synthetic-train overlap → treat as optimistic.
- **Dataset provenance:** the contrastive blind-mine was gated by a 32B-teacher de-risk probe —
  symmetry ratio **1.13** between VULN-pre-fix (0.30) and SAFE-post-fix (0.34) decision rates → PASS,
  so the SFT set is not VULNERABLE-skewed.

DECIDED F1 is modest *by design* — the value is the deterministic confident tier, not raw F1.

## Output contract (model tier)

```text
[SINK] [DESTINATION] [SOURCE] [CONSTRAINTS] [SCRATCHPAD] [MATH] [MISSING] [DECISION] [CONCLUSION]
```

Run inference under the **`.up6`** contract (`agent/prompts.py`): the system prompt declares the
3-way verdict, the `[DECISION]` bridge, and the `[MISSING]` rule (name the external symbol when
abstaining). Parse the verdict from `[CONCLUSION]`. The checker uses a second, separate raw-fact
prompt (`SYS_RAWFACT` in `agent/bounds_checker.py`) to elicit operands without the model multiplying.

## Repository layout

This repo is the **agent framework** — the runtime (model client + checker + verifier) and its
self-contained soundness gate. The model weights, training pipeline, and datasets live on
HuggingFace (links above); they are not vendored here.

```
agent/              the live AutoGen + Mem0 agent and the v8 checker/engine
  bounds_checker.py   deterministic checker: lifetime_uaf, verify_*/confidence_gate (confident-wrong=0)
  hybrid_decide.py    model-vs-checker arbitration + independence/whole-fragment contract
  context_engine.py   structure-driven cross-function context resolution
  repo_handle.py      blobless sparse partial clone of a CVE repo by commit SHA
  tiers.py            3-tier surface + confident-tier reporting
  prompts.py          the .up6 + SYS_RAWFACT inference contracts
  run.py team.py routing.py analyzer.py archivist.py model_client.py …  the agent loop
cpp_symbol.py       repo symbol resolution (resolve_capacity: unique-exact fail-open hinge)
service/            verifier_app.py (POST /verify, /triage) + tool_schema.py (Claude/OpenAI tools) + triage.py
examples/           claude_verifier_tool.py · openai_verifier_tool.py  (reference orchestrator loops)
scripts/            adversarial_invariant.py (the 70-case ship gate) · triage_smoke.py
```

## Limitations:

- **Confident tier is deliberately narrow.** It abstains on structs, multi-buffer fragments, offset
  aliases, unbounded/unknown write functions, function-like macros, non-adjacent free→use, and any
  operand it cannot independently corroborate. On real CVEs its coverage is ~0 — by design.
- **Regex is not provably exhaustive** on arbitrary C; the guarantee rests on fail-open, not on
  catching every construct. New exotic shapes route to abstain, never to a wrong confident verdict.
- **Model-tier abstention is high**  where the deciding bound lives in a
  caller/callee/global — honest, not a bug; `[MISSING]` + the structure-driven engine name and
  resolve what's needed.
- This repo **never calls a paid API** — the Claude/OpenAI adapters are reference loops you run with
  your own key; only orchestration leaves your infra, never the code under analysis.
  ## Docker

The verifier ships as a lean container — the deterministic path is stdlib-only, so the default image
carries no Python deps (just `git` + `ripgrep` for cross-function context). The model is served
separately by vLLM.

​```bash
docker compose up --build      # or: docker build -t memsafe-verifier . && docker run -p 8731:8731 memsafe-verifier
curl -s localhost:8731/verify -d '{"code":"void f(int*p){ free(p); p[0]=1; }"}'   # -> confident-vulnerable (no model needed)
​```

Point `VLLM_BASE_URL` at your vLLM endpoint (default `http://host.docker.internal:8000/v1`) and set
`SERVED_MODEL`. The built-in `HEALTHCHECK` exercises the deterministic UAF path, so the container
reports healthy without a model. Build with `--build-arg INSTALL_AGENT=1` to also bake in the
AutoGen + Mem0 agent loop.
