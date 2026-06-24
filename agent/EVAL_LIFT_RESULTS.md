# Context-lift experiment — does the agent improve detection?

Run: `agent/eval_context_lift.py` on 5 constructed cases (bounds vuln/safe; fragment that
needs an external array capacity / loop bound), v6 served by vLLM. Within-case control:
same fragment **with** the repo-resolved declarations vs **without**.

## Result (n=5)

| | correct |
|---|---|
| round1 — fragment alone (no context) | 1/5 |
| round2 OFF — re-prompt, empty repo (control) | 1/5 |
| round2 ON — resolved declarations **inlined** into the fragment | **2/5** |
| **retrieval lift** (correct with repo, not without) | **1/5** |

Retrieval itself works: 5/5 cases resolved the right declaration (e.g. `adapter[4]` + `#define
MAX 8`, `g_buf[8]`, `table[10]` + `LIMIT 32`).

## What we learned (the honest bottleneck has shifted)

1. **The orchestration + retriever are sound.** `cpp_symbol` finds the array capacity and macro
   value; the loop converts an abstention into a usable query. (rg-less pure-Python fallback used.)
2. **Appended `[CONTEXT…]` does NOT work; inlining the declaration INTO the `<slice>` does
   (partially).** v6 was trained on isolated fragments, so context pasted *after* the slice is
   still treated as "outside the fragment" and it keeps abstaining. Assembling the resolved
   declarations *into* the analyzed unit flipped `adapter_safe` to a correct NOT_VULNERABLE.
3. **The dominant remaining bottleneck is the model's quantitative reasoning, not retrieval.**
   Given `g_buf[8]` with `n<=16`, or `table[10]` with `i<32`, or `adapter[4]` with `i<8`, v6
   still failed to flag the overflow (it under-flags: leans NOT_VULNERABLE / abstain even when
   the numbers present an out-of-bounds access). It also under-abstained on `gbuf`/`table` in
   round1 (decided NOT_VULNERABLE instead of asking for the capacity).

## Conclusion / recommendation

- **Net lift with the current v6 model ≈ +1/5 (small).** The agentic-RAG loop does not, by
  itself, move detection much — consistent with the earlier "oracle probe" prediction: the
  flip-rate when given the missing definition is low.
- **Do NOT invest in a large RAG corpus yet.** The bottleneck is the model: (a) consuming
  inlined context and (b) doing capacity-vs-access arithmetic.
- **Highest-leverage next step = a context-augmented fine-tune (v7):** build training rows
  where the resolved declarations are *inlined* into the fragment and the verdict is the
  correctly-decided one (VULNERABLE when capacity < access). The agent's retriever then feeds
  the model in exactly the form it was trained on. This addresses the measured failure directly,
  far cheaper than a repo-scale RAG index.

Caveat: n=5 constructed cases — directionally clear (retrieval solid, model reasoning is the
limiter), but a larger set would tighten the numbers.
