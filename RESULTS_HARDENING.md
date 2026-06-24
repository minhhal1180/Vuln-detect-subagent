# v8 confident-tier checker — adversarial hardening (confident-wrong = 0)

This documents the adversarial hardening of the deterministic **confident tier** of the
memory-safety verifier (`agent/bounds_checker.py` + `agent/hybrid_decide.py`). The load-bearing
invariant is **confident-wrong = 0**: when the checker emits a `confident-*` verdict it is
deterministic and must never be wrong. Everything it cannot prove must **fail open to abstain**
(route to the SFT/needs-context tier), never to a fabricated confident verdict.

## What the confident tier is

The 3B model emits raw operands (`BUF / ELEM_SIZE / CAP_ELEMS / ACCESS` via `SYS_RAWFACT`); Python
does the arithmetic and **independently re-derives every operand from the source**. The checker
overrides the model verdict (`source="checker"`) **only** when every independent witness corroborates
and all structural vetoes clear. A wrong/uncertain operand can therefore only fall back to SFT/abstain.
A separate `lifetime_uaf` axis emits a confident use-after-free verdict on the clearest free→use shape.

## Methodology — 4 multi-agent red-team rounds

Each round ran a workflow of independent attacker agents trying to construct an input
`(code, model-operands)` that makes the checker emit a **confident-wrong** verdict
(false-confident-vulnerable OR false-confident-safe). **Every candidate was executed against the
real checker** and only confirmed (realizable + reproduced) breaks were counted. After each round the
confirmed classes were fixed at the **class level** (not per-instance) and locked into the offline
regression gate `scripts/adversarial_invariant.py`. Each subsequent round attacked the fixed code.

Realizability contract enforced from round 2 on: `orig_code` is the genuine original fragment and
`code` (eff) is `orig_code` with external decls **prepended only** (so `code` ends with `orig_code`);
candidates that mutate/drop the original's writes are non-deployable artifacts and were excluded.

### Convergence

| Round | Confirmed breaks | New classes attacked |
|------:|-----------------:|----------------------|
| 1 | 14 (11 real + 3 artifacts) | free-then-return guard, 2D arrays, shadowed buffers, UAF in comments/strings, repo self-corroboration |
| 2 | 22 | pointer-to-pointer alias renewal, multi-word types (`long int`…), alias tunnel-vision, pointer-arith / compound / cast write forms, macro precedence |
| 3 | 16 | `wchar_t/char16_t/char32_t` mis-sizing, `strncpy/snprintf`/unknown copy fns, negative index, redefined `free`, multi-buffer tunnel vision |
| 4 | **8** | `__int128`/`__int64`, `_Complex`, octal literals, `++`/`--` writes, `<<=`/`>>=`, function-like-macro writes |

Break count **decreases** (14 → 22 → 16 → 8) while the surviving classes become progressively more
exotic. ~60 distinct confident-wrong classes were closed.

## Fixes, by class

**UAF (`lifetime_uaf`)** — fires only on a STANDALONE `free(p);` immediately followed (whitespace /
semicolons only) by a direct deref `p[ / p-> / *p`. ANY intervening statement, a control-flow
boundary, a comment/string mention of `p`, a `realloc`, or a redefined/overloaded `free` ⇒ abstain.
(Comments and string literals are blanked by `_strip_noncode` before scanning.)

**Capacity (`_all_decls` / `resolve_cap_inslice` / `_elem_type_size`)** — multi-dimensional decls fold
to the PRODUCT of all dimensions; same-name shadowed/duplicate decls with distinct capacities ⇒
ambiguous ⇒ abstain. Element types are sized by type RANK, handling multi-word spellings
(`short int`=2, `long int`/`long long`=8, `long double`=16), wide chars (`wchar_t`=4, `char16_t`=2,
`char32_t`=4), `__int128`=16, and `_Complex` (= 2× base). Macros expand TEXTUALLY (so
`#define CAP 4+4` used as `buf[CAP*2]` is `4+4*2`==12, never `(4+4)*2`); `64/8` is not truncated; C
octal literals (`010`==8) are parsed as octal. Cross-file capacity uses `resolve_capacity` reading the
repo directly, `exact` only on a unique single-file size with no unresolved same-name duplicate.

**Access (`verify_access`)** — re-derives the WORST-CASE access over ALL write channels: copies,
`name[K] (op)=` including compound (`^= += <<= >>=`) and `++`/`--`, pointer-arith `*(name+K)=`, and
`*name=`. It is **alias-set aware** (`_alias_names`): writes through any clean alias `T *q = buf;`
count toward the same buffer. It VETOES (abstain) on a pointer-cast applied to the buffer, an
unbounded string write (`strcpy/sprintf/gets/scanf`), the buffer passed as the first argument to any
unmodeled call (`strncpy/snprintf/wmemcpy/custom…`), an offset alias (`q = buf + 4`), a negative
index, or any write index it cannot resolve or guard-tie. An index guard `if(V </<= K)` only counts
when its block textually encloses the matching `buf[V]` write (dead/unrelated guards do not inflate).

**Independence** — all operand witnesses are re-derived from `orig_code` (pre-context), never from the
prepended block the model read, so a wrong prepend cannot self-corroborate.

### Two structural meta-fixes (the ones that stopped the whack-a-mole)

1. **`writes_accounted` (whole-fragment SAFE certification).** A `confident-safe` is REFUSED if any
   write in the fragment targets a buffer OUTSIDE the corroborated buffer's alias set — another array,
   another pointer, a copy/string-write to another destination, or any write reachable through a
   function-like macro (`_other_writes`). This closes the entire "multi-buffer tunnel vision" class:
   the checker may only certify the fragment safe if it accounted for every write. The
   `confident-vulnerable` direction is unaffected (a real overflow found in `buf` is still valid).
2. **Alias-set-aware access** (above) — closes the entire "overflow through a different alias name"
   class in one rule rather than per write-form.

## Honest conclusion

**confident-wrong = 0 on arbitrary C via regex is asymptotic, not provably exhaustive.** Each round
closes a class, but C always has another exotic construct (round 4 needed `__int128`/`_Complex`/octal
to break anything). The real guarantee is **fail-open + a narrow scope**: the confident tier fires only
on canonical, single-buffer, fully-modeled shapes, and abstains on everything else. The cost is
**coverage (recall), not soundness** — which is the intended trade-off, and on real CVEs (where
confident-tier coverage is already ~0) it costs essentially nothing while making the invariant far
more robust.

## Confident-tier scope (what fires vs abstains)

Fires `confident-*` only when: a single buffer (+ its clean aliases), a fully-resolvable capacity and
element size, every write channel accounted, all in-fragment (or repo-`exact`) — and for a SAFE
verdict, the WHOLE fragment's writes are accounted. Abstains (→ SFT / needs-context) on: structs/unions
(member-access or `struct`/`typedef` veto), inverted/early-return guards, multi-buffer fragments,
aliases with offsets or casts, unbounded/unknown write functions, unresolved indices/capacities,
function-like macros, redefined `free`, non-adjacent free→use, and any operand that fails independent
corroboration.

## Reproduce

```
python scripts/adversarial_invariant.py     # 70 cases, NO GPU/vLLM — asserts confident-wrong = 0
```

The gate reconstructs the model operands each attacker supplied and asserts the checker either
abstains or returns the correct confident verdict, plus positive regressions that the working
confident tier still fires. Stamp of record: `CHECKER_VERSION = "v8.2-redteam-hardened"`,
`CONTRACT_VERSION = "rawfact-1"` (emitted in every `/verify` response's `meta`).

## Key files

- `agent/bounds_checker.py` — `lifetime_uaf`, `_elem_type_size`, `_all_decls`, `verify_elem_size`,
  `resolve_cap_inslice`, `verify_access`, `_alias_names`, `_other_writes`, `confidence_gate`.
- `agent/hybrid_decide.py` — arbitration + the SAFE-direction `writes_accounted` enforcement + the
  `orig_code` independence contract.
- `cpp_symbol.py` — `resolve_capacity` (unique-single-file `exact` hinge, surfaces `elem_size`).
- `scripts/adversarial_invariant.py` — the 70-case offline ship gate.
