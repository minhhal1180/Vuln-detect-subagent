#!/usr/bin/env python3
"""v8 hybrid arbitration: combine the v7.1 SFT verdict with the deterministic bounds checker.

NEVER-REGRESS invariant: the checker may OVERRIDE the SFT verdict only when confidence_gate passes
fully (which structurally excludes struct-member and early-return-guard sinks); otherwise the SFT
verdict stands. A bad/uncertain operand can therefore only ever fall back to SFT or abstain — never
a confident-wrong checker verdict.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bounds_checker import (SYS_RAWFACT, parse_rawfact, classify_sink,  # noqa: E402
                            checker_verdict, confidence_gate, lifetime_uaf)

_BOUNDS_HINT = ("[", "memcpy", "memmove", "memset", "strcpy", "strncpy")


def is_bounds_shape(code: str) -> bool:
    return any(h in code for h in _BOUNDS_HINT) and classify_sink(code) in ("bytes", "index")


def extract_raw_facts(code: str, base: str, model: str, *, timeout: int = 120) -> str:
    """Second, cheap model call: elicit ONE raw-fact line (max_tokens small, temp 0, seed 0)."""
    body = json.dumps({"model": model, "temperature": 0, "max_tokens": 120, "seed": 0,
                       "messages": [{"role": "system", "content": SYS_RAWFACT},
                                    {"role": "user", "content": code}]}).encode()
    req = urllib.request.Request(base.rstrip("/") + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer EMPTY"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]


def hybrid_decide(code: str, sft_verdict: str, rawfact_text: str, repo_path: str | None = None,
                  orig_code: str | None = None) -> dict:
    """Arbitrate. `rawfact_text` is the raw output of the second (SYS_RAWFACT) model call.
    `code` is the (possibly context-assembled) fragment the model analyzed; `orig_code` is the
    ORIGINAL pre-assembly fragment used as the independent operand witness (defaults to `code`).

    CONTRACT (load-bearing for confident-wrong=0 — the caller MUST honor it):
      `orig_code` is the genuine, unmodified fragment the user submitted, and `code` is either equal
      to it or a context-PREPENDED superset (resolve_and_assemble only ADDS external decls at the top;
      it never removes or rewrites the original's sinks, writes, or macros). verify() guarantees this
      by passing orig_code=code and code=resolve_and_assemble(code,...). If a caller instead feeds an
      orig_code that drops/alters a write the analyzed code contains, the independent witness is no
      longer independent and the guarantee does not hold — do not call it that way.

    Returns {verdict, source: 'checker'|'sft'|'abstain', agreed, signals, audit}.
    """
    out = {"verdict": sft_verdict, "source": "sft", "agreed": None, "signals": {}, "audit": ""}
    # LIFETIME axis first: a deterministic, gated UAF check (run on the ORIGINAL fragment so an
    # inlined callee body in the prepend cannot inject a phantom free->use). It fires a confident
    # VULNERABLE even when the SFT verdict abstained, and NEVER returns a confident 'safe'.
    lc = lifetime_uaf(orig_code if orig_code is not None else code)
    if lc is not None:
        out["verdict"] = lc
        out["source"] = "checker"
        out["agreed"] = (lc == sft_verdict)
        out["audit"] = f"[CHECKER-UAF]: free-then-use of a pointer -> {lc}"
        return out
    # abstention is owned by the SFT/[MISSING] path; the bounds checker never manufactures a verdict
    if sft_verdict not in ("VULNERABLE", "NOT_VULNERABLE"):
        out["source"] = "abstain" if sft_verdict == "INSUFFICIENT_CONTEXT" else "sft"
        return out
    if not is_bounds_shape(code):
        return out
    rf = parse_rawfact(rawfact_text)
    sig, ok = confidence_gate(code, rf, repo_path, orig_code=orig_code)
    out["signals"] = sig
    if not ok:
        return out  # SFT verdict stands (covers struct/guarded/unparsed/uncorroborated)
    family = sig.get("family", "ambiguous")
    cv = checker_verdict(rf, family)
    # ASYMMETRY: a confident-SAFE must certify the WHOLE fragment. If any write targets a buffer
    # outside the corroborated alias set, the checker has not proven the fragment safe -> defer to
    # SFT/abstain. A confident-VULNERABLE (a real overflow found in buf) is still allowed to fire.
    if cv == "NOT_VULNERABLE" and not sig.get("writes_accounted", True):
        return out
    out["verdict"] = cv
    out["source"] = "checker"
    out["agreed"] = (cv == sft_verdict)
    if cv != sft_verdict:
        out["audit"] = (f"[CHECKER]: SFT={sft_verdict} -> {cv} | "
                        f"cap={rf.elem_size * rf.cap_elems}B acc="
                        f"{rf.access if family == 'bytes' else rf.access * rf.elem_size}B fam={family}")
    return out
