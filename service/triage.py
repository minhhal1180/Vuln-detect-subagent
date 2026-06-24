#!/usr/bin/env python3
"""Triage + packing layer that sits IN FRONT of the memory-safety verifier so a bigger
orchestrator LLM (Claude / Codex) spends as few tokens as possible.

The local deterministic checker already SETTLES the simple cases (confident-vulnerable /
confident-safe, confident-wrong = 0). There is no reason to make a frontier model re-reason
about those. This layer therefore:

  (1) CLEARS the settled cases locally -> the orchestrator receives them as a terse one-line
      LEDGER entry it can trust verbatim (no re-analysis, no judgment spent).
  (2) ESCALATES only the residual (needs-context / model-opinion / insufficient), PACKED into a
      token-minimal structure that carries ONLY the fields the orchestrator must act on
      (the missing symbols to fetch, or the unverified hint to weigh) — empties dropped.

Invariants (load-bearing):
  * NEVER changes a verdict. It only routes + compresses what verify() already decided, so the
    checker's confident-wrong = 0 guarantee is untouched.
  * Fail-open: anything not deterministically settled (insufficient / model-opinion / needs-context)
    is ESCALATED, never silently cleared as safe. Uncertainty is always surfaced to the orchestrator.

stdlib only.
"""
from __future__ import annotations

import json

# verdict -> (escalate?, action verb the orchestrator should take)
#   trust-*      : the checker settled it; include in ledger, do NOT re-reason.
#   fetch-context: resolve the listed symbols (or pass repo_path) and call again.
#   review-hint  : an UNVERIFIED model opinion; weigh it, don't trust it.
#   use-judgment : the checker abstained; this one genuinely needs the big brain.
_DISPOSITION = {
    "confident-vulnerable":     (False, "trust-vulnerable"),
    "confident-safe":           (False, "trust-safe"),
    "needs-context":            (True,  "fetch-context"),
    "model-opinion-vulnerable": (True,  "review-hint"),
    "model-opinion-safe":       (True,  "review-hint"),
    "insufficient":             (True,  "use-judgment"),
}


def disposition(res: dict) -> dict:
    """Map a verify() result to {escalate, action}. Unknown verdicts fail-open to escalate.

    Asymmetric safety: a confident-SAFE whose deciding bound was resolved from EXTERNAL context
    (bound_in_fragment is False) is NOT blind-cleared — it is escalated as 'confirm-safe' so the
    orchestrator re-confirms before dropping the function from review. A false-safe is the worst
    failure (a real bug silently removed from attention), so only an in-fragment-decided safe is
    auto-cleared. confident-VULNERABLE is always cleared (a wrong flag is self-correcting)."""
    v = res.get("verdict")
    if v == "confident-safe" and res.get("bound_in_fragment") is False:
        return {"escalate": True, "action": "confirm-safe"}
    esc, action = _DISPOSITION.get(v, (True, "use-judgment"))
    return {"escalate": esc, "action": action}


def ledger_line(res: dict, cid=None) -> str:
    """One terse, trustworthy line for a CLEARED (checker-settled) case."""
    v = res.get("verdict")
    head = "VULN" if v == "confident-vulnerable" else ("SAFE" if v == "confident-safe" else str(v))
    parts = [f"{cid}: " if cid is not None else "", head]
    if v == "confident-vulnerable":
        if res.get("cwe"):
            parts.append(" " + res["cwe"])
        ev = (res.get("evidence") or "").strip()
        if ev:
            parts.append(" - " + ev[:100])
    return "".join(parts)


def pack(res: dict, cid=None) -> dict:
    """Token-minimal pack of an ESCALATED case: only the actionable fields, empties dropped."""
    out = {}
    if cid is not None:
        out["id"] = cid
    out["verdict"] = res.get("verdict")
    if res.get("cwe"):
        out["cwe"] = res["cwe"]
    ev = (res.get("evidence") or "").strip()
    if ev:
        out["why"] = ev[:160]
    miss = res.get("missing") or []
    if miss:
        out["need"] = miss[:12]
    mv = res.get("model_verdict")
    if mv and mv not in ("UNP", "INSUFFICIENT_CONTEXT"):  # not an actionable hint
        out["model_hint"] = mv
    out.update(disposition(res))
    return out


def brief(res: dict, cid=None) -> dict:
    """Single-item brief: a cleared case collapses to {ledger}, else the escalate pack."""
    d = disposition(res)
    if not d["escalate"]:
        line = ledger_line(res, cid)
        out = {"cleared": True, "ledger": line, "verdict": res.get("verdict")}
        if cid is not None:
            out["id"] = cid
        return out
    return pack(res, cid)


def approx_tokens(obj) -> int:
    """Cheap token estimate (~4 chars/token) for reporting the savings — not exact."""
    return max(1, len(json.dumps(obj, separators=(",", ":"))) // 4)


def triage(items, verify_fn) -> dict:
    """Run a BATCH through verify_fn, partition into a cleared ledger vs a packed escalate list.

    items: [{id?, code, repo_path?}, ...]
    verify_fn(code, repo_path) -> the verify() result dict.
    Returns {summary, cleared:[ledger lines], escalate:[packs], token_saved_est}.
    A per-item failure fails open to escalate=use-judgment (never dropped, never cleared-safe).
    """
    cleared, escalate, full = [], [], []
    for it in items:
        cid = it.get("id")
        try:
            res = verify_fn(it.get("code", ""), it.get("repo_path"))
        except Exception as e:  # never let one bad item sink the batch
            res = {"verdict": "insufficient", "confidence": "none", "tier": "insufficient",
                   "evidence": f"verify failed: {e}", "missing": []}
        full.append(res)
        if disposition(res)["escalate"]:
            escalate.append(pack(res, cid))
        else:
            cleared.append(ledger_line(res, cid))

    envelope = {
        "summary": {"total": len(items), "cleared_local": len(cleared), "escalated": len(escalate)},
        "cleared": cleared,
        "escalate": escalate,
    }
    # what the orchestrator would have paid for the raw verify() dicts vs this envelope
    raw = approx_tokens(full)
    env = approx_tokens(envelope)
    envelope["token_saved_est"] = {"raw": raw, "packed": env, "saved_pct": round(100 * (raw - env) / raw) if raw else 0}
    return envelope


ORCHESTRATOR_TRIAGE_HINT = (
    "Triage envelope: items in `cleared` were SETTLED by the deterministic checker — trust each "
    "ledger line verbatim and do NOT re-analyze them. Spend your reasoning ONLY on `escalate`: "
    "action=fetch-context -> resolve `need` symbols (or pass repo_path) and re-verify; "
    "action=review-hint -> treat `model_hint` as unverified, confirm before acting; "
    "action=use-judgment -> the checker abstained, this one is yours. Never treat an escalated "
    "item as safe by default."
)
