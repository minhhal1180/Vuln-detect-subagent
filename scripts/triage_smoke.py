#!/usr/bin/env python3
"""Offline smoke test for service/triage.py — NO GPU / NO vLLM.

Feeds synthetic verify() results (one per verdict class) through the triage layer and asserts:
  * confident-* are CLEARED (not escalated), uncertain ones are ESCALATED (fail-open),
  * insufficient/model-opinion/needs-context are NEVER silently cleared as safe,
  * packs drop empty fields and carry only actionable data,
  * the envelope is smaller than the raw verify() dicts (the token win).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "service"))
from triage import triage, brief, disposition, pack, approx_tokens  # noqa: E402

# Canned verify() outputs keyed by the id we will pass in.
CANNED = {
    "ovf":   {"verdict": "confident-vulnerable", "confidence": "deterministic", "tier": "confident",
              "cwe": "CWE-120", "evidence": "cap=8B acc=16B -> overflow", "missing": [], "model_verdict": "VULNERABLE"},
    "uaf":   {"verdict": "confident-vulnerable", "confidence": "deterministic", "tier": "confident",
              "cwe": "CWE-416", "evidence": "free(p) then use of p before any reassignment", "missing": [], "model_verdict": None},
    "safe":  {"verdict": "confident-safe", "confidence": "deterministic", "tier": "confident",
              "cwe": "", "evidence": "checker-corroborated bounds arithmetic", "missing": [], "model_verdict": "NOT_VULNERABLE"},
    "ctx":   {"verdict": "needs-context", "confidence": "none", "tier": "insufficient", "cwe": "",
              "evidence": "deciding capacity/bound/lifetime is set outside this fragment",
              "missing": ["get_len", "struct Buf", "g_table"], "model_verdict": "INSUFFICIENT_CONTEXT"},
    "hint":  {"verdict": "model-opinion-vulnerable", "confidence": "model", "tier": "needs-review",
              "cwe": "CWE-787", "evidence": "model verdict NOT checker-corroborated — treat as a hint",
              "missing": [], "model_verdict": "VULNERABLE"},
    "unk":   {"verdict": "insufficient", "confidence": "none", "tier": "insufficient", "cwe": "",
              "evidence": "deciding bound is set outside this fragment", "missing": [], "model_verdict": "UNP"},
}

ITEMS = [{"id": k, "code": f"// {k}"} for k in CANNED]


def fake_verify(code, repo_path=None):
    return CANNED[code.split()[-1]]


def main():
    env = triage(ITEMS, fake_verify)

    # 1) partition correctness
    assert env["summary"] == {"total": 6, "cleared_local": 3, "escalated": 3}, env["summary"]
    cleared_ids = {ln.split(":")[0] for ln in env["cleared"]}
    assert cleared_ids == {"ovf", "uaf", "safe"}, cleared_ids
    esc_ids = {p["id"] for p in env["escalate"]}
    assert esc_ids == {"ctx", "hint", "unk"}, esc_ids

    # 2) fail-open: nothing uncertain is cleared-as-safe; all escalations marked escalate=True
    assert all(p["escalate"] is True for p in env["escalate"])
    actions = {p["id"]: p["action"] for p in env["escalate"]}
    assert actions == {"ctx": "fetch-context", "hint": "review-hint", "unk": "use-judgment"}, actions

    # 3) packs carry ONLY actionable fields (empties dropped)
    ctx = next(p for p in env["escalate"] if p["id"] == "ctx")
    assert ctx["need"] == ["get_len", "struct Buf", "g_table"]
    assert "cwe" not in ctx  # empty cwe dropped
    hint = next(p for p in env["escalate"] if p["id"] == "hint")
    assert hint["cwe"] == "CWE-787" and hint["model_hint"] == "VULNERABLE"
    unk = next(p for p in env["escalate"] if p["id"] == "unk")
    assert "model_hint" not in unk  # UNP dropped
    assert "need" not in unk        # empty missing dropped

    # 4) ledger lines are terse + trustworthy
    ovf_line = next(ln for ln in env["cleared"] if ln.startswith("ovf"))
    assert "VULN" in ovf_line and "CWE-120" in ovf_line
    safe_line = next(ln for ln in env["cleared"] if ln.startswith("safe"))
    assert safe_line == "safe: SAFE", safe_line

    # 5) single-item brief: cleared collapses to a ledger, escalate stays a pack
    b_clear = brief(CANNED["safe"], "safe")
    assert b_clear["cleared"] is True and b_clear["ledger"] == "safe: SAFE"
    b_esc = brief(CANNED["ctx"], "ctx")
    assert b_esc["escalate"] is True and b_esc["action"] == "fetch-context"

    # 6) token win: envelope smaller than the raw verify() dicts
    raw = approx_tokens(list(CANNED.values()))
    saved = env["token_saved_est"]
    assert saved["packed"] < saved["raw"], saved
    assert saved["saved_pct"] > 0, saved

    print("ALL TRIAGE SMOKE CHECKS PASSED")
    print(f"  partition: cleared={env['summary']['cleared_local']} escalate={env['summary']['escalated']}")
    print(f"  token est: raw~{saved['raw']}  packed~{saved['packed']}  saved {saved['saved_pct']}%")
    print("  cleared ledger:")
    for ln in env["cleared"]:
        print("    " + ln)
    print("  escalate packs:")
    for p in env["escalate"]:
        print("    " + str(p))


if __name__ == "__main__":
    main()
