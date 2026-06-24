#!/usr/bin/env python3
"""3-tier output surface + confident-tier reporting (pure, model-free).

The product thesis (validated on SecVulEval): a free local 3B cannot beat a frontier detector on
F1, but a deterministic checker can own a small CONFIDENT tier with precision >> the always-flag
baseline and confident-wrong = 0. This module turns hybrid_decide's `source` field into that tier
surface and computes the headline metric. It NEVER touches arbitration — accumulation only.

Tiers (from hybrid_decide result `res = {verdict, source, ...}`):
  confident     : source == 'checker'        -> a deterministic, source-corroborated verdict (ship it)
  needs-review  : source == 'sft' and decided -> the model's opinion; a human/orchestrator triages
  insufficient  : abstained / unparsed        -> route to context resolution; NEVER means 'safe'
"""
from __future__ import annotations


def tier_of(res: dict) -> str:
    src = res.get("source")
    v = res.get("verdict")
    if src == "checker":
        return "confident"
    if src == "sft" and v in ("VULNERABLE", "NOT_VULNERABLE"):
        return "needs-review"
    return "insufficient"


def tiered_result(res: dict) -> dict:
    """Public surface for a single decision: tier + verdict + auditable evidence."""
    t = tier_of(res)
    return {"tier": t,
            "verdict": res.get("verdict") if t != "insufficient" else "INSUFFICIENT_CONTEXT",
            "source": res.get("source"),
            "evidence": res.get("audit", ""),
            "signals": res.get("signals", {})}


def _correct(verdict: str, gt: int) -> bool:
    if verdict == "VULNERABLE":
        return gt == 1
    if verdict == "NOT_VULNERABLE":
        return gt == 0
    return False


def confident_report(records: list[dict]) -> dict:
    """records: list of {tier, verdict, gt(0/1)}. Returns the headline metrics."""
    n = len(records)
    conf = [r for r in records if r["tier"] == "confident"]
    nrev = [r for r in records if r["tier"] == "needs-review"]
    insf = [r for r in records if r["tier"] == "insufficient"]
    c_ok = sum(_correct(r["verdict"], r["gt"]) for r in conf)
    c_wrong = len(conf) - c_ok
    c_prec = c_ok / len(conf) if conf else 0.0
    # confident-VULNERABLE precision = the "beats always-flag" axis
    cvuln = [r for r in conf if r["verdict"] == "VULNERABLE"]
    cv_tp = sum(1 for r in cvuln if r["gt"] == 1)
    cv_prec = (cv_tp / len(cvuln)) if cvuln else None
    pos = sum(1 for r in records if r["gt"] == 1)
    always_flag_prec = pos / n if n else 0.0   # trivial "flag everything" precision = prevalence
    nr_ok = sum(_correct(r["verdict"], r["gt"]) for r in nrev)
    return {
        "n": n,
        "confident_n": len(conf), "confident_coverage": (len(conf) / n if n else 0.0),
        "confident_precision": c_prec, "confident_wrong": c_wrong,
        "confident_vuln_n": len(cvuln), "confident_vuln_precision": cv_prec,
        "always_flag_precision": always_flag_prec,
        "beats_always_flag": (cv_prec is not None and cv_prec > always_flag_prec),
        "needs_review_n": len(nrev), "needs_review_acc": (nr_ok / len(nrev) if nrev else 0.0),
        "insufficient_n": len(insf),
    }


def print_confident_report(records: list[dict], title: str = "") -> dict:
    rep = confident_report(records)
    print(f"\n=== CONFIDENT-TIER REPORT {title} ===")
    print(f"  n={rep['n']}  tiers: confident={rep['confident_n']} "
          f"needs-review={rep['needs_review_n']} insufficient={rep['insufficient_n']}")
    print(f"  CONFIDENT precision = {rep['confident_precision']:.3f}  "
          f"coverage = {rep['confident_coverage']:.3f}  CONFIDENT-WRONG = {rep['confident_wrong']}")
    cvp = rep['confident_vuln_precision']
    print(f"  CONFIDENT-VULNERABLE precision = {('%.3f' % cvp) if cvp is not None else 'n/a'}  "
          f"(n={rep['confident_vuln_n']})  vs always-flag = {rep['always_flag_precision']:.3f}  "
          f"-> beats always-flag: {rep['beats_always_flag']}")
    print(f"  needs-review acc = {rep['needs_review_acc']:.3f}")
    print(f"  GATES: confident-precision>0.85 {'PASS' if rep['confident_precision'] > 0.85 or not rep['confident_n'] else 'FAIL'}"
          f" | confident-wrong==0 {'PASS' if rep['confident_wrong'] == 0 else 'FAIL'}"
          f" | beats-always-flag {'PASS' if rep['beats_always_flag'] else 'n/a' if cvp is None else 'FAIL'}")
    return rep


if __name__ == "__main__":
    demo = [
        {"tier": "confident", "verdict": "VULNERABLE", "gt": 1},
        {"tier": "confident", "verdict": "NOT_VULNERABLE", "gt": 0},
        {"tier": "needs-review", "verdict": "VULNERABLE", "gt": 0},
        {"tier": "insufficient", "verdict": "INSUFFICIENT_CONTEXT", "gt": 1},
    ]
    print_confident_report(demo, "(demo)")
