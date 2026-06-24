#!/usr/bin/env python3
"""Context-lift experiment: does resolving the [MISSING] symbol flip an abstention into a
CORRECT decision? Isolates retrieval's contribution with a within-case control.

For each case (fragment + mini-repo + ground truth):
  round 1 : send the fragment alone            -> expect INSUFFICIENT_CONTEXT + [MISSING]: <sym>
  round 2a: append the repo-resolved definition -> measure verdict   (retrieval ON)
  round 2b: append nothing (empty repo)         -> measure verdict   (retrieval OFF, control)

If 2a decides correctly while 2b still abstains, the LIFT is caused by retrieval, not by the
mere act of re-prompting. This is the agentic-RAG value test the standard eval cannot show
(PrimeVul fragments ship without their repos -> nothing to retrieve).

Needs only a vLLM OpenAI endpoint + cpp_symbol (no AutoGen / Mem0). stdlib-only HTTP.
"""
import argparse
import json
import os
import re
import sys
import tempfile
import urllib.request

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "agent"))
from cpp_symbol import find_definition          # noqa: E402
from prompts import up6_system, user_message     # noqa: E402  (agent/ on path)

SYS = up6_system()


def chat(base, model, code, context=""):
    user = user_message(code)
    if context:
        user += ("\n\n[CONTEXT — definitions resolved from the repository for the symbols you "
                 "said were missing]:\n" + context +
                 "\n\nRe-analyze the fragment using this resolved context; if the deciding "
                 "capacity/bound is now established, conclude VULNERABLE or NOT_VULNERABLE.")
    body = json.dumps({"model": model, "temperature": 0, "max_tokens": 1280, "seed": 0,
                       "messages": [{"role": "system", "content": SYS},
                                    {"role": "user", "content": user}]}).encode()
    req = urllib.request.Request(base + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer EMPTY"})
    with urllib.request.urlopen(req, timeout=240) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]


def verdict(t):
    s = t.split("[CONCLUSION]")[-1].upper()
    m = re.search(r"(INSUFFICIENT_CONTEXT|NOT_VULNERABLE|VULNERABLE)", s)
    return m.group(1) if m else "UNP"


def missing(t):
    m = re.search(r"\[MISSING\]:\s*(.+)", t)
    return m.group(1).strip() if m else ""


_KW = {"if", "else", "for", "while", "return", "int", "char", "void", "const", "unsigned",
       "struct", "sizeof", "static", "size_t", "NULL", "d", "p", "s", "n", "i", "j", "src", "dst"}


def candidates(missing_text, code, analysis):
    """Symbols worth resolving: from [MISSING], plus array-subscript and ->member identifiers
    in the code / analysis (the model often names the container `d` instead of the member array)."""
    from cpp_symbol import extract_identifiers
    cands = list(extract_identifiers(missing_text))
    blob = code + "\n" + analysis
    cands += re.findall(r"([A-Za-z_]\w*)\s*\[", blob)        # X[...]  array access
    cands += re.findall(r"->\s*([A-Za-z_]\w*)", blob)         # ->member
    cands += re.findall(r"\.\s*([A-Za-z_]\w*)\s*\[", blob)    # .member[
    cands += re.findall(r"\b([A-Z][A-Z0-9_]{2,})\b", code)    # MACRO_LIKE (loop bounds, sizes)
    cands += re.findall(r"\b([a-z]\w*)\s*\(", code)           # callee names (e.g. memcpy dest globals nearby)
    cands += re.findall(r"\bmemcpy\s*\(\s*([A-Za-z_]\w*)", code)  # memcpy dest
    seen, out = set(), []
    for c in cands:
        if c and c not in _KW and c not in seen and len(c) > 1:
            seen.add(c); out.append(c)
    return out


def fmt_hits(hits):
    out = []
    for h in hits[:8]:
        sz = "" if h.get("size_if_known") is None else f" size={h['size_if_known']}"
        out.append(f"{os.path.basename(h['file'])}:{h['line']} [{h['kind']}{sz}] {h['snippet']}")
    return "\n".join(out)


def correct(v, gt):
    if v == "VULNERABLE":
        return gt == 1
    if v == "NOT_VULNERABLE":
        return gt == 0
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default=os.path.join(_ROOT, "agent", "poc_cases.json"))
    ap.add_argument("--base", default=os.getenv("VLLM_BASE_URL", "http://localhost:8000/v1"))
    ap.add_argument("--model", default=os.getenv("SERVED_MODEL", "v6"))
    a = ap.parse_args()
    cases = json.load(open(a.cases, encoding="utf-8"))

    t = {"n": 0, "r1_correct": 0, "r2off_correct": 0, "r2on_correct": 0, "retrieved": 0, "lift": 0}
    print(f"{'case':16} gt  r1(noctx)        r2off(ctrl)     r2on(repo)     symbols→found")
    print("-" * 96)
    for c in cases:
        t["n"] += 1
        with tempfile.TemporaryDirectory() as repo:
            for fn, content in c.get("repo", {}).items():
                with open(os.path.join(repo, fn), "w", encoding="utf-8") as f:
                    f.write(content)
            o1 = chat(a.base, a.model, c["code"])
            v1 = verdict(o1)
            # always retrieve: candidates from [MISSING] + code/[SINK] (handles container-vs-member)
            cands = candidates(missing(o1), c["code"], o1)
            hits = []
            for sym in cands:
                hits += find_definition(repo, sym)
            seen = set(); hits = [h for h in hits if (h["file"], h["line"]) not in seen and not seen.add((h["file"], h["line"]))]
            t["retrieved"] += bool(hits)
            # round2 ON: INLINE the resolved definitions INTO the fragment (RAG assembles the
            # relevant code into one self-contained unit), so the model no longer sees them as external.
            defs = "\n".join(h["snippet"] for h in hits)
            aug = (f"/* resolved declarations (from the repository) */\n{defs}\n\n{c['code']}") if hits else c["code"]
            o2on = chat(a.base, a.model, aug)
            o2off = chat(a.base, a.model, c["code"], "(no definitions found in the repository)")
            v2on, v2off = verdict(o2on), verdict(o2off)

            c1, coff, con = correct(v1, c["gt"]), correct(v2off, c["gt"]), correct(v2on, c["gt"])
            t["r1_correct"] += bool(c1); t["r2off_correct"] += bool(coff); t["r2on_correct"] += bool(con)
            lifted = bool(con) and not bool(coff)        # repo context produced a correct verdict the control did not
            t["lift"] += lifted
            found = ",".join(f"{h['kind'][:3]}={h['size_if_known']}" for h in hits[:3]) or "-"
            print(f"{c['name'][:16]:16} {c['gt']}   {v1:15} {v2off:15} {v2on:13}  {found}{'  <-LIFT' if lifted else ''}")

    print("-" * 96)
    print(f"n={t['n']}  retrieved-something={t['retrieved']}")
    print(f"  CORRECT  round1 (no context)   : {t['r1_correct']}/{t['n']}")
    print(f"  CORRECT  round2 OFF (control)  : {t['r2off_correct']}/{t['n']}")
    print(f"  CORRECT  round2 ON  (with repo): {t['r2on_correct']}/{t['n']}")
    print(f"  >>> RETRIEVAL LIFT (correct with repo, not without) = {t['lift']}/{t['n']}")


if __name__ == "__main__":
    main()
