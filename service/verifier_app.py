#!/usr/bin/env python3
"""Local deterministic memory-safety VERIFIER service — the sub-agent a bigger LLM (Claude / Codex)
calls as a client-side tool. It runs entirely on the user's infra (private code never leaves):

  POST /verify  {code, repo_path?}  ->  {verdict, confidence, tier, evidence, cwe, missing, model_verdict}

Design (grounded in the measured reality):
  * the v8 checker owns a NARROW, VERIFIABLE slice (bounds / use-after-free with resolvable operands)
    -> when it fires, the verdict is DETERMINISTIC with confident-wrong = 0 (a frontier LLM cannot
    guarantee that). On real CVEs that slice is small, so most calls return `needs-context`
    (a STRUCTURALLY enumerated list of the callees/types/globals to resolve) or a labelled
    `model-opinion` the orchestrator must treat as a hint, not a fact.
  * UAF is short-circuited BEFORE any model call (zero inference for the clearest lifetime bugs).
  * fail-open everywhere: ambiguity -> abstain, never a fabricated confident verdict.

Requires a vLLM OpenAI endpoint serving the model (env VLLM_BASE_URL, SERVED_MODEL). stdlib only.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
import urllib.error

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "agent"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from prompts import up6_system, user_message               # noqa: E402
from bounds_checker import lifetime_uaf, CHECKER_VERSION, CONTRACT_VERSION  # noqa: E402
from hybrid_decide import hybrid_decide, extract_raw_facts  # noqa: E402
from context_engine import enumerate_symbols, resolve_and_assemble  # noqa: E402
from triage import triage as triage_batch, brief as brief_pack  # noqa: E402

BASE = os.getenv("VLLM_BASE_URL", "http://localhost:8000/v1")
# NOTE: keep this in sync with agent/config.py SERVED_MODEL — a skew between the served checkpoint
# and the rawfact contract the checker was tuned for is exactly what `meta` below makes auditable.
MODEL = os.getenv("SERVED_MODEL", "v71")
SYS = up6_system()


def _meta() -> dict:
    """Identity of the (model, checker, contract) tuple a confident verdict is only valid under —
    stamped on every response so the orchestrator/auditor can detect version skew or staleness."""
    return {"served_model": MODEL, "checker_version": CHECKER_VERSION, "contract_version": CONTRACT_VERSION}


def _verdict(t: str) -> str:
    s = (t or "").split("[CONCLUSION]")[-1].upper()
    m = re.search(r"(INSUFFICIENT_CONTEXT|NOT_VULNERABLE|VULNERABLE)", s)
    return m.group(1) if m else "UNP"


def _cwe(t: str) -> str:
    m = re.search(r"(CWE-\d+)", t or "")
    return m.group(1) if m else ""


def _chat(code: str, mt: int = 1280) -> str | None:
    body = json.dumps({"model": MODEL, "temperature": 0, "max_tokens": mt, "seed": 0,
                       "messages": [{"role": "system", "content": SYS},
                                    {"role": "user", "content": user_message(code)}]}).encode()
    req = urllib.request.Request(BASE.rstrip("/") + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer EMPTY"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read())["choices"][0]["message"]["content"]
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
        return None


def verify(code: str, repo_path: str | None = None) -> dict:
    """The sub-agent's core. Returns the tool-output schema (provider-agnostic, auditable)."""
    # structure-driven context assembly first (if a repo is provided), else the raw fragment
    eff, info = (code, {"resolved": False, "notes": []})
    if repo_path:
        eff, info = resolve_and_assemble(code, repo_path)

    # (1) UAF short-circuit — deterministic, no model call. Run on the ORIGINAL fragment so an
    # inlined callee body in the assembled context cannot inject a phantom free->use.
    lc = lifetime_uaf(code)
    if lc == "VULNERABLE":
        return {"verdict": "confident-vulnerable", "confidence": "deterministic", "tier": "confident",
                "cwe": "CWE-416", "evidence": "free(p) then same-block use of p before any reassignment",
                "missing": [], "model_verdict": None, "context_resolved": info["resolved"],
                "bound_in_fragment": True, "meta": _meta()}

    # (2) bounds path: model emits the verdict + raw operands, the checker arbitrates (gated).
    # The checker re-derives operands from `code` (the ORIGINAL fragment) as an independent witness,
    # never from the assembled `eff` the model read.
    out = _chat(eff)
    if out is None:
        return _needs(code, info, reason="model unavailable / fragment over context window")
    sv, cwe = _verdict(out), _cwe(out)
    try:
        rf = extract_raw_facts(eff, BASE, MODEL) or ""
    except Exception:
        rf = ""
    res = hybrid_decide(eff, sv, rf, repo_path, orig_code=code)
    src, v = res["source"], res["verdict"]

    if src == "checker":
        # bound_in_fragment is False when the deciding capacity came from repo context (not the
        # original fragment) — triage uses it to re-confirm a confident-SAFE rather than blind-clear.
        return {"verdict": "confident-vulnerable" if v == "VULNERABLE" else "confident-safe",
                "confidence": "deterministic", "tier": "confident",
                "cwe": cwe or ("CWE-416" if "UAF" in res.get("audit", "") else cwe),
                "evidence": res.get("audit") or "checker-corroborated bounds arithmetic",
                "missing": [], "model_verdict": sv, "context_resolved": info["resolved"],
                "bound_in_fragment": not info["resolved"], "meta": _meta()}
    if src == "sft" and v in ("VULNERABLE", "NOT_VULNERABLE"):
        return {"verdict": "model-opinion-vulnerable" if v == "VULNERABLE" else "model-opinion-safe",
                "confidence": "model", "tier": "needs-review", "cwe": cwe,
                "evidence": "model verdict NOT checker-corroborated — treat as a hint, verify before acting",
                "missing": [], "model_verdict": sv, "context_resolved": info["resolved"], "meta": _meta()}
    return _needs(code, info, model_verdict=sv, cwe=cwe)


def _needs(code: str, info: dict, *, model_verdict=None, cwe="", reason="") -> dict:
    sym = enumerate_symbols(code)
    missing = (sym["callees"] + sym["types"] + sym["globals"])[:12]
    return {"verdict": "needs-context" if missing else "insufficient",
            "confidence": "none", "tier": "insufficient", "cwe": cwe,
            "evidence": reason or "deciding capacity/bound/lifetime is set outside this fragment",
            "missing": missing, "model_verdict": model_verdict, "context_resolved": info["resolved"],
            "meta": _meta()}


# --- HTTP wrapper (stdlib) ---------------------------------------------------
def _serve(host="127.0.0.1", port=8731):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def _send(self, obj, code=200):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            path = self.path.rstrip("/")
            if path not in ("/verify", "/triage"):
                return self._send({"error": "POST /verify or /triage"}, 404)
            try:
                n = int(self.headers.get("Content-Length", 0))
                req = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                return self._send({"error": "bad json"}, 400)
            try:
                if path == "/triage":
                    items = req.get("items")
                    if not isinstance(items, list) or not items:
                        return self._send({"error": "missing 'items' (non-empty list)"}, 400)
                    return self._send(triage_batch(items, verify))
                if not req.get("code"):
                    return self._send({"error": "missing 'code'"}, 400)
                res = verify(req["code"], req.get("repo_path"))
                self._send(brief_pack(res) if req.get("brief") else res)
            except Exception as e:  # never crash the service on one bad request
                self._send({"verdict": "insufficient", "confidence": "none", "tier": "insufficient",
                            "error": str(e), "missing": []}, 200)

        def log_message(self, *a):
            pass

    print(f"verifier on http://{host}:{port}/verify  (model {MODEL} @ {BASE})", flush=True)
    ThreadingHTTPServer((host, port), H).serve_forever()


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--serve", action="store_true")
    ap.add_argument("--code", help="verify a single fragment from CLI (no HTTP)")
    ap.add_argument("--repo")
    ap.add_argument("--brief", action="store_true", help="emit the token-minimal triage pack")
    ap.add_argument("--batch", help="path to a JSON file [{id,code,repo_path?},...]; prints the triage envelope")
    ap.add_argument("--host", default=os.getenv("VERIFIER_HOST", "127.0.0.1"),
                    help="bind address (use 0.0.0.0 in a container; env VERIFIER_HOST)")
    ap.add_argument("--port", type=int, default=int(os.getenv("VERIFIER_PORT", "8731")))
    a = ap.parse_args()
    if a.batch:
        with open(a.batch) as f:
            items = json.load(f)
        print(json.dumps(triage_batch(items, verify), indent=2))
    elif a.code:
        res = verify(a.code, a.repo)
        print(json.dumps(brief_pack(res) if a.brief else res, indent=2))
    else:
        _serve(host=a.host, port=a.port)
