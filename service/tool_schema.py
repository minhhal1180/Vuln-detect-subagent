#!/usr/bin/env python3
"""Provider-agnostic tool definition for the memory-safety verifier sub-agent, plus per-provider
wrappers (Anthropic / OpenAI) and a client that POSTs to the local verifier service.

The verifier runs LOCALLY (private code never leaves the user's infra). A bigger orchestrator
(Claude on Bedrock/direct, or OpenAI/Codex) calls it as a client-side tool: the model emits a tool
call, your loop POSTs {code, repo_path?} to /verify, you return the JSON, the model continues.
"""
from __future__ import annotations

import json
import urllib.request
import urllib.error

NAME = "memory_safety_verifier"

DESCRIPTION = (
    "Deterministically verify a C/C++ code fragment for memory-safety defects (buffer overflow / "
    "out-of-bounds: CWE-787/120/125/121/122, and use-after-free / double-free: CWE-416/415). "
    "CALL THIS whenever you suspect such a bug, before asserting a verdict yourself — it computes the "
    "bounds/lifetime arithmetic exactly (a deterministic checker, so a 'confident-*' verdict has "
    "confident-wrong = 0, which you cannot guarantee from reasoning alone). It returns one of: "
    "confident-vulnerable / confident-safe (TRUST these), model-opinion-* (a non-verified hint, "
    "treat with caution), needs-context (it lists the exact callees/types/globals it must see — "
    "fetch their definitions and call again), or insufficient. It runs locally on the user's code. "
    "Pass repo_path when the surrounding repository is available so it can resolve cross-function "
    "context itself. Out of scope (escalate to your own judgment): logic bugs, integer/sign issues, "
    "races, and anything that is not a bounds or lifetime defect."
)

INPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "code": {"type": "string",
                 "description": "The C/C++ function or fragment to verify."},
        "repo_path": {"type": "string",
                      "description": "Optional local path to the surrounding repo (or the checked-out "
                                     "vulnerable commit), so the verifier can resolve cross-function context."},
    },
    "required": ["code"],
    "additionalProperties": False,
}


def anthropic_tool() -> dict:
    """Tool definition for the Anthropic Messages API (Claude, direct or Bedrock)."""
    return {"name": NAME, "description": DESCRIPTION, "input_schema": INPUT_SCHEMA}


def openai_tool() -> dict:
    """Tool definition for the OpenAI / Codex chat-completions API (function calling)."""
    return {"type": "function",
            "function": {"name": NAME, "description": DESCRIPTION,
                         "parameters": INPUT_SCHEMA, "strict": False}}


def call_verifier(args: dict, url: str = "http://127.0.0.1:8731/verify", timeout: int = 200) -> dict:
    """Execute the tool: POST {code, repo_path?, brief?} to the local verifier service, return its JSON.
    This is the client-side execution both orchestrators route their tool call through.
    Pass brief=True to get the token-minimal triage pack (cleared -> a ledger line; else only the
    actionable fields) instead of the full verdict dict."""
    body = json.dumps({"code": args.get("code", ""), "repo_path": args.get("repo_path"),
                       "brief": args.get("brief", False)}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as e:
        return {"verdict": "insufficient", "confidence": "none", "tier": "insufficient",
                "error": f"verifier unreachable: {e}", "missing": []}


TRIAGE_NAME = "memory_safety_triage"

TRIAGE_DESCRIPTION = (
    "Triage a BATCH of C/C++ fragments for memory-safety defects in ONE call, instead of verifying "
    "each separately. The local deterministic checker SETTLES the simple cases (clear buffer "
    "overflow / use-after-free or clearly safe) so you don't have to reason about them: those come "
    "back in `cleared` as terse one-line ledger entries you TRUST verbatim (confident-wrong = 0). "
    "Only the residual that genuinely needs your judgment comes back in `escalate`, each packed to "
    "the minimum fields you must act on (action=fetch-context with the `need` symbols to resolve / "
    "review-hint with an unverified `model_hint` / use-judgment when the checker abstained). "
    "Use this to audit many functions cheaply: do NOT re-analyze `cleared`; spend reasoning only on "
    "`escalate`. Pass repo_path per item when the surrounding repo is available."
)

TRIAGE_INPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "items": {
            "type": "array",
            "description": "The fragments to triage in one batch.",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Caller-chosen id echoed back in the ledger/packs."},
                    "code": {"type": "string", "description": "The C/C++ function or fragment."},
                    "repo_path": {"type": "string", "description": "Optional local repo path for cross-function resolution."},
                },
                "required": ["code"],
            },
        }
    },
    "required": ["items"],
    "additionalProperties": False,
}


def anthropic_triage_tool() -> dict:
    """Batch-triage tool definition for the Anthropic Messages API."""
    return {"name": TRIAGE_NAME, "description": TRIAGE_DESCRIPTION, "input_schema": TRIAGE_INPUT_SCHEMA}


def openai_triage_tool() -> dict:
    """Batch-triage tool definition for the OpenAI / Codex chat-completions API."""
    return {"type": "function",
            "function": {"name": TRIAGE_NAME, "description": TRIAGE_DESCRIPTION,
                         "parameters": TRIAGE_INPUT_SCHEMA, "strict": False}}


def call_triage(args: dict, url: str = "http://127.0.0.1:8731/triage", timeout: int = 600) -> dict:
    """Execute the batch tool: POST {items:[...]} to the local /triage endpoint, return the envelope
    {summary, cleared:[ledger lines], escalate:[packs], token_saved_est}. Fail-open on transport."""
    body = json.dumps({"items": args.get("items", [])}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as e:
        return {"summary": {"total": len(args.get("items", [])), "cleared_local": 0, "escalated": 0},
                "cleared": [], "escalate": [], "error": f"verifier unreachable: {e}"}


ORCHESTRATOR_SYSTEM_HINT = (
    "You have two local tools. memory_safety_verifier verifies ONE C/C++ fragment; "
    "memory_safety_triage triages a BATCH in one call — PREFER it when auditing several functions. "
    "Policy: for any suspected buffer-overflow or use-after-free, call a tool and DEFER to "
    "'confident-vulnerable'/'confident-safe' verdicts (deterministic, confident-wrong = 0). "
    "From triage: the `cleared` ledger is SETTLED — trust each line verbatim and do NOT re-analyze "
    "those functions; spend your reasoning only on the `escalate` list. "
    "For an escalated item: action=fetch-context -> resolve its `need` symbols (or pass repo_path) "
    "and call again; action=review-hint -> treat `model_hint` as an UNVERIFIED hint, confirm before "
    "acting; action=use-judgment -> the checker abstained, decide it yourself. "
    "Treat 'insufficient'/escalated as 'unknown', never as 'safe'. Never present a post-abstain "
    "guess as verifier-confirmed. To minimize tokens, request brief=true on single verifies."
)
