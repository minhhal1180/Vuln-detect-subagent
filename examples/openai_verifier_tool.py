#!/usr/bin/env python3
"""Reference adapter: an OpenAI / Codex (orchestrator) calls the LOCAL memory-safety verifier as a
function-calling tool. The local 3B + deterministic checker run on YOUR infra; only the
orchestration goes to OpenAI, so private code never leaves for the bounds/lifetime check.

Run:  python service/verifier_app.py --serve            # start the local verifier (needs vLLM)
      OPENAI_API_KEY=...  python examples/openai_verifier_tool.py "audit this: <code>"

Requires: pip install openai   (the user's own key — this repo never calls a paid API itself.)
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "service"))
from tool_schema import (openai_tool, openai_triage_tool, call_verifier, call_triage,  # noqa: E402
                         NAME, TRIAGE_NAME, ORCHESTRATOR_SYSTEM_HINT)

BASE_URL = os.getenv("VERIFIER_BASE", "http://127.0.0.1:8731")
VERIFIER_URL = os.getenv("VERIFIER_URL", BASE_URL + "/verify")
TRIAGE_URL = os.getenv("TRIAGE_URL", BASE_URL + "/triage")
MODEL = os.getenv("OPENAI_MODEL", "gpt-5-codex")


def _dispatch(name: str, args: dict) -> dict:
    """Route a tool call to the right local endpoint (single verify vs batch triage)."""
    if name == TRIAGE_NAME:
        return call_triage(args, TRIAGE_URL)
    return call_verifier(args, VERIFIER_URL)


def run(user_text: str) -> str:
    from openai import OpenAI
    client = OpenAI()
    tools = [openai_tool(), openai_triage_tool()]
    messages = [{"role": "system", "content": ORCHESTRATOR_SYSTEM_HINT},
                {"role": "user", "content": user_text}]
    while True:
        resp = client.chat.completions.create(model=MODEL, tools=tools, messages=messages)
        msg = resp.choices[0].message
        if not msg.tool_calls:
            return msg.content or ""
        messages.append(msg)  # the assistant turn carrying the tool_calls
        for tc in msg.tool_calls:
            if tc.function.name in (NAME, TRIAGE_NAME):
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                out = _dispatch(tc.function.name, args)
                if tc.function.name == TRIAGE_NAME:
                    s = out.get("summary", {})
                    print(f"[tool] triage -> cleared {s.get('cleared_local')}/{s.get('total')}, "
                          f"escalate {s.get('escalated')}", file=sys.stderr)
                else:
                    print(f"[tool] verify -> {out.get('verdict')} ({out.get('confidence')}) "
                          f"{out.get('evidence','')[:80]}", file=sys.stderr)
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": json.dumps(out)})


if __name__ == "__main__":
    text = sys.argv[1] if len(sys.argv) > 1 else (
        "Audit this C function for memory safety:\n"
        "void cp(char *dst, const char *src, int n){ memcpy(dst, src, n); }\n"
        "It is called as: char b[8]; cp(b, s, 16);")
    print(run(text))
