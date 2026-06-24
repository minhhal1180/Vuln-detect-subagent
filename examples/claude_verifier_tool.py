#!/usr/bin/env python3
"""Reference adapter: Claude (orchestrator) calls the LOCAL memory-safety verifier as a client-side
tool. Works on the direct Anthropic API or on Amazon Bedrock (set BEDROCK=1 -> anthropic.-prefixed
model id + AnthropicBedrock client). The local 3B + deterministic checker run on YOUR infra; only
the orchestration goes to Claude, so private code never leaves for the bounds/lifetime check.

Run:  python service/verifier_app.py --serve            # start the local verifier (needs vLLM)
      ANTHROPIC_API_KEY=...  python examples/claude_verifier_tool.py "audit this: <code>"
      BEDROCK=1 AWS_REGION=us-east-1  python examples/claude_verifier_tool.py "..."

Requires: pip install anthropic   (the user's own key — this repo never calls a paid API itself.)
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "service"))
from tool_schema import (anthropic_tool, anthropic_triage_tool, call_verifier, call_triage,  # noqa: E402
                         NAME, TRIAGE_NAME, ORCHESTRATOR_SYSTEM_HINT)

BASE_URL = os.getenv("VERIFIER_BASE", "http://127.0.0.1:8731")
VERIFIER_URL = os.getenv("VERIFIER_URL", BASE_URL + "/verify")
TRIAGE_URL = os.getenv("TRIAGE_URL", BASE_URL + "/triage")


def _dispatch(name: str, args: dict) -> dict:
    """Route a tool call to the right local endpoint (single verify vs batch triage)."""
    if name == TRIAGE_NAME:
        return call_triage(args, TRIAGE_URL)
    return call_verifier(args, VERIFIER_URL)


def _client_and_model():
    if os.getenv("BEDROCK"):
        from anthropic import AnthropicBedrock           # pip install "anthropic[bedrock]"
        return AnthropicBedrock(aws_region=os.getenv("AWS_REGION", "us-east-1")), "anthropic.claude-opus-4-8"
    from anthropic import Anthropic
    return Anthropic(), "claude-opus-4-8"


def run(user_text: str) -> str:
    client, model = _client_and_model()
    tools = [anthropic_tool(), anthropic_triage_tool()]
    messages = [{"role": "user", "content": user_text}]
    while True:
        resp = client.messages.create(
            model=model, max_tokens=4096,
            system=ORCHESTRATOR_SYSTEM_HINT,
            thinking={"type": "adaptive"},
            tools=tools, messages=messages,
        )
        if resp.stop_reason != "tool_use":
            return "".join(b.text for b in resp.content if b.type == "text")
        messages.append({"role": "assistant", "content": resp.content})
        results = []
        for b in resp.content:
            if b.type == "tool_use" and b.name in (NAME, TRIAGE_NAME):
                out = _dispatch(b.name, b.input)
                if b.name == TRIAGE_NAME:
                    s = out.get("summary", {})
                    print(f"[tool] triage -> cleared {s.get('cleared_local')}/{s.get('total')}, "
                          f"escalate {s.get('escalated')}", file=sys.stderr)
                else:
                    print(f"[tool] verify -> {out.get('verdict')} ({out.get('confidence')}) "
                          f"{out.get('evidence','')[:80]}", file=sys.stderr)
                results.append({"type": "tool_result", "tool_use_id": b.id,
                                "content": json.dumps(out)})
        messages.append({"role": "user", "content": results})


if __name__ == "__main__":
    text = sys.argv[1] if len(sys.argv) > 1 else (
        "Audit this C function for memory safety:\n"
        "void cp(char *dst, const char *src, int n){ memcpy(dst, src, n); }\n"
        "It is called as: char b[8]; cp(b, s, 16);")
    print(run(text))
