"""CLI entrypoint for the 3-agent C/C++ memory-safety pipeline.

  python -m agent.run path/to/fragment.c --repo /path/to/cpp/repo

Flow: recall Mem0 experiences for the function -> inject as hints -> Qwen_Analyzer analyzes
-> on INSUFFICIENT_CONTEXT, Context_Retriever greps the repo for [MISSING] -> re-analyze ->
on a decided verdict, Mem0_Archivist stores [MATH]/[DECISION] and ends the chat.
"""
import argparse
import asyncio
import re

from autogen_agentchat.ui import Console

from agent.config import REPO_PATH
from agent.model_client import build_client
from agent.mem0_store import init_memory, search_context
from agent.analyzer import build_analyzer
from agent.context_retriever import ContextRetriever
from agent.archivist import Mem0Archivist
from agent.team import build_team
from agent.prompts import user_message


def guess_function(code: str) -> str:
    m = re.search(r"\b([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{", code)
    return m.group(1) if m else "unknown_function"


async def main():
    ap = argparse.ArgumentParser(description="Qwen-v6 + AutoGen + Mem0 C/C++ memory-safety agent")
    ap.add_argument("fragment", help="path to a C/C++ source fragment to analyze")
    ap.add_argument("--repo", default=REPO_PATH, help="C/C++ repo root the retriever greps")
    ap.add_argument("--domain", default="Real-world C/C++")
    ap.add_argument("--no-mem0", action="store_true", help="skip Mem0 (no recall, no archive)")
    a = ap.parse_args()

    code = open(a.fragment, encoding="utf-8").read()
    fn = guess_function(code)

    mem = None if a.no_mem0 else init_memory()
    hints = ""
    if mem is not None:
        hits = search_context(mem, fn)
        if hits:
            hints = "\n".join(
                f"- {h['metadata'].get('cwe','?')} {h['metadata'].get('function','?')} "
                f"({h['metadata'].get('verdict','?')}): {h['metadata'].get('tags','')[:280]}"
                for h in hits)
            print(f"[mem0] recalled {len(hits)} prior experience(s) for '{fn}'.")

    client = build_client()
    analyzer = build_analyzer(client, hints)
    # archivist is always present so content-routing to "Mem0_Archivist" is always valid;
    # with mem=None it just reports the verdict and terminates without storing.
    agents = [analyzer, ContextRetriever(a.repo), Mem0Archivist(mem, fn)]

    team = build_team(client, agents)
    print(f"[run] analyzing '{a.fragment}' (function '{fn}'), repo '{a.repo}'\n")
    result = await Console(team.run_stream(task=user_message(code, a.domain)))
    await client.close()

    final = ""
    for m in (getattr(result, "messages", None) or []):
        c = getattr(m, "content", "")
        if isinstance(c, str):
            mm = re.findall(r"\[CONCLUSION\]:\s*(VULNERABLE|NOT_VULNERABLE|INSUFFICIENT_CONTEXT)", c)
            if mm:
                final = mm[-1]
    print("\n" + "=" * 60)
    if final in ("VULNERABLE", "NOT_VULNERABLE"):
        print(f"[outcome] decided: {final} (persisted to Mem0 if enabled)")
    elif final == "INSUFFICIENT_CONTEXT":
        print("[outcome] no decision reached — still INSUFFICIENT_CONTEXT "
              "(hop limit hit or [MISSING] not resolvable from the repo)")
    else:
        print(f"[outcome] stop_reason={getattr(result, 'stop_reason', None)}")


if __name__ == "__main__":
    asyncio.run(main())
