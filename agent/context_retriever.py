"""Context_Retriever — a NON-LLM BaseChatAgent.

When the analyzer abstains (INSUFFICIENT_CONTEXT) it emits a [MISSING] line naming the
external symbol whose value decides safety. This agent parses that line, greps the C/C++ repo
via cpp_symbol.find_definition, and posts a [CONTEXT ...] message asking for re-analysis.

Robustness (verifier-driven): never assume messages[-1] exists — BaseChatAgent.on_messages
can be called with an empty list. We accumulate everything we have seen and reverse-scan our
own buffer for the most recent message carrying a [MISSING] line.
"""
import re
import sys
import os
from typing import Sequence

from autogen_core import CancellationToken
from autogen_agentchat.agents import BaseChatAgent
from autogen_agentchat.base import Response
from autogen_agentchat.messages import TextMessage, BaseChatMessage

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cpp_symbol import find_definition

_MISSING_RE = re.compile(r"\[MISSING\]:\s*(.+)")


class ContextRetriever(BaseChatAgent):
    def __init__(self, repo_path: str):
        super().__init__("Context_Retriever", description="Greps the C/C++ repo for the [MISSING] symbol.")
        self._repo = repo_path
        self._seen: list = []

    @property
    def produced_message_types(self):
        return (TextMessage,)

    def _latest_missing(self) -> str:
        for m in reversed(self._seen):
            c = getattr(m, "content", None)
            if isinstance(c, str):
                mm = _MISSING_RE.search(c)
                if mm:
                    return mm.group(1).strip()
        return ""

    async def on_messages(self, messages: Sequence[BaseChatMessage], cancellation_token: CancellationToken) -> Response:
        self._seen.extend(messages)
        missing = self._latest_missing()

        if not missing or missing.lower().rstrip(".") == "none":
            reply = ("[CONTEXT]: no external symbol was named ([MISSING] is none/empty). "
                     "Decide from the visible fragment; do not abstain again on the same basis.")
            return Response(chat_message=TextMessage(content=reply, source=self.name))

        hits = find_definition(self._repo, missing)
        if hits:
            lines = []
            for h in hits[:8]:
                sz = "" if h.get("size_if_known") is None else f" size={h['size_if_known']}"
                lines.append(f"{h['file']}:{h['line']} [{h['kind']}{sz}] {h['snippet']}")
            evidence = "\n".join(lines)
        else:
            evidence = f"No definition found in the repo for: {missing}"

        reply = (f"[CONTEXT for the missing symbol]:\n{evidence}\n\n"
                 f"Please RE-ANALYZE the fragment using this resolved context. If the capacity/"
                 f"lifetime is now established, conclude VULNERABLE or NOT_VULNERABLE.")
        return Response(chat_message=TextMessage(content=reply, source=self.name))

    async def on_reset(self, cancellation_token: CancellationToken) -> None:
        self._seen.clear()
