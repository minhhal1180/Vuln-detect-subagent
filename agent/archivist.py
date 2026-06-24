"""Mem0_Archivist — a NON-LLM BaseChatAgent.

When the analyzer reaches a decided verdict (VULNERABLE / NOT_VULNERABLE) it extracts the
verbatim [MATH] and [DECISION] tags (the "thinking gems"), persists them to Mem0 keyed by
function + CWE, and emits TERMINATE to end the conversation.
"""
import re
from typing import Sequence

from autogen_core import CancellationToken
from autogen_agentchat.agents import BaseChatAgent
from autogen_agentchat.base import Response
from autogen_agentchat.messages import TextMessage, BaseChatMessage

from agent.mem0_store import add_verdict

_DECIDED_RE = re.compile(r"\[CONCLUSION\]:\s*(VULNERABLE|NOT_VULNERABLE)\b", re.I)
_CWE_RE = re.compile(r"\b(CWE-\d+)\b")
_TAGS = ["SINK", "DESTINATION", "SOURCE", "CONSTRAINTS", "SCRATCHPAD", "MATH", "MISSING", "DECISION", "CONCLUSION"]


def _tag(text: str, name: str) -> str:
    i = _TAGS.index(name)
    nxt = "|".join(re.escape(f"[{x}]") for x in _TAGS[i + 1:]) + r"|$"
    m = re.search(re.escape(f"[{name}]") + r"\s*:?\s*(.*?)(?=" + nxt + ")", text, re.S)
    return m.group(1).strip() if m else ""


class Mem0Archivist(BaseChatAgent):
    def __init__(self, memory, function: str):
        super().__init__("Mem0_Archivist", description="Persists decided verdicts (MATH/DECISION) to Mem0.")
        self._mem = memory
        self._fn = function
        self._seen: list = []

    @property
    def produced_message_types(self):
        return (TextMessage,)

    def _latest_decided(self) -> str:
        for m in reversed(self._seen):
            c = getattr(m, "content", None)
            if isinstance(c, str) and _DECIDED_RE.search(c):
                return c
        return ""

    async def on_messages(self, messages: Sequence[BaseChatMessage], cancellation_token: CancellationToken) -> Response:
        self._seen.extend(messages)
        text = self._latest_decided()
        if not text:
            return Response(chat_message=TextMessage(
                content="[ARCHIVIST] no decided verdict found; nothing stored. TERMINATE", source=self.name))

        verdict = _DECIDED_RE.search(text).group(1).upper()
        cwe = (_CWE_RE.search(text.split("[CONCLUSION]")[-1]) or _CWE_RE.search(text) or [None, "CWE-?"])[1]
        gems = "\n".join(f"[{t}]: {_tag(text, t)}" for t in ("MATH", "DECISION") if _tag(text, t))
        if self._mem is None:
            status = f"[ARCHIVIST] mem0 disabled; verdict {verdict} {cwe} (not stored)."
        else:
            try:
                add_verdict(self._mem, self._fn, cwe, verdict, gems)
                status = f"[ARCHIVED] {self._fn} -> {verdict} {cwe} (MATH/DECISION saved to Mem0)."
            except Exception as e:  # never let a storage hiccup hang the chat
                status = f"[ARCHIVIST] store failed ({e!r}); verdict still {verdict} {cwe}."
        return Response(chat_message=TextMessage(content=status + " TERMINATE", source=self.name))

    async def on_reset(self, cancellation_token: CancellationToken) -> None:
        self._seen.clear()
