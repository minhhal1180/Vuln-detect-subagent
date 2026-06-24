"""Content-driven speaker selection for the SelectorGroupChat.

The team evaluates this on the last message (so no agent has to read messages[-1] itself):
  - analyzer abstained ([CONCLUSION]: INSUFFICIENT_CONTEXT) -> Context_Retriever
  - analyzer decided  ([CONCLUSION]: VULNERABLE / NOT_VULNERABLE) -> Mem0_Archivist
  - retriever just spoke (posted [CONTEXT ...]) -> back to Qwen_Analyzer (re-analysis loop)
  - otherwise / start -> Qwen_Analyzer
Returning a name bypasses the LLM selector entirely (deterministic routing).
"""
import re

# anchored, last-conclusion-wins (robust if a verdict word appears mid-CoT)
_VERDICT_RE = re.compile(r"\[CONCLUSION\]:\s*(VULNERABLE|NOT_VULNERABLE|INSUFFICIENT_CONTEXT)")


def selector_func(messages):
    if not messages:
        return "Qwen_Analyzer"
    last = messages[-1]
    text = getattr(last, "content", "") or ""
    src = getattr(last, "source", "")

    if not isinstance(text, str):
        return "Qwen_Analyzer"

    # archivist already ended the run; let the termination condition catch TERMINATE
    if "TERMINATE" in text:
        return None

    verdicts = _VERDICT_RE.findall(text)
    if verdicts:
        if verdicts[-1] == "INSUFFICIENT_CONTEXT":
            return "Context_Retriever"
        return "Mem0_Archivist"     # VULNERABLE / NOT_VULNERABLE
    if src == "Context_Retriever":
        return "Qwen_Analyzer"      # re-analysis loop
    return "Qwen_Analyzer"          # default / start
