"""Reproduces the exact .up6 inference contract the model was trained on, so the analyzer
emits the 9-tag format ending in [MISSING] / [DECISION] / [CONCLUSION].

Tags: [SINK] [DESTINATION] [SOURCE] [CONSTRAINTS] [SCRATCHPAD] [MATH] [MISSING] [DECISION] [CONCLUSION]
"""
import json
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PERSONA_JSON = os.path.join(_ROOT, "data_cleaning", "oldfamily_sysprompts.json")

# Verbatim .up6 rule blocks — the exact ABSTAIN / DECISION / MISSING text the model was SFT'd on.
ABSTAIN_RULE = (
    "\n\nThe verdict may be VULNERABLE, NOT_VULNERABLE, or INSUFFICIENT_CONTEXT. "
    "Output INSUFFICIENT_CONTEXT when the size or bound that decides safety is fixed by a "
    "caller, callee, or global that is not present in this fragment and cannot be "
    "established from the visible code; do not guess a verdict in that case.")
DECISION_RULE = (
    "\n\nBefore the final [CONCLUSION] line, add a [DECISION] line: a single sentence mapping "
    "the [MATH] result to the verdict (bound covered in-fragment -> NO_DEFECT; bound not "
    "covered -> DEFECT_PRESENT; deciding bound fixed outside the fragment -> INSUFFICIENT_CONTEXT).")
MISSING_RULE = (
    "\n\nBefore [DECISION], output a [MISSING] line. If you abstain, name the specific external "
    "symbol or bound whose value decides safety and is set by a caller, callee, or global not "
    "present in this fragment (write the real identifier). Write 'none' if the fragment is "
    "self-deciding. When abstaining, [DECISION] must be CONDITIONAL: state which verdict each "
    "value of the missing quantity would imply (e.g. covered -> NO_DEFECT, not covered -> "
    "DEFECT_PRESENT), then conclude INSUFFICIENT_CONTEXT.")

USER_TMPL = (
    "Perform 7-step defect analysis on this code fragment.\n\n"
    "Domain:          {domain}\n\n"
    "<slice>\n{code}\n</slice>\n\n"
    "Instructions:\n"
    "- Identify the most security-relevant operation (the sink) yourself.\n"
    "- LP64: pointer/long=8B, int=4B, short=2B, char=1B.\n"
    "- Conclude with DEFECT_PRESENT, NO_DEFECT, or INSUFFICIENT_CONTEXT (when the deciding "
    "bound is set outside this fragment), mapped to VULNERABLE / NOT_VULNERABLE / "
    "INSUFFICIENT_CONTEXT in [CONCLUSION].\n"
    "- Include the CWE name after the CWE ID in [CONCLUSION].\n"
    "- Respond with the 7 tags only; no prose outside the required tag lines."
)

_FALLBACK_PERSONA = (
    "You are a C/C++ static-analysis engine specialized in detecting memory boundary "
    "violations and pointer lifecycle defects. Perform a 7-step analysis with the tags "
    "[SINK], [DESTINATION], [SOURCE], [CONSTRAINTS], [SCRATCHPAD], [MATH], [CONCLUSION]. "
    "[CONCLUSION] must be <VULNERABLE or NOT_VULNERABLE> followed by the CWE id and name.")


def _persona():
    try:
        d = json.load(open(_PERSONA_JSON, encoding="utf-8"))
        if isinstance(d, dict):
            d = list(d.values())
        return d[0] if d else _FALLBACK_PERSONA
    except Exception:
        return _FALLBACK_PERSONA


def up6_system():
    """The exact .up6 system prompt: a persona patched to 3-way + the three rule blocks."""
    s = _persona()
    s = s.replace("<VULNERABLE or NOT_VULNERABLE>", "<VULNERABLE or NOT_VULNERABLE or INSUFFICIENT_CONTEXT>")
    if "INSUFFICIENT_CONTEXT when" not in s:
        s = s + ABSTAIN_RULE
    if "[DECISION] line" not in s:
        s = s + DECISION_RULE
    if "[MISSING] line" not in s:
        s = s + MISSING_RULE
    return s


def _neutralize(code: str) -> str:
    """Defang slice-delimiter / tag breakout so a fragment cannot inject its own [CONCLUSION] or
    close the <slice>. The confident tier is already immune (operands are re-derived from source);
    this just keeps a malicious fragment from steering the model-opinion tier."""
    import re as _re
    s = str(code)
    s = _re.sub(r"</?\s*slice\s*>", "[slice]", s, flags=_re.I)
    s = _re.sub(r"\[\s*(CONCLUSION|DECISION|MISSING|MATH|RAWFACT|BUF)\s*\]", r"(\1)", s, flags=_re.I)
    return s.strip()


def user_message(code, domain="Real-world C/C++"):
    return USER_TMPL.format(domain=domain, code=_neutralize(code))
