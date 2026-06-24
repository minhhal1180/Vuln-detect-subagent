#!/usr/bin/env python3
"""Context engine v1: assemble cross-function / cross-file context into ONE decidable fragment.

When the analyzed function abstains because the deciding capacity/bound lives elsewhere, this
engine resolves it from the surrounding `repo` and reconstructs a self-contained fragment the
model can decide (the form v7.1+v8 consume well):
  * cross-FILE: inline the declaration of any global buffer the fragment references.
  * cross-FUNCTION: find a call site of the analyzed function, bind the call ARGUMENTS to the
    parameters, pull in the caller's local buffer declarations, and substitute — i.e. a one-hop
    inline expansion that makes a parameter-driven bound/capacity concrete.

Deterministic + fail-open: if nothing resolves, returns the original code unchanged (the model
then keeps abstaining — never a fabricated context, so no confident-wrong from the engine).
"""
from __future__ import annotations

import re

_DECL = r"(?:char|short|int|long|unsigned|signed|size_t|uint\d+_t|int\d+_t|float|double)"


def _target_fn(code: str):
    """Return (name, [param_names], body) of the first function definition in `code`."""
    m = re.search(r"\b([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{(.*)\}\s*$", code, re.S)
    if not m:
        return None
    name, params, body = m.group(1), m.group(2), m.group(3)
    pnames = []
    for p in params.split(","):
        p = p.strip()
        if not p or p == "void":
            continue
        pm = re.search(r"([A-Za-z_]\w*)\s*$", re.sub(r"\[\s*\]", "", p))
        if pm:
            pnames.append(pm.group(1))
    return name, pnames, body


def _global_arrays(repo: dict) -> dict:
    """name -> declaration line, for global array decls across repo files."""
    out = {}
    for content in repo.values():
        for m in re.finditer(rf"({_DECL}[\w ]*?\s+([A-Za-z_]\w*)\s*\[\s*[^\]]+\s*\]\s*;)", content):
            out[m.group(2)] = m.group(1).strip()
    return out


def _call_args(repo: dict, fn: str):
    """Find a call site `fn(arg1, arg2, ...)` in repo; return (args list, caller_file_content)."""
    for content in repo.values():
        m = re.search(rf"\b{re.escape(fn)}\s*\(([^;)]*)\)\s*;", content)
        if m:
            args = [a.strip() for a in m.group(1).split(",") if a.strip()]
            return args, content
    return None, None


def _caller_body(repo: dict, fn: str):
    """Find the caller function whose body contains `fn(args);`. Return (caller_body, call_text, args).

    Enables true 1-hop inline expansion: the target body is spliced into the caller's body AT the
    call site, so the caller's surrounding statements (local decls, malloc/free) travel with it —
    needed for lifetime (UAF) as well as bound/capacity binding.
    """
    for content in repo.values():
        for fm in re.finditer(r"\b[A-Za-z_]\w*\s*\([^)]*\)\s*\{(.*?)\}\s*$", content, re.S):
            body = fm.group(1)
            cm = re.search(rf"(\b{re.escape(fn)}\s*\(([^;)]*)\)\s*;)", body)
            if cm:
                args = [a.strip() for a in cm.group(2).split(",") if a.strip()]
                return body, cm.group(1), args
    # fall back to flat scan
    for content in repo.values():
        cm = re.search(rf"(\b{re.escape(fn)}\s*\(([^;)]*)\)\s*;)", content)
        if cm:
            return content, cm.group(1), [a.strip() for a in cm.group(2).split(",") if a.strip()]
    return None, None, None


def assemble(code: str, repo: dict | None):
    """Return (assembled_code, info). info.resolved is True iff cross-context was inlined."""
    info = {"resolved": False, "notes": []}
    if not repo:
        return code, info
    parts = []

    # (1) cross-FILE: inline declarations of any global buffer the fragment references
    globals_ = _global_arrays(repo)
    used = set(re.findall(r"([A-Za-z_]\w*)\s*\[", code))
    for nm in used:
        if nm in globals_:
            parts.append(globals_[nm])
            info["resolved"] = True
            info["notes"].append(f"inlined global {nm}")

    # (2) cross-FUNCTION: 1-hop inline expansion. Splice the (param-substituted) target body into
    #     the caller's body AT the call site, so the caller's local decls AND ordered statements
    #     (malloc/free, the buffer decl) travel with it -> a self-contained, decidable unit.
    tgt = _target_fn(code)
    assembled_body = None
    if tgt:
        name, pnames, body = tgt
        cbody, call_text, args = _caller_body(repo, name)
        if args is not None and len(args) == len(pnames):
            sub_body = body
            for pn, av in zip(pnames, args):
                sub_body = re.sub(rf"\b{re.escape(pn)}\b", av, sub_body)
                info["notes"].append(f"bound param {pn} = {av}")
            # rename the bound array arg in caller-local decls so capacity binds (e.g. buf -> dst path)
            spliced = cbody.replace(call_text, sub_body.strip(), 1)
            assembled_body = f"void {name}_resolved(void)\n{{{spliced}}}\n"
            info["resolved"] = True

    if assembled_body is not None:
        decls = "\n".join(p for p in parts if p.endswith(";"))
        return ((decls + "\n\n" if decls else "") + assembled_body), info
    if parts:
        return "\n".join(parts) + "\n\n" + code, info
    return code, info


# ---------------------------------------------------------------------------
# STRUCTURE-DRIVEN resolution (P1): do NOT ask the model what's missing (its [MISSING] aligns with
# the real needed symbol only ~4% on real CVEs). Instead enumerate the function's dependencies
# (callees / referenced types / globals — exactly SecVulEval's `context` categories) and resolve
# their definitions from the repo. Fail-open: anything unresolved -> not prepended -> model abstains.
# ---------------------------------------------------------------------------

_C_KEYWORDS = {
    "if", "else", "for", "while", "switch", "case", "do", "return", "sizeof", "goto", "break",
    "continue", "default", "struct", "union", "enum", "typedef", "static", "const", "volatile",
    "void", "char", "short", "int", "long", "unsigned", "signed", "float", "double", "size_t",
    "NULL", "true", "false", "inline", "extern", "register",
}


def _local_names(code: str) -> set:
    """Param + locally-declared identifiers, so globals can be told apart from locals."""
    names = set()
    pat = rf"\b(?:{_DECL}|struct\s+\w+|union\s+\w+|enum\s+\w+|[A-Z]\w*)\s+\**\s*([A-Za-z_]\w*)\b"
    for dm in re.finditer(pat, code):
        names.add(dm.group(1))
    return names


def enumerate_symbols(code: str) -> dict:
    """{callees, types, globals} the function depends on — structural, not [MISSING]-driven."""
    callees = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", code):
        n = m.group(1)
        if n not in _C_KEYWORDS and n not in callees:
            callees.append(n)
    tgt = _target_fn(code)
    if tgt and tgt[0] in callees:
        callees.remove(tgt[0])
    types = []
    for m in re.finditer(r"\b(?:struct|union|enum)\s+([A-Za-z_]\w*)", code):
        if m.group(1) not in types:
            types.append(m.group(1))
    for m in re.finditer(r"\b([A-Z][A-Za-z0-9_]*)\s+\**\s*[A-Za-z_]\w*\s*[;,)\[=]", code):  # `Rec r;`
        t = m.group(1)
        if t not in _C_KEYWORDS and t not in types:
            types.append(t)
    locals_ = _local_names(code)
    used = set(re.findall(r"([A-Za-z_]\w*)\s*\[", code))
    used |= set(re.findall(r"\b(?:memcpy|memmove|memset|strcpy)\s*\(\s*([A-Za-z_]\w*)", code))
    globals_ = [u for u in used if u not in locals_ and u not in _C_KEYWORDS and u not in callees]
    return {"callees": callees, "types": types, "globals": globals_}


def resolve_from_repo(code: str, repo_path: str | None) -> tuple:
    """Resolve enumerated dependencies from the repo into a prependable definition block.
    Returns (block, info). Fail-open: unresolved -> empty block."""
    info = {"resolved": False, "notes": []}
    if not repo_path:
        return "", info
    from cpp_symbol import find_type_def, find_function_def, find_definition  # noqa: E402
    sym = enumerate_symbols(code)
    parts, budget = [], 2200   # keep the prepend small so assembled fits the model context window
    # 1. referenced struct/typedef bodies (give the model member array capacities) — cheap, high value
    for t in sym["types"][:6]:
        td = find_type_def(repo_path, t)
        if td and len(td["body"]) <= 600 and budget > 0:
            parts.append(td["body"].strip()); budget -= len(td["body"])
            info["notes"].append(f"type {t}"); info["resolved"] = True
    # 2. global buffers used but NOT declared in-fragment -> inline their array declaration (tiny)
    for g in sym["globals"][:8]:
        in_frag = re.search(rf"{_DECL}[\w *]*\b{re.escape(g)}\s*\[", code)
        if re.search(rf"\b{re.escape(g)}\s*\[", code) and not in_frag:
            for h in find_definition(repo_path, g):
                if h.get("kind") == "array_decl":
                    parts.append(h["snippet"].strip().rstrip(";") + ";"); budget -= 40
                    info["notes"].append(f"global {g}"); info["resolved"] = True
                    break
    # 3. one decisive callee body, ONLY if it fits the remaining budget (callee bodies are the big risk)
    for c in sym["callees"][:6]:
        fd = find_function_def(repo_path, c)
        if fd and len(fd["body"]) <= budget:
            parts.append(fd["body"].strip()); budget -= len(fd["body"])
            info["notes"].append(f"callee {c}"); info["resolved"] = True
            break
    return "\n".join(parts), info


def resolve_and_assemble(code: str, repo_path: str | None) -> tuple:
    """Structure-driven assembly: prepend repo-resolved definitions to the fragment, then the model
    + v8 re-decides. Fail-open: returns the code unchanged when nothing resolves."""
    block, info = resolve_from_repo(code, repo_path)
    if not info["resolved"]:
        return code, info
    return block + "\n\n" + code, info
