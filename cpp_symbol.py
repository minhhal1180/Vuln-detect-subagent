"""
cpp_symbol.py — Context_Retriever C++ symbol-resolution.

Given a model-emitted ``[MISSING]`` string such as::

    the declared capacity of 'adapter' (no sized declaration available)
    needed to bound the access at 'i'

or::

    whether 'link_loader_' is still valid (may have been freed)

this module extracts the quoted/backticked identifier(s) and locates, across a
C/C++ repository:

  1. the array declaration giving capacity, e.g.  ``struct Adapter adapter[16];``
     or ``char buf[BUFSIZE];``
  2. any ``#define BUFSIZE 8`` macro value
  3. for lifetime/use-after-free cases, where the pointer is freed / allocated

It resolves an array size to a concrete ``int`` when the size is an integer
literal or a discoverable ``#define`` (including simple chained defines and
``sizeof`` of nothing — only literal/define arithmetic is attempted, see
``_resolve_size``).

PRIMARY backend  : ripgrep (rg)        — always required, graceful degradation target.
FALLBACK / boost : universal-ctags     — used if installed, to confirm decl kind.
FALLBACK / boost : tree-sitter-cpp     — used if the python bindings are importable,
                                         for precise array-size extraction.

The module runs fully with ONLY ripgrep available. ctags / tree-sitter merely
improve precision when present.

Public API
----------
    find_definition(repo_path, symbol) -> list[dict]

Each result dict has keys::

    {
        "file":          str,   # absolute path
        "line":          int,   # 1-based
        "snippet":       str,   # the matched source line (stripped)
        "kind":          str,   # array_decl | macro | free_site | alloc_site | other
        "size_if_known": int | None,
    }
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, asdict
from typing import Iterable


# ---------------------------------------------------------------------------
# 1. Identifier extraction from the [MISSING] text
# ---------------------------------------------------------------------------

# Identifiers in the [MISSING] string are wrapped in single quotes ('x'),
# back-ticks (`x`), or double quotes ("x").  A C/C++ identifier is
# [A-Za-z_][A-Za-z0-9_]* optionally followed by a trailing member/array hint
# we strip (e.g. 'adapter[i]' -> adapter, 'p->next' -> p).
#
# We deliberately accept the C identifier *core* only; trailing 'i' in
# "access at 'i'" is captured as its own identifier but is harmless — the
# caller decides which results matter.
_QUOTED = re.compile(
    r"""
    [`'"]                       # opening quote / backtick
    \s*
    (?P<ident>[A-Za-z_]\w*)     # the C/C++ identifier core
    (?:                         # optional, ignored suffixes:
        \s*(?:\[[^\]]*\])       #   [i]  [16]
      | \s*(?:->|\.)\s*\w+      #   ->next   .field
    )*
    \s*
    [`'"]                       # closing quote / backtick
    """,
    re.VERBOSE,
)


def extract_identifiers(missing_text: str) -> list[str]:
    """Pull the quoted/backticked C/C++ identifiers out of a [MISSING] string.

    Order-preserving, de-duplicated.  Common English filler words that can
    accidentally be quoted are dropped.

    >>> extract_identifiers("the declared capacity of 'adapter' ... at 'i'")
    ['adapter', 'i']
    >>> extract_identifiers("whether `link_loader_` is still valid")
    ['link_loader_']
    """
    seen: dict[str, None] = {}
    for m in _QUOTED.finditer(missing_text or ""):
        ident = m.group("ident")
        if ident and ident not in _STOPWORDS:
            seen.setdefault(ident, None)
    return list(seen.keys())


# Words that may appear quoted in prose but are never the target symbol.
_STOPWORDS = {
    "the", "a", "an", "no", "is", "it", "of", "to", "at", "or", "and",
    "true", "false", "null", "nullptr", "NULL",
}


# ---------------------------------------------------------------------------
# 2. Result model
# ---------------------------------------------------------------------------

_KINDS = ("array_decl", "macro", "free_site", "alloc_site", "other")


@dataclass
class Definition:
    file: str
    line: int
    snippet: str
    kind: str               # one of _KINDS
    size_if_known: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# 3. ripgrep driver (primary backend)
# ---------------------------------------------------------------------------

def _have(tool: str) -> bool:
    return shutil.which(tool) is not None


_RG = "rg"
_CPP_GLOBS = (
    "*.c", "*.cc", "*.cpp", "*.cxx", "*.c++",
    "*.h", "*.hh", "*.hpp", "*.hxx", "*.h++", "*.inl", "*.ipp",
)


def _rg_json(pattern: str, repo_path: str, *, pcre2: bool = False,
             extra: Iterable[str] = ()) -> list[dict]:
    """Run ripgrep, return a list of ``{file, line, text}`` match dicts.

    Uses ``--json`` so we get robust file/line/byte data instead of parsing
    ``file:line:text`` (which breaks on Windows drive-letter colons).
    Returns ``[]`` on any failure so the caller degrades gracefully.
    """
    if not _have(_RG):
        return _py_grep(pattern, repo_path)   # pure-Python fallback (slower, no external binary)

    cmd = [_RG, "--json", "--no-heading", "--line-number"]
    if pcre2:
        cmd.append("--pcre2")
    for g in _CPP_GLOBS:
        cmd += ["-g", g]
    cmd += list(extra)
    cmd += ["-e", pattern, repo_path]

    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120,
        )
    except (subprocess.SubprocessError, OSError):
        return []

    out: list[dict] = []
    for raw in proc.stdout.splitlines():
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if obj.get("type") != "match":
            continue
        d = obj["data"]
        path = _decode_rg_text(d.get("path", {}))
        lines = _decode_rg_text(d.get("lines", {}))
        if path is None or lines is None:
            continue
        out.append({
            "file": os.path.abspath(path),
            "line": int(d.get("line_number", 0)),
            "text": lines.rstrip("\n"),
        })
    return out


def _py_grep(pattern: str, repo_path: str) -> list[dict]:
    """Pure-Python ripgrep fallback. Walks C/C++ files, applies the pattern per line, and
    returns the same ``{file, line, text}`` shape. Used only when ``rg`` is not on PATH
    (rg is preferred for speed and multiline/pcre2 support). Returns ``[]`` if the pattern
    is not valid Python ``re`` syntax (some pcre2-only patterns)."""
    try:
        rx = re.compile(pattern)
    except re.error:
        return []
    exts = {".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp"}
    skip = {".git", ".svn", ".hg", "node_modules", "build", "out", "dist", "__pycache__"}
    out: list[dict] = []
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in skip]
        for fn in files:
            if os.path.splitext(fn)[1].lower() not in exts:
                continue
            fp = os.path.join(root, fn)
            try:
                with open(fp, encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if rx.search(line):
                            out.append({"file": os.path.abspath(fp), "line": i, "text": line.rstrip("\n")})
            except (OSError, UnicodeError):
                continue
    return out


def _decode_rg_text(obj: dict) -> str | None:
    """rg emits either {"text": "..."} or {"bytes": "<base64>"}."""
    if "text" in obj:
        return obj["text"]
    if "bytes" in obj:
        import base64
        try:
            return base64.b64decode(obj["bytes"]).decode("utf-8", "replace")
        except Exception:
            return None
    return None


# ---------------------------------------------------------------------------
# 4. Search patterns
# ---------------------------------------------------------------------------

def _ident_re(sym: str) -> str:
    """Word-boundary-anchored, regex-escaped identifier."""
    return r"\b" + re.escape(sym) + r"\b"


# An array declaration of `sym`:   <type...> sym [ <size> ] ... ;
# We capture the bracketed size expression in group 1.
#   struct Adapter adapter[16];
#   char buf[BUFSIZE];
#   static const int tbl[ N ] = { ... };
#   uint8_t pkt[MAX_LEN + 1];
def _array_decl_pattern(sym: str) -> str:
    return rf"{_ident_re(sym)}\s*\[\s*([^\]\[]*?)\s*\]"


# A #define of NAME:   #define NAME <value...>
def _define_pattern(name: str) -> str:
    return rf"^\s*#\s*define\s+{_ident_re(name)}\b\s*(.*)$"


# free / delete sites for a pointer:
#   free(p);  free( p );  delete p;  delete[] p;  p.reset();  cudaFree(p);
def _free_pattern(sym: str) -> str:
    i = _ident_re(sym)
    return (
        rf"(?:\b(?:free|cudaFree|kfree|g_free|vfree)\s*\(\s*{i}\b"
        rf"|\bdelete\s*(?:\[\s*\])?\s*{i}\b"
        rf"|{i}\s*\.\s*reset\s*\("
        rf"|{i}\s*=\s*(?:nullptr|NULL|0)\s*;)"
    )


# alloc sites for a pointer:
#   p = malloc(...);  p = (T*)calloc(...);  p = new T[...];  p = new T;
def _alloc_pattern(sym: str) -> str:
    i = _ident_re(sym)
    return (
        rf"{i}\s*=\s*(?:[^;]*?\b(?:malloc|calloc|realloc|kmalloc|"
        rf"cudaMalloc|operator\s+new)\b|[^;]*?\bnew\b)"
    )


# ---------------------------------------------------------------------------
# 5. Size resolution
# ---------------------------------------------------------------------------

_INT_LITERAL = re.compile(r"^\s*(0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*[uUlL]*\s*$")


def _parse_int_literal(text: str) -> int | None:
    m = _INT_LITERAL.match(text or "")
    if not m:
        return None
    tok = m.group(1)
    try:
        if tok[:2].lower() == "0x":
            return int(tok, 16)
        if tok[:2].lower() == "0b":
            return int(tok, 2)
        return int(tok)
    except ValueError:
        return None


# LP64 element sizes, for resolving `sizeof(type)` inside array-size expressions. Kept local to
# avoid a circular import with bounds_checker (which lazily imports resolve_capacity from here).
_TYPE_BYTES = {
    "char": 1, "signed char": 1, "unsigned char": 1, "int8_t": 1, "uint8_t": 1, "_Bool": 1, "bool": 1,
    "short": 2, "unsigned short": 2, "int16_t": 2, "uint16_t": 2,
    "int": 4, "unsigned": 4, "unsigned int": 4, "int32_t": 4, "uint32_t": 4, "float": 4,
    "long": 8, "unsigned long": 8, "long long": 8, "size_t": 8, "ssize_t": 8,
    "int64_t": 8, "uint64_t": 8, "double": 8, "*": 8,
}


def _norm_type(t: str) -> str:
    t = re.sub(r"\b(const|volatile|static|register|struct|union|enum)\b", "", t).strip()
    if "*" in t:
        return "*"
    return re.sub(r"\s+", " ", t).strip()


def _collect_defines(repo_path: str) -> dict[str, str]:
    """Map every ``#define NAME value`` (object-like macros only) -> raw value."""
    table: dict[str, str] = {}
    for m in _rg_json(r"^\s*#\s*define\s+[A-Za-z_]\w*\s+\S", repo_path):
        dm = re.match(
            r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+(.*?)(?:/\*|//|$)",
            m["text"],
        )
        if not dm:
            continue
        name, val = dm.group(1), dm.group(2).strip()
        # skip function-like macros: NAME(
        if re.match(r"^[A-Za-z_]\w*\s*\(", m["text"].split("define", 1)[1].strip()):
            # crude guard: "#define FOO(x) ..." -> the token right after name is '('
            tail = m["text"].split(name, 1)[1] if name in m["text"] else ""
            if tail.startswith("("):
                continue
        table.setdefault(name, val)
    return table


def _resolve_size(size_expr: str, defines: dict[str, str],
                  _depth: int = 0) -> int | None:
    """Resolve a bracketed array-size expression to an int when possible.

    Handles:
      * integer literals (decimal / hex / binary, with u/l suffixes)
      * a single ``#define`` name that resolves (chained, bounded depth)
      * trivial ``NAME + <int>`` / ``NAME - <int>`` / ``<int> + <int>`` arithmetic
        where every name resolves.
    Returns ``None`` for anything else (e.g. ``sizeof(x)``, runtime exprs, VLAs).
    """
    if size_expr is None or _depth > 16:
        return None
    expr = size_expr.strip()
    if not expr:
        return None  # flexible array member `x[]`

    lit = _parse_int_literal(expr)
    if lit is not None:
        return lit

    # bare macro name
    if re.fullmatch(r"[A-Za-z_]\w*", expr):
        if expr in defines:
            return _resolve_size(defines[expr], defines, _depth + 1)
        return None

    # general integer arithmetic: + - * / () with sizeof(type) and resolvable #define names.
    # Substitute sizeof(type) -> bytes and each macro name -> its resolved int, then verify the
    # residual is digits/operators only and sanitized-eval it (no names, no builtins).
    e = re.sub(r"\bsizeof\s*\(\s*([A-Za-z_][\w \t*]*?)\s*\)",
               lambda m: str(_TYPE_BYTES.get(_norm_type(m.group(1)), "?")), expr)

    def _sub(m):
        n = m.group(0)
        if n in defines:
            v = _resolve_size(defines[n], defines, _depth + 1)
            return str(v) if v is not None else "?"
        return "?"   # an unresolved identifier makes the whole expr unresolvable

    e = re.sub(r"\d+[uUlL]+", lambda m: re.match(r"\d+", m.group()).group(), e)  # strip int suffixes
    e = re.sub(r"[A-Za-z_]\w*", _sub, e)
    if "?" in e or not re.fullmatch(r"[\d\s+\-*/()]+", e):
        return None
    try:
        val = eval(e, {"__builtins__": {}}, {})  # noqa: S307 - residual is digits/operators only
        return int(val) if val == int(val) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 6. Optional precision boosters: ctags / tree-sitter
# ---------------------------------------------------------------------------

def _ctags_kinds(repo_path: str, sym: str) -> set[str]:
    """Return universal-ctags 'kind' letters seen for `sym` (best-effort).

    Used only to *confirm* that a hit is a real declaration vs. a use. Returns
    an empty set if ctags is missing or errors — never fatal.
    """
    exe = shutil.which("ctags") or shutil.which("universal-ctags")
    if not exe:
        return set()
    try:
        proc = subprocess.run(
            [exe, "-x", "--c-kinds=+vmsedt", "--c++-kinds=+vmsedt",
             "-R", "--languages=C,C++", repo_path],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120,
        )
    except (subprocess.SubprocessError, OSError):
        return set()
    kinds: set[str] = set()
    for ln in proc.stdout.splitlines():
        parts = ln.split(None, 2)
        if len(parts) >= 2 and parts[0] == sym:
            kinds.add(parts[1])  # e.g. 'variable', 'member', 'macro'
    return kinds


def _treesitter_array_size(file: str, sym: str) -> int | None:
    """Use tree-sitter-cpp (if importable) to read a literal array size precisely.

    Returns the int size of an array declaration of `sym` whose size is an
    integer literal, else None. Silently no-ops if bindings are absent.
    """
    try:
        from tree_sitter import Parser  # type: ignore
        try:
            import tree_sitter_cpp as ts_cpp  # type: ignore
            from tree_sitter import Language  # type: ignore
            lang = Language(ts_cpp.language())
        except Exception:
            return None
    except Exception:
        return None

    try:
        with open(file, "rb") as fh:
            src = fh.read()
        parser = Parser(lang)
        tree = parser.parse(src)
    except Exception:
        return None

    result: list[int] = []

    def walk(node):
        if node.type == "array_declarator":
            decl = node.child_by_field_name("declarator")
            size = node.child_by_field_name("size")
            if decl is not None and size is not None:
                name = src[decl.start_byte:decl.end_byte].decode("utf-8", "replace")
                if name == sym and size.type == "number_literal":
                    val = _parse_int_literal(
                        src[size.start_byte:size.end_byte].decode("utf-8", "replace"))
                    if val is not None:
                        result.append(val)
        for ch in node.children:
            walk(ch)

    walk(tree.root_node)
    return result[0] if result else None


# ---------------------------------------------------------------------------
# 7. Per-symbol search
# ---------------------------------------------------------------------------

def _search_symbol(repo_path: str, sym: str, defines: dict[str, str],
                   ctags_ok: bool) -> list[Definition]:
    results: list[Definition] = []
    ctags_kinds = _ctags_kinds(repo_path, sym) if ctags_ok else set()

    # (1) array declarations + size resolution
    for m in _rg_json(_array_decl_pattern(sym), repo_path):
        size_expr = _extract_bracket(m["text"], sym)
        size = _resolve_size(size_expr, defines) if size_expr is not None else None
        if size is None:
            ts = _treesitter_array_size(m["file"], sym)
            if ts is not None:
                size = ts
        results.append(Definition(
            file=m["file"], line=m["line"], snippet=m["text"].strip(),
            kind="array_decl", size_if_known=size,
        ))

    # (2) macro value for the symbol itself (e.g. symbol IS a #define)
    for m in _rg_json(_define_pattern(sym), repo_path, extra=("-g", "*")):
        val = m["text"]
        dm = re.match(r"^\s*#\s*define\s+\S+\s*(.*?)(?:/\*|//|$)", val)
        raw = dm.group(1).strip() if dm else ""
        results.append(Definition(
            file=m["file"], line=m["line"], snippet=m["text"].strip(),
            kind="macro", size_if_known=_resolve_size(raw, defines),
        ))

    # (3) lifetime: free / delete sites
    for m in _rg_json(_free_pattern(sym), repo_path, pcre2=True):
        results.append(Definition(
            file=m["file"], line=m["line"], snippet=m["text"].strip(),
            kind="free_site",
        ))

    # (4) lifetime: alloc sites
    for m in _rg_json(_alloc_pattern(sym), repo_path, pcre2=True):
        results.append(Definition(
            file=m["file"], line=m["line"], snippet=m["text"].strip(),
            kind="alloc_site",
        ))

    # ctags confirmation: if ctags knows this as macro but we found no decl,
    # surface a generic hint.
    if not results and ("macro" in ctags_kinds or "variable" in ctags_kinds):
        results.append(Definition(
            file=repo_path, line=0, snippet=f"(ctags: {sym} -> {sorted(ctags_kinds)})",
            kind="other",
        ))

    return _dedup(results)


def _extract_bracket(line: str, sym: str) -> str | None:
    """Given a source line containing `sym[...]`, return the inner size text."""
    m = re.search(_array_decl_pattern(sym), line)
    return m.group(1) if m else None


def _dedup(defs: list[Definition]) -> list[Definition]:
    seen: set[tuple] = set()
    out: list[Definition] = []
    for d in defs:
        key = (d.file, d.line, d.kind, d.snippet)
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


# ---------------------------------------------------------------------------
# 8. Public API
# ---------------------------------------------------------------------------

def find_definition(repo_path: str, symbol: str) -> list[dict]:
    """Resolve a symbol (or a raw ``[MISSING]`` string) against a C/C++ repo.

    ``symbol`` may be:
      * a bare identifier, e.g. ``"adapter"`` or ``"BUFSIZE"``; or
      * a full ``[MISSING]`` sentence, e.g.
        ``"the declared capacity of 'adapter' ... at 'i'"`` — in which case the
        quoted/backticked identifiers are extracted automatically.

    Returns a list of result dicts (see module docstring). Empty list if nothing
    is found. Requires ripgrep; ctags / tree-sitter are used opportunistically.
    """
    repo_path = os.path.abspath(repo_path)

    # Decide whether `symbol` is a bare identifier or a [MISSING] sentence.
    if re.fullmatch(r"[A-Za-z_]\w*", symbol.strip()):
        idents = [symbol.strip()]
    else:
        idents = extract_identifiers(symbol)
    if not idents:
        return []

    defines = _collect_defines(repo_path)   # one pass, reused for all symbols
    ctags_ok = bool(shutil.which("ctags") or shutil.which("universal-ctags"))

    all_defs: list[Definition] = []
    for sym in idents:
        all_defs.extend(_search_symbol(repo_path, sym, defines, ctags_ok))

    return [d.to_dict() for d in _dedup(all_defs)]


# ---------------------------------------------------------------------------
# 8b. Structure-driven resolution (callee bodies, type defs, capacities)
# ---------------------------------------------------------------------------

def _read_balanced_block(file: str, start_line: int) -> str | None:
    """From `file`@`start_line`, return text from the first '{' to its matching '}' (brace-balanced).
    None if no opening brace is near the start line or braces are unbalanced."""
    try:
        with open(file, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    lines = text.splitlines(keepends=True)
    if start_line < 1 or start_line > len(lines):
        return None
    pos = sum(len(ln) for ln in lines[:start_line - 1])
    open_idx = text.find("{", pos)
    if open_idx == -1 or open_idx - pos > 2000:
        return None
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[pos:i + 1]
    return None


def find_function_def(repo_path: str, name: str) -> dict | None:
    """Best-effort: locate a DEFINITION of function `name` (signature followed by a braced body,
    not a call or a prototype ending in ';'). Returns {file, line, body} or None."""
    repo_path = os.path.abspath(repo_path)
    if not re.fullmatch(r"[A-Za-z_]\w*", name or ""):
        return None
    for m in _rg_json(rf"\b{re.escape(name)}\s*\(", repo_path):
        line = m["text"]
        if ";" in line and "{" not in line:          # prototype / declaration
            continue
        if re.search(rf"[=*]\s*{re.escape(name)}\s*\(", line):  # a call, not a definition
            continue
        body = _read_balanced_block(m["file"], m["line"])
        if body and len(body) < 8000:
            return {"file": m["file"], "line": m["line"], "body": body}
    return None


def find_type_def(repo_path: str, name: str) -> dict | None:
    """Best-effort: locate a struct/union/enum/typedef definition of `name`. {file, line, body} or None."""
    repo_path = os.path.abspath(repo_path)
    if not re.fullmatch(r"[A-Za-z_]\w*", name or ""):
        return None
    for pat in (rf"\b(?:struct|union|enum)\s+{re.escape(name)}\b\s*\{{",
                rf"\btypedef\b.*\b{re.escape(name)}\s*;",
                rf"\b(?:struct|union|enum)\s+{re.escape(name)}\b"):
        for m in _rg_json(pat, repo_path):
            body = _read_balanced_block(m["file"], m["line"])
            if body and len(body) < 8000:
                return {"file": m["file"], "line": m["line"], "body": body}
            if "typedef" in m["text"]:
                return {"file": m["file"], "line": m["line"], "body": m["text"]}
    return None


# element-type -> LP64 byte size, for surfacing an independent elem_size witness alongside capacity
_LP64_BYTES = {
    "char": 1, "uint8_t": 1, "int8_t": 1, "_Bool": 1, "bool": 1,
    "short": 2, "uint16_t": 2, "int16_t": 2,
    "int": 4, "unsigned": 4, "uint32_t": 4, "int32_t": 4, "float": 4,
    "long": 8, "size_t": 8, "uint64_t": 8, "int64_t": 8, "double": 8,
}
_ELEM_TYPE_RE = re.compile(
    r"\b((?:unsigned\s+|signed\s+|const\s+|static\s+|volatile\s+)*"
    r"(?:char|short|int|long|float|double|_Bool|bool|u?int\d+_t|size_t))\b")


def resolve_capacity(repo_path: str, symbol: str, *, defines=None) -> dict:
    """Resolve a buffer's declared CAPACITY (element count) from the repo, for the v8 gate.

    Returns {value:int|None, elem_size:int|None, confidence:'exact'|'ambiguous'|'none', evidence:[...]}.
    confidence is 'exact' ONLY when exactly one distinct concrete size resolves AND there is no
    same-name array declaration whose size could NOT be resolved AND all array decls of `symbol`
    live in a single file. Any unresolved duplicate, multiple distinct sizes, or cross-file spread
    -> 'ambiguous' -> the confidence_gate treats it as not-corroborated -> abstain. This strictness
    is the fail-open hinge against a same-name buffer in another scope/file self-corroborating into a
    confident-wrong verdict; the uniqueness test must see the duplicates it cannot size, not ignore them."""
    try:
        hits = find_definition(repo_path, symbol)
    except Exception:
        return {"value": None, "elem_size": None, "confidence": "none", "evidence": []}
    sizes: dict[int, int] = {}
    files: set = set()
    elem_sizes: set = set()
    unresolved = False
    ev: list[str] = []
    for h in hits:
        if h.get("kind") != "array_decl":
            continue
        files.add(h.get("file"))
        if h.get("size_if_known") is None:
            unresolved = True                # a same-name decl we could not size -> ambiguity signal
            continue
        s = int(h["size_if_known"])
        sizes[s] = sizes.get(s, 0) + 1
        et = _ELEM_TYPE_RE.search(h.get("snippet", ""))
        if et:
            elem_sizes.add(_LP64_BYTES.get(et.group(1).strip().split()[-1]))
        ev.append(f"{os.path.basename(h['file'])}:{h['line']} [{s}] {h['snippet'][:60].strip()}")
    if not sizes:
        return {"value": None, "elem_size": None, "confidence": "none", "evidence": ev}
    es = next(iter(elem_sizes)) if len(elem_sizes) == 1 else None
    if len(sizes) == 1 and not unresolved and len(files) == 1:
        return {"value": next(iter(sizes)), "elem_size": es, "confidence": "exact", "evidence": ev}
    return {"value": None, "elem_size": es, "confidence": "ambiguous", "evidence": ev}


# ---------------------------------------------------------------------------
# 9. CLI / smoke test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="C/C++ symbol resolver for [MISSING] strings")
    ap.add_argument("repo", help="path to C/C++ repo")
    ap.add_argument("missing", help="bare identifier or full [MISSING] string")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args()

    res = find_definition(args.repo, args.missing)
    if args.json:
        json.dump(res, sys.stdout, indent=2)
        print()
    else:
        if not res:
            print("(no definitions found)")
        for r in res:
            sz = "" if r["size_if_known"] is None else f"  size={r['size_if_known']}"
            print(f"[{r['kind']:11}] {r['file']}:{r['line']}{sz}\n    {r['snippet']}")
