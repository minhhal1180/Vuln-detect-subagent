#!/usr/bin/env python3
"""v8 deterministic bounds checker — the symbolic half of the neuro-symbolic overlay.

The 3B reliably READS the declared element type, element count, and access (Probe B: typed
56->100% when code does the arithmetic), but mis-applies the *sizeof multiply. So the model emits
ONLY raw facts (BUF / ELEM_SIZE / CAP_ELEMS / ACCESS via SYS_RAWFACT) and THIS module does every
multiply + compare, and — crucially — INDEPENDENTLY re-derives ELEM_SIZE and CAP_ELEMS from the
source so a wrong operand can never produce a confident verdict.

Override policy (never-regress): the checker verdict is trusted ONLY for the families measured
clean (typed_bytes / inclusive / alias_ptr) AND only when the confidence gate fully passes;
struct-member and early-return-guard sinks are structurally routed to the SFT verdict.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# LP64 element sizes
TYPE_BYTES = {
    "char": 1, "signed char": 1, "unsigned char": 1, "int8_t": 1, "uint8_t": 1, "_Bool": 1, "bool": 1,
    "short": 2, "unsigned short": 2, "int16_t": 2, "uint16_t": 2,
    "int": 4, "unsigned": 4, "unsigned int": 4, "int32_t": 4, "uint32_t": 4, "float": 4,
    "long": 8, "unsigned long": 8, "long long": 8, "size_t": 8, "ssize_t": 8,
    "int64_t": 8, "uint64_t": 8, "double": 8, "void*": 8, "ptr": 8,
}
COPY_FNS = {"memcpy", "memmove", "memset", "strcpy", "strncpy", "bcopy", "snprintf", "sprintf"}

# identity of the (checker, rawfact-contract) pair — stamped into every confident verdict so an
# orchestrator/auditor can detect version skew against the model that was actually served.
CHECKER_VERSION = "v8.2-redteam-hardened"   # 4 adversarial rounds; see scripts/adversarial_invariant.py
CONTRACT_VERSION = "rawfact-1"


def _strip_noncode(code: str) -> str:
    """Blank the CONTENTS of C/C++ comments and string/char literals (replace inner chars with
    spaces, keep newlines and the delimiters). Length-preserving so downstream regex offsets stay
    consistent. This closes the 'free(p); log("p[0]")' / commented-out `free(x); x->n;` class where
    an identifier inside non-code text was mistaken for a real use (fabricated confident verdict)."""
    out = []
    i, n = 0, len(code)
    st = None  # None | 'line' | 'block' | 'str' | 'char'
    while i < n:
        c = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if st is None:
            if c == "/" and nxt == "/":
                st = "line"; out.append("  "); i += 2; continue
            if c == "/" and nxt == "*":
                st = "block"; out.append("  "); i += 2; continue
            if c == '"':
                st = "str"; out.append('"'); i += 1; continue
            if c == "'":
                st = "char"; out.append("'"); i += 1; continue
            out.append(c); i += 1; continue
        if st == "line":
            out.append("\n" if c == "\n" else " "); st = None if c == "\n" else st; i += 1; continue
        if st == "block":
            if c == "*" and nxt == "/":
                st = None; out.append("  "); i += 2; continue
            out.append("\n" if c == "\n" else " "); i += 1; continue
        if st in ("str", "char"):
            q = '"' if st == "str" else "'"
            if c == "\\":
                out.append("  "); i += 2; continue
            if c == q:
                st = None; out.append(q); i += 1; continue
            out.append("\n" if c == "\n" else " "); i += 1; continue
    return "".join(out)


@dataclass
class RawFact:
    buf: str
    elem_size: int
    cap_elems: int
    access: int


# --- the side-channel extraction prompt (model emits ONE raw-fact line, no multiply) ----------
SYS_RAWFACT = (
    "You are a precise C/C++ static analyzer. For the buffer written by the most "
    "security-relevant sink, output EXACTLY one line and nothing else:\n"
    "BUF=<identifier of the written buffer; for a struct/typedef member write x.m or p->m give the "
    "MEMBER name m> ELEM_SIZE=<sizeof one element of that buffer in bytes> "
    "CAP_ELEMS=<declared element count> ACCESS=<for memcpy/memset/memmove of K bytes: K; for a "
    "loop/index writing up to element index M inclusive: M+1>\n"
    "Rules: ELEM_SIZE from the declared type (char=1 short=2 int=4 long=8 pointer=8). "
    "CAP_ELEMS = the number in the array declaration (resolve a #define/enum to its number). "
    "Report RAW numbers only; do NOT multiply.\n"
    "Example: for `short vec[6]; memset(vec,0,12);` -> BUF=vec ELEM_SIZE=2 CAP_ELEMS=6 ACCESS=12\n"
    "Example: for `typedef struct { char b[8]; } R; void f(R r,int n){ if(n<=5) r.b[n]=0; }` -> "
    "BUF=b ELEM_SIZE=1 CAP_ELEMS=8 ACCESS=6"
)

_RF_RE = re.compile(
    r"BUF\s*=\s*(\w+).*?ELEM_SIZE\s*=\s*(\d+).*?CAP_ELEMS\s*=\s*(\d+).*?ACCESS\s*=\s*(\d+)",
    re.I | re.S)


def parse_rawfact(text: str) -> RawFact | None:
    """Parse the single raw-fact line. FAIL-CLOSED: any malformed/garbage -> None -> SFT fallback."""
    m = _RF_RE.search(text or "")
    if not m:
        return None
    buf, es, ce, ac = m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4))
    if es not in (1, 2, 4, 8) or ce <= 0 or ac < 0:
        return None
    return RawFact(buf=buf, elem_size=es, cap_elems=ce, access=ac)


# --- deterministic source-side re-derivation (the independent cross-check) ---------------------
def _collect_consts(code: str) -> dict[str, str]:
    """In-slice object-like #define / enum constants -> RAW replacement TEXT (NOT pre-evaluated).

    Storing the raw text and substituting it TEXTUALLY (see _resolve_int) is what makes capacity
    resolution precedence-faithful to C's macro expansion: `#define CAP 4+4` used as `buf[CAP*2]`
    must become `4+4*2`==12, never `(4+4)*2`==16. The replacement is captured to end-of-line with
    only trailing comments stripped, so a single `/` in `64/8` is preserved (not truncated)."""
    consts: dict[str, str] = {}
    for m in re.finditer(r"#\s*define\s+([A-Za-z_]\w*)\s+([^\n]+)", code):
        rep = re.sub(r"/\*.*?\*/", "", m.group(2))
        rep = rep.split("//")[0].strip()
        if rep:
            consts[m.group(1)] = rep
    for body in re.findall(r"enum\s*(?:\w+\s*)?\{([^}]*)\}", code):
        nxt = 0
        for item in body.split(","):
            item = item.strip()
            if not item:
                continue
            mm = re.match(r"([A-Za-z_]\w*)\s*(?:=\s*(.+))?$", item)
            if not mm:
                continue
            if mm.group(2) is not None:
                v = _resolve_int(mm.group(2).strip(), consts)
                if v is None:
                    continue
                nxt = v
            consts[mm.group(1)] = str(nxt)   # enum auto-increment needs an int; store as text
            nxt += 1
    return consts


def _resolve_int(expr: str, consts: dict[str, str]) -> int | None:
    """Resolve a small integer expression: literals, in-slice consts (textual expansion),
    sizeof(type), and + - * / ( ). Returns None on anything unresolved/non-integer (fail-open)."""
    if expr is None:
        return None
    e = expr.strip().rstrip(";")
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", e):
        return int(e, 16)
    if re.fullmatch(r"0[0-7]+[uUlL]*", e):
        return int(re.match(r"0[0-7]+", e).group(), 8)    # C octal literal (010 == 8, not 10)
    if re.fullmatch(r"\d+[uUlL]*", e):
        return int(re.match(r"\d+", e).group())
    # sizeof(<type>)
    e = re.sub(r"sizeof\s*\(\s*([A-Za-z_][\w \t*]*?)\s*\)",
               lambda mm: str(TYPE_BYTES.get(mm.group(1).strip().replace(" *", "*"), "?")), e)
    # TEXTUAL macro/const substitution, bounded passes (emulates recursive C expansion; precedence
    # is whatever the raw text yields, matching the compiler, NOT a pre-parenthesized value).
    for _ in range(8):
        nxt = re.sub(r"[A-Za-z_]\w*", lambda mm: consts.get(mm.group(0), mm.group(0)), e)
        if nxt == e:
            break
        e = nxt
    if re.fullmatch(r"[\d\s+\-*/()]+", e) and "?" not in e:
        try:
            val = eval(e, {"__builtins__": {}}, {})  # noqa: S307 - sanitized to digits/operators only
            return int(val) if val == int(val) else None
        except Exception:
            return None
    return None


def _find_decl(code: str, buf: str):
    """Return (elem_type_str, cap_expr) for buf's array declaration, tracing one alias hop."""
    # direct array decl:  <type> buf[ CAP ];   (type may be multi-word)
    m = re.search(rf"\b([A-Za-z_][\w ]*?)\s+{re.escape(buf)}\s*\[\s*([^\]]*?)\s*\]", code)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    # alias:  <type> *buf = arr;  -> resolve arr's decl
    m = re.search(rf"\b([A-Za-z_][\w ]*?)\s*\*\s*{re.escape(buf)}\s*=\s*([A-Za-z_]\w*)", code)
    if m:
        return _find_decl(code, m.group(2))
    return None


def _all_decls(code: str, buf: str):
    """ALL array declarations of `buf` in-slice: list of (elem_type, [dim_expr, ...]).

    Captures every bracket group so a multi-dimensional decl (`buf[4][8]`) is seen in full, and
    returns every textual declaration so a shadowed/duplicate same-name buffer can be detected as
    ambiguous instead of silently taking the first one."""
    out = []
    for m in re.finditer(rf"\b([A-Za-z_][\w ]*?)\s+{re.escape(buf)}\s*((?:\[\s*[^\]]*?\s*\])+)", code):
        dims = re.findall(r"\[\s*([^\]]*?)\s*\]", m.group(2))
        out.append((m.group(1).strip(), dims))
    return out


def _elem_type_size(etype: str) -> int | None:
    """LP64 byte size of a (possibly multi-word) element type. Recognizes the canonical multi-word
    spellings by type RANK, not by last token — the old last-token fallback mis-sized `long int` /
    `short int` / `long long int` / `long unsigned int` as int=4, a confident-wrong source."""
    t = re.sub(r"\b(const|volatile|static|register|signed|unsigned)\b", "", etype)
    t = re.sub(r"\s+", " ", t).strip()
    if "*" in etype:
        return 8
    # _Complex / _Imaginary double the base real type; strip the qualifier and double at the end.
    cplx = bool(re.search(r"_Complex|_Imaginary|\bcomplex\b", t))
    b = re.sub(r"_Complex|_Imaginary|\bcomplex\b", "", t).strip()
    sz: int | None
    if b in TYPE_BYTES:
        sz = TYPE_BYTES[b]
    elif not b:
        sz = 4                         # bare signed/unsigned == int
    elif "__int128" in b:              # before any "int"/"long" substring branch
        sz = 16
    elif "__int64" in b:
        sz = 8
    elif "double" in b:
        sz = 16 if "long" in b else 8
    elif "wchar_t" in b:
        sz = 4                         # LP64 Linux (the module's size model)
    elif "char32_t" in b:
        sz = 4
    elif "char16_t" in b:
        sz = 2
    elif re.search(r"\bchar\b", b):    # word-boundary: must NOT match wchar_t / char16_t / char32_t
        sz = 1
    elif "short" in b:
        sz = 2
    elif "long" in b:                  # long / long int / long long (LP64: all 8)
        sz = 8
    elif "float" in b:
        sz = 4
    elif "int" in b:
        sz = 4
    else:
        m = re.search(r"u?int(\d+)_t", b)
        sz = int(m.group(1)) // 8 if m else (TYPE_BYTES.get(b.split()[-1]) if b.split() else None)
    if sz is None:
        return None
    return sz * 2 if cplx else sz


def _alias_target(code: str, buf: str) -> str | None:
    """One alias hop, ONLY for `<type> *buf = other;` where the RHS is a BARE identifier terminated
    by `;`. A pointer-arithmetic RHS (`buf = base + 4`, `&arr[4]`) shifts the base and changes the
    usable capacity, so it is NOT resolved (returns None -> abstain) — closing the alias-offset hole
    where `r = buf+4; s = r; s[14]` was traced back to buf[16] with the +4 offset silently dropped."""
    m = re.search(rf"\*\s*{re.escape(buf)}\s*=\s*([A-Za-z_]\w*)\s*;", code)
    return m.group(1) if m else None


def verify_elem_size(code: str, buf: str) -> int | None:
    """Independent element-size witness. None (abstain) if NO decl, or if same-name decls disagree
    on element type (shadowing) — never silently picks the first."""
    decls = _all_decls(code, buf)
    if not decls:
        m = _alias_target(code, buf)
        return verify_elem_size(code, m) if m else None
    sizes = {_elem_type_size(et) for et, _ in decls}
    if len(sizes) != 1:
        return None  # conflicting/unknown element types -> not corroborated
    return next(iter(sizes))


def resolve_cap_inslice(code: str, buf: str) -> int | None:
    """Independent capacity witness (element count). Folds multi-dim into the PRODUCT of all
    dimensions; returns None (abstain) if any dimension is unresolvable OR if same-name decls yield
    DISTINCT capacities (shadowing) — closing the 2D-array and shadowed-buffer confident-wrong holes."""
    decls = _all_decls(code, buf)
    if not decls:
        m = _alias_target(code, buf)
        return resolve_cap_inslice(code, m) if m else None
    consts = _collect_consts(code)
    caps = set()
    for _et, dims in decls:
        vals = [_resolve_int(d, consts) for d in dims]
        if not vals or any(v is None for v in vals):
            return None  # a dimension we cannot resolve -> abstain (fail-open)
        prod = 1
        for v in vals:
            prod *= v
        caps.add(prod)
    if len(caps) != 1:
        return None  # shadowed / duplicate decls with distinct capacities -> ambiguous -> abstain
    return next(iter(caps))


def _alias_names(code: str, buf: str):
    """The set of in-fragment identifiers that name the SAME base address as `buf` (buf plus clean
    aliases `T *q = buf;` with NO offset/cast). Returns (names, ok); ok=False when an alias is
    offset- or expression-based (`q = buf + 4`, `q = (char*)buf`) — the caller must then abstain,
    since that alias's writes cannot be mapped back to buf's indices soundly."""
    names = {buf}
    ok = True
    for _ in range(5):
        added = False
        for m in re.finditer(r"\b[A-Za-z_][\w ]*\*\s*([A-Za-z_]\w*)\s*=\s*([^;]+);", code):
            lhs, rhs = m.group(1), m.group(2).strip()
            bm = re.fullmatch(r"&?\s*([A-Za-z_]\w*)", rhs)
            if bm:
                b = bm.group(1)
                if (lhs in names) ^ (b in names):
                    names.add(lhs)
                    names.add(b)
                    added = True
            elif lhs in names or any(re.search(rf"\b{re.escape(n)}\b", rhs) for n in names):
                ok = False     # an offset/expression alias of the buf class -> unsound to map
        if not added:
            break
    return names, ok


def _guard_bound(code: str, name: str, var: str, consts: dict) -> int | None:
    """Largest element-count implied by a guard `if(var </<= K)` whose block textually encloses the
    write `name[var]` (so a dead/unrelated guard on the same variable cannot inflate the bound)."""
    e, v = re.escape(name), re.escape(var)
    best = None
    for m in re.finditer(rf"if\s*\(\s*{v}\s*(<=?)\s*([^\)]+?)\s*\)\s*\{{?[^{{}}]*?{e}\s*\[\s*{v}\s*\]", code):
        k = _resolve_int(m.group(2), consts)
        if k is not None:
            cand = k + 1 if m.group(1) == "<=" else k
            best = cand if best is None else max(best, cand)
    return best


_ASSIGN = r"(?:<<=|>>=|[-+*/%^&|]=|=(?!=))"   # plain `=` (not `==`) OR a compound assignment (incl <<= >>=)


def verify_access(code: str, buf: str, family: str, elem_size: int | None = None) -> int | None:
    """Independent WORST-CASE access witness over ALL channels that write buf's memory, in the unit
    checker_verdict expects (bytes for 'bytes', element-count for 'index'). Returns None (abstain)
    whenever it cannot prove it has seen every write, so a steered/partial ACCESS can never reach a
    confident verdict. It accounts for: copies into buf or any clean alias, `name[K] (op)=` and
    compound assignments, pointer-arith writes `*(name + K) (op)=`, and `*name (op)=`; it VETOES
    (returns None) on a pointer-cast applied to the buffer (element size may differ) or an unbounded
    string write (strcpy/sprintf/gets/scanf), and on any write index it cannot resolve or guard-tie."""
    consts = _collect_consts(code)
    names, ok = _alias_names(code, buf)
    if not ok:
        return None
    byte_units: list[int] = []
    elem_units: list[int] = []
    for n in names:
        e = re.escape(n)
        # VETO: pointer-cast applied to this name (element size may differ)
        if re.search(rf"\(\s*[A-Za-z_][\w \t]*\*\s*\)\s*{e}\b", code):
            return None
        # VETO: this name passed as the FIRST argument of any call we do NOT model as a bounded copy
        # (strncpy/snprintf/wmemcpy/strcpy/gets/custom...) could write OOB -> abstain.
        for mm in re.finditer(rf"\b([A-Za-z_]\w*)\s*\(\s*&?\s*{e}\s*[,)]", code):
            if mm.group(1) not in ("memcpy", "memmove", "memset", "sizeof"):
                return None
        # raw byte copies into the buffer
        for m in re.finditer(rf"\b(?:memcpy|memmove|memset)\s*\(\s*{e}\s*,[^,]*,\s*([^);]+)\)", code):
            v = _resolve_int(m.group(1), consts)
            if v is None or v < 0:
                return None        # a copy whose length we cannot resolve / is negative -> abstain
            byte_units.append(v)
        # subscript writes  name[EXPR] (op)=
        for m in re.finditer(rf"{e}\s*\[\s*([^\]]+?)\s*\]\s*{_ASSIGN}", code):
            v = _resolve_int(m.group(1), consts)
            if v is not None:
                if v < 0:
                    return None    # negative index = underflow OOB, cannot certify safe -> abstain
                elem_units.append(v + 1)
            else:
                var = m.group(1).strip()
                tb = _guard_bound(code, n, var, consts) if re.fullmatch(r"[A-Za-z_]\w*", var) else None
                if tb is None:
                    return None    # a variable write we cannot bound -> abstain
                elem_units.append(tb)
        # increment/decrement writes  name[EXPR]++ / ++name[EXPR] / name[EXPR]--
        for m in re.finditer(rf"(?:\+\+|--)\s*{e}\s*\[\s*([^\]]+?)\s*\]|{e}\s*\[\s*([^\]]+?)\s*\]\s*(?:\+\+|--)", code):
            idx = m.group(1) if m.group(1) is not None else m.group(2)
            v = _resolve_int(idx, consts)
            if v is not None:
                if v < 0:
                    return None
                elem_units.append(v + 1)
            else:
                var = idx.strip()
                tb = _guard_bound(code, n, var, consts) if re.fullmatch(r"[A-Za-z_]\w*", var) else None
                if tb is None:
                    return None
                elem_units.append(tb)
        # pointer-arith writes  *(name + EXPR) (op)=   and  (*(name + EXPR))++ / --
        for m in re.finditer(rf"\*\s*\(\s*{e}\s*\+\s*([^\)]+?)\s*\)\s*\)?\s*(?:{_ASSIGN}|\+\+|--)", code):
            v = _resolve_int(m.group(1), consts)
            if v is None or v < 0:
                return None
            elem_units.append(v + 1)
        # *name (op)=  -> writes element 0
        if re.search(rf"\*\s*{e}\s*{_ASSIGN}", code):
            elem_units.append(1)

    if family == "bytes":
        cand = list(byte_units)
        if elem_units:
            if not elem_size:
                return None
            cand.append(max(elem_units) * elem_size)
        return max(cand) if cand else None
    if family == "index":
        cand = list(elem_units)
        if byte_units:
            if not elem_size:
                return None
            cand += [-(-b // elem_size) for b in byte_units]   # ceil(bytes / elem_size)
        return max(cand) if cand else None
    return None


def classify_sink(code: str) -> str:
    if re.search(r"\b(" + "|".join(COPY_FNS) + r")\s*\(", code):
        return "bytes"
    if re.search(r"\w+\s*\[[^\]]+\]\s*=", code) or re.search(r"\*\s*\(\s*\w+\s*\+", code):
        return "index"
    return "ambiguous"


def detect_inverted_guard(code: str) -> bool:
    """Early-return / negated guard whose direction the operand schema cannot capture -> force SFT."""
    if re.search(r"if\s*\(\s*\w+\s*(>=|>)\s*[\w]+\s*\)\s*(return|goto|break|continue)", code):
        return True
    if re.search(r"if\s*\(\s*!\s*\(\s*\w+\s*<", code):
        return True
    return False


def detect_struct_member(code: str) -> bool:
    return bool(re.search(r"(\.|->)\s*\w+\s*\[", code)) or "struct" in code or "typedef" in code


_UAF_CTRL = r"(?:if|while|for|switch|return|sizeof|else|do)\b"
# any control-transfer / branch boundary between the free and the use means linear text order no
# longer implies execution order -> the use may be UNREACHABLE when free ran -> abstain.
_UAF_BARRIER = re.compile(r"\b(?:return|goto|break|continue|if|else|while|for|switch|case|default|do)\b|[{}]")


def lifetime_uaf(code: str) -> str | None:
    """CONFIDENT use-after-free only — DELIBERATELY narrow, fail-open everywhere it is unsure.

    Returns 'VULNERABLE' iff a STANDALONE `free(p);` statement is followed by a DIRECT dereference of
    p (`p[`, `p->`, `*p`) with, in between: NO control-transfer / branch boundary AND NO other mention
    of p at all. Any reappearance of p before the deref — `p = ...`, `(p) = ...`, `&p` out-parameter,
    a macro/call that takes p (e.g. `ASSIGN(p, malloc())`, `get_new(&p)`) — could RENEW the pointer,
    so it forces abstain. The free must be a standalone statement, so a comma-operator reassignment
    `p = (free(p), malloc())` is not treated as a leak. Passing p into a call is NOT itself counted as
    a confident use (it is ambiguous with renewal APIs). Comments/strings are blanked first.

    It NEVER returns a confident 'NOT_VULNERABLE'; everything uncertain falls through to SFT/abstain.
    """
    code = _strip_noncode(code)
    # if `free` is macro-redefined or user-defined/overloaded (e.g. a C++ `void free(T*& p)` that
    # reallocates in place), it is NOT libc free and may RENEW the pointer -> never confident UAF.
    if re.search(r"#\s*define\s+free\b", code) or re.search(r"\bfree\s*\([^;{}]*\)\s*\{", code):
        return None
    for fm in re.finditer(r"(?:^|[;{}])\s*free\s*\(\s*(\w+)\s*\)\s*;", code):
        p = re.escape(fm.group(1))
        if re.search(rf"\brealloc\s*\(\s*{p}\b", code):
            continue  # realloc anywhere renews the pointer; not a clean UAF
        after = code[fm.end():]
        deref = re.search(rf"\b{p}\s*(\[|->)|\*\s*{p}\b", after)            # p[..], p->, *p
        if not deref:
            continue
        window = after[:deref.start()]
        # The deref must IMMEDIATELY follow the free with nothing but whitespace/semicolons between.
        # ANY intervening statement could renew p through an alias the regex cannot track
        # (`slot=&p; ... *slot=malloc()`, `*(h->slot)=malloc()`, a macro, a call) -> abstain.
        if not re.fullmatch(r"[\s;]*", window):
            continue
        return "VULNERABLE"
    return None


def checker_verdict(rf: RawFact, family: str) -> str:
    cap_bytes = rf.elem_size * rf.cap_elems
    acc_bytes = rf.access if family == "bytes" else rf.access * rf.elem_size
    return "VULNERABLE" if acc_bytes > cap_bytes else "NOT_VULNERABLE"


def confidence_gate(code: str, rf: RawFact | None, repo_path: str | None = None,
                    orig_code: str | None = None):
    """Return (signals, ok). ok requires EVERY independent check to corroborate the model operands
    and all structural vetoes to clear; otherwise the SFT verdict stands (never-regress).

    INDEPENDENCE: all operand witnesses (elem_size / cap / access) are re-derived from `orig_code`
    — the ORIGINAL fragment, BEFORE any repo context was prepended — never from the assembled `code`
    the model read. If a capacity is not in the original fragment, the ONLY admissible witness is
    resolve_capacity() reading the repo DIRECTLY (uniqueness-guarded), never the prepended block.
    This keeps the cross-check a genuinely independent witness (closes the self-corroboration hole).
    """
    orig = orig_code if orig_code is not None else code
    sig: dict[str, object] = {}
    sig["parse_ok"] = rf is not None
    if rf is None:
        return sig, False
    family = classify_sink(code)
    sig["family"] = family
    sig["family_ok"] = family in ("bytes", "index")
    # element-size witness: original fragment first, else repo (direct, never the prepend)
    es = verify_elem_size(orig, rf.buf)
    cap = resolve_cap_inslice(orig, rf.buf)
    if (es is None or cap is None) and repo_path:
        try:
            from cpp_symbol import resolve_capacity  # deployment path
            r = resolve_capacity(repo_path, rf.buf)
            if r.get("confidence") == "exact":
                if cap is None:
                    cap = r.get("value")
                if es is None:
                    es = r.get("elem_size")
        except Exception:
            pass
    sig["src_elem_size"] = es
    sig["sizeof_known"] = (es is not None and es == rf.elem_size)
    sig["src_cap_elems"] = cap
    sig["cap_corroborated"] = (cap is not None and cap == rf.cap_elems)
    # ACCESS witness: independently re-derived from the original fragment over ALL write channels
    # (closes the uncorroborated-access + alias-tunnel-vision holes). elem_size lets it convert a
    # copy's byte length and an index write into a common unit when both appear.
    acc = verify_access(orig, rf.buf, family, es) if family in ("bytes", "index") else None
    sig["src_access"] = acc
    sig["access_corroborated"] = (acc is not None and acc == rf.access)
    sig["guard_clear"] = not detect_inverted_guard(code)
    sig["struct_clear"] = not detect_struct_member(code)
    # whole-fragment accounting: a confident-SAFE may only be trusted if EVERY write in the fragment
    # targets the corroborated buffer's alias set. A write to ANOTHER buffer/pointer means the
    # checker has not certified the whole fragment -> the SAFE direction must abstain (enforced in
    # hybrid_decide; recorded here so a confident-VULNERABLE finding on buf is still allowed).
    names, _ = _alias_names(orig, rf.buf)
    sig["writes_accounted"] = not _other_writes(orig, names)
    ok = bool(sig["parse_ok"] and sig["family_ok"] and sig["sizeof_known"]
              and sig["cap_corroborated"] and sig["access_corroborated"]
              and sig["guard_clear"] and sig["struct_clear"])
    sig["ok"] = ok
    return sig, ok


_WRITE_FNS = (r"memcpy|memmove|memset|memccpy|wmemcpy|wmemset|strcpy|strncpy|stpcpy|strcat|"
              r"strncat|sprintf|snprintf|vsprintf|vsnprintf|gets|scanf|sscanf|wcscpy|wcsncpy")


def _other_writes(code: str, names) -> bool:
    """True if the fragment writes memory OUTSIDE the buf alias set `names` — another array/pointer,
    a copy/string-write into another destination, or a compound/incr write elsewhere. Used to forbid
    a confident-SAFE that only checked the reported buffer while a DIFFERENT buffer overflows
    (multi-buffer tunnel vision); the confident-VULNERABLE direction is unaffected."""
    nameset = set(names)
    # a function-like macro can expand to a write to anything -> cannot certify the whole fragment
    if re.search(r"#\s*define\s+[A-Za-z_]\w*\s*\(", code):
        return True
    # subscript assignment / compound (incl <<= >>=) / pre|post increment to a non-buf identifier
    for m in re.finditer(r"(?:\+\+|--)\s*([A-Za-z_]\w*)\s*\[", code):
        if m.group(1) not in nameset:
            return True
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\[[^\]]*\]\s*(?:<<=|>>=|[-+*/%^&|]=|=(?!=)|\+\+|--)", code):
        if m.group(1) not in nameset:
            return True
    # pointer-arith or plain deref write to a non-buf identifier
    for m in re.finditer(r"\*\s*\(?\s*([A-Za-z_]\w*)\s*(?:[+\-][^)=]*)?\)?\s*(?:<<=|>>=|[-+*/%^&|]=|=(?!=))", code):
        if m.group(1) not in nameset:
            return True
    # copy / string-write into a non-buf destination (first argument)
    for m in re.finditer(rf"\b(?:{_WRITE_FNS})\s*\(\s*&?\s*([A-Za-z_]\w*)\s*,", code):
        if m.group(1) not in nameset:
            return True
    return False
