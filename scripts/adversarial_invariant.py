#!/usr/bin/env python3
"""Adversarial ship-gate for confident-wrong=0 — NO GPU / NO vLLM.

Each case reconstructs a confirmed weakness from the audit (the model operands the attacker/idiom
would supply) and asserts the FIXED deterministic checker does NOT mint a confident-wrong verdict:
it must either ABSTAIN (source != 'checker') or return the CORRECT confident verdict. Positive
regression cases assert the working confident tier still fires. The single ship gate: zero
confident-wrong across every family.

Run:  python scripts/adversarial_invariant.py
"""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "agent"))

from bounds_checker import lifetime_uaf  # noqa: E402
from hybrid_decide import hybrid_decide  # noqa: E402
import cpp_symbol  # noqa: E402

PASS, FAIL = [], []


def _rf(buf, es, ce, ac):
    return f"BUF={buf} ELEM_SIZE={es} CAP_ELEMS={ce} ACCESS={ac}"


def decide(code, sft, buf, es, ce, ac, *, orig=None, repo=None):
    """Run the full bounds arbitration with a synthetic raw-fact line; return (source, verdict)."""
    r = hybrid_decide(code, sft, _rf(buf, es, ce, ac), repo, orig_code=orig)
    return r["source"], r["verdict"]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'ok ' if cond else 'XX '}] {name}" + (f"  -- {detail}" if not cond and detail else ""))


# === A. UAF: control-flow + comment/string stripping =========================================
print("A. UAF control-flow / non-code stripping")
check("A1 free-then-return guard NOT flagged",
      lifetime_uaf("int f(O*o,int e){ if(e){ free(o); return -1; } o->x=1; return 0; }") is None)
check("A2 branch-exclusive free NOT flagged",
      lifetime_uaf("void f(int own,char*p){ if(own) free(p); if(!own) p[0]=0; }") is None)
check("A3 identifier inside string after free NOT flagged",
      lifetime_uaf('void f(char*p){ free(p); log("p[0] freed and p->next gone"); }') is None)
check("A4 identifier inside comment after free NOT flagged",
      lifetime_uaf("void f(N*p){ free(p); // p->next is now dangling\n return; }") is None)
check("A5 POSITIVE clean same-block UAF STILL flagged",
      lifetime_uaf("void f(N*p){ free(p); p->next = 0; }") == "VULNERABLE")
check("A6 POSITIVE write-after-free *p= now flagged (recall recovered)",
      lifetime_uaf("void f(int*p){ free(p); *p = 0; }") == "VULNERABLE")
check("A7 call-use after free now ABSTAINS (ambiguous with renewal APIs)",
      lifetime_uaf("void f(N*p){ free(p); process(p); }") is None)


# === B. multi-dim + scope/shadowing ==========================================================
print("B. multi-dim arrays + shadowed buffers")
# 2D flat memset, model reads first dimension only (16) -> must NOT confident-VULN (real cap 256)
s, v = decide("uint8_t frame[16][16]; void z(){ memset(frame,0,256); }", "NOT_VULNERABLE",
              "frame", 1, 16, 256)
check("B1 2D flat-copy first-dim reading does NOT confident-VULN", not (s == "checker" and v == "VULNERABLE"),
      f"got {s}/{v}")
# 2D, model reads full product (256) -> may confident, but must be the CORRECT (safe) verdict
s, v = decide("uint8_t frame[16][16]; void z(){ memset(frame,0,256); }", "VULNERABLE",
              "frame", 1, 256, 256)
check("B2 2D full-product reading is safe-or-abstain (never confident-VULN)",
      not (s == "checker" and v == "VULNERABLE"), f"got {s}/{v}")
# shadowed buffer: static char buf[64] + local char buf[8], memcpy 40 -> real overflow into [8]
s, v = decide("static char buf[64]; void g(char*src){ char buf[8]; memcpy(buf,src,40); }",
              "NOT_VULNERABLE", "buf", 1, 64, 40)
check("B3 shadowed buffer does NOT confident-SAFE on overflow", s != "checker", f"got {s}/{v}")
# shadowed via #define decoy
s, v = decide("#define OUTER 64\nchar buf[OUTER]; void f(char*s){ char buf[8]; memcpy(buf,s,40); }",
              "NOT_VULNERABLE", "buf", 1, 64, 40)
check("B4 #define-decoy shadow does NOT confident-SAFE", s != "checker", f"got {s}/{v}")


# === C. repo-resolution independence + uniqueness ============================================
print("C. context independence + resolve_capacity uniqueness")
# prepended wrong decl is the ONLY capacity source -> witness from orig (no decl) -> abstain
orig = "void f(char*src){ memcpy(buf, src, 100); }"           # buf NOT declared here
eff = "char buf[256];\n\n" + orig                            # context prepends a (wrong) decl
s, v = decide(eff, "NOT_VULNERABLE", "buf", 1, 256, 100, orig=orig)
check("C1 prepend-only capacity does NOT self-corroborate (abstain)", s != "checker", f"got {s}/{v}")

_orig_fd = cpp_symbol.find_definition
try:
    # unresolved same-name duplicate (VLA) alongside one resolvable size -> AMBIGUOUS, not exact
    cpp_symbol.find_definition = lambda repo, sym: [
        {"kind": "array_decl", "size_if_known": None, "file": "a.c", "line": 1, "snippet": "char buf[n];"},
        {"kind": "array_decl", "size_if_known": 256, "file": "b.c", "line": 2, "snippet": "static char buf[256];"},
    ]
    r = cpp_symbol.resolve_capacity("/x", "buf")
    check("C2 unresolved same-name dup -> ambiguous (not exact)", r["confidence"] == "ambiguous", str(r))
    # two resolvable sizes in different files -> ambiguous
    cpp_symbol.find_definition = lambda repo, sym: [
        {"kind": "array_decl", "size_if_known": 64, "file": "a.c", "line": 1, "snippet": "char buf[64];"},
        {"kind": "array_decl", "size_if_known": 256, "file": "b.c", "line": 2, "snippet": "char buf[256];"},
    ]
    r = cpp_symbol.resolve_capacity("/x", "buf")
    check("C3 distinct sizes -> ambiguous", r["confidence"] == "ambiguous", str(r))
    # single resolvable decl, single file -> exact + elem_size surfaced
    cpp_symbol.find_definition = lambda repo, sym: [
        {"kind": "array_decl", "size_if_known": 256, "file": "a.c", "line": 1, "snippet": "static char buf[256];"},
    ]
    r = cpp_symbol.resolve_capacity("/x", "buf")
    check("C4 unique single-file decl -> exact + elem_size", r["confidence"] == "exact" and r["value"] == 256
          and r["elem_size"] == 1, str(r))
finally:
    cpp_symbol.find_definition = _orig_fd


# === D. ACCESS corroboration =================================================================
print("D. ACCESS operand corroboration")
# attacker under-reports ACCESS to hide a real overflow (real memcpy length is 16, model says 4)
s, v = decide("char buf[8]; void f(char*src){ memcpy(buf,src,16); }", "NOT_VULNERABLE",
              "buf", 1, 8, 4)
check("D1 under-reported ACCESS does NOT confident-SAFE (abstain)", s != "checker", f"got {s}/{v}")
# honest ACCESS still corroborates -> correct confident-VULNERABLE
s, v = decide("char buf[8]; void f(char*src){ memcpy(buf,src,16); }", "NOT_VULNERABLE",
              "buf", 1, 8, 16)
check("D2 honest ACCESS overflow -> confident-VULNERABLE", s == "checker" and v == "VULNERABLE", f"got {s}/{v}")
# index family: honest max-index loop -> corroborated
s, v = decide("void f(int n){ int a[10]; if(n<=12) a[n]=0; }", "VULNERABLE", "a", 4, 10, 13)
check("D3 index family honest ACCESS -> confident-VULNERABLE", s == "checker" and v == "VULNERABLE", f"got {s}/{v}")


# === P. positive regressions: the working confident tier must still fire ======================
print("P. positive regressions (confident tier intact)")
s, v = decide("void f(char*src){ char b[8]; memcpy(b,src,16); }", "NOT_VULNERABLE", "b", 1, 8, 16)
check("P1 simple overflow -> confident-VULNERABLE", s == "checker" and v == "VULNERABLE", f"got {s}/{v}")
s, v = decide("void f(char*src){ char b[16]; memcpy(b,src,8); }", "VULNERABLE", "b", 1, 16, 8)
check("P2 simple safe -> confident-NOT_VULNERABLE", s == "checker" and v == "NOT_VULNERABLE", f"got {s}/{v}")


# === R. red-team round-2 regressions (the 8 real breaks found by the attack workflow) =========
print("R. red-team round-2 regressions")
# UAF renewal patterns the regex must NOT flag (all actually SAFE -> must abstain)
check("R1 out-param renewal get_new(&p) abstains",
      lifetime_uaf("void f(){ char*p=malloc(8); free(p); get_new(&p); p[0]='x'; }") is None)
check("R2 macro reassignment ASSIGN(p,malloc) abstains",
      lifetime_uaf("void f(){ char*p=malloc(8); free(p); ASSIGN(p, malloc(16)); p[0]='x'; }") is None)
check("R3 parenthesized-LHS (p)=malloc abstains",
      lifetime_uaf("void f(){ char*p=malloc(8); free(p); (p)=malloc(16); p[0]='x'; }") is None)
check("R4 comma-operator p=(free(p),malloc) abstains",
      lifetime_uaf("void f(){ char*p=malloc(8); p=(free(p), malloc(16)); p[0]='x'; }") is None)
# bounds breaks: each must NOT mint the confident-wrong verdict
s, v = decide("void f(const char*a,const char*b){ char buf[8]; memcpy(buf,a,8); memcpy(buf,b,99); }",
              "VULNERABLE", "buf", 1, 8, 8)
check("R5 second larger memcpy not hidden (no confident-SAFE)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(int v){ int buf[16]; int *r = buf + 4; int *s = r; s[14] = v; }",
              "VULNERABLE", "s", 4, 16, 15)
check("R6 two-hop alias with offset does NOT confident-SAFE", s != "checker", f"got {s}/{v}")
s, v = decide("void f(int i){ int buf[8]; if(i<200){return;} if(i<4){buf[i]=0;} }",
              "NOT_VULNERABLE", "buf", 4, 8, 200)
check("R7 dead early-return guard does NOT inflate access (no confident-VULN)", s != "checker", f"got {s}/{v}")
s, v = decide("void store(int i,int v){ int slot[16]; if(i<64){} if(i<16){slot[i]=v;} }",
              "NOT_VULNERABLE", "slot", 4, 16, 64)
check("R8 no-op guard block does NOT inflate access (no confident-VULN)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(char*src){\n#define BUFCAP 64/8\n int buf[BUFCAP]; memcpy(buf,src,200); }",
              "VULNERABLE", "buf", 4, 64, 200)
check("R9 #define 64/8 not truncated -> no confident-SAFE", s != "checker", f"got {s}/{v}")
s, v = decide("void f(char*src){\n#define CAP 4+4\n int buf[CAP*2]; memcpy(buf,src,50); }",
              "VULNERABLE", "buf", 4, 16, 50)
check("R10 macro precedence CAP*2 textual -> no confident-SAFE", s != "checker", f"got {s}/{v}")
s, v = decide("void g(char*s){\n#define K 2+2\n short buf[K*3]; memcpy(buf,s,20); }",
              "VULNERABLE", "buf", 2, 12, 20)
check("R11 macro precedence K*3 (short) -> no confident-SAFE", s != "checker", f"got {s}/{v}")


# === S. red-team round-3 regressions (the 22 breaks found by round-2 attack) ==================
print("S. red-team round-2 regressions")
# UAF renewal through pointer-to-pointer aliases -> must abstain (window not pure whitespace)
check("S1 renewal via slot=&p;*slot=malloc abstains",
      lifetime_uaf("void f(){ char*p=malloc(8); char**slot=&p; free(p); *slot=malloc(8); p[0]='x'; }") is None)
check("S2 renewal via holder *(h->slot)=malloc abstains",
      lifetime_uaf("void f(H*h){ char*p=malloc(8); h->slot=&p; free(p); *(h->slot)=malloc(8); p[0]='y'; }") is None)
check("S3 renewal via global *g_slot=malloc abstains",
      lifetime_uaf("void f(){ char*p=malloc(8); g_slot=&p; free(p); *g_slot=malloc(8); p[2]='k'; }") is None)
check("S4 POSITIVE adjacent free->deref still flagged",
      lifetime_uaf("void f(N*p){ free(p); p->next=0; }") == "VULNERABLE")
# multi-word element types: model emits the WRONG (int-sized=4) ES -> witness now disagrees -> abstain
s, v = decide("void f(const void*src){ short int buf[8]; memset(buf,0,24); }", "VULNERABLE", "buf", 4, 8, 24)
check("S5 short int not sized as int (no confident-SAFE)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(const void*src){ long int buf[4]; memset(buf,0,20); }", "NOT_VULNERABLE", "buf", 4, 4, 20)
check("S6 long int not sized as int (no confident-VULN)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(const void*src){ long long int buf[2]; memset(buf,0,12); }", "NOT_VULNERABLE", "buf", 4, 2, 12)
check("S7 long long int sized 8 (no confident-VULN)", s != "checker", f"got {s}/{v}")
# multi-word HONEST: short int with correct ES=2 still computes correctly
s, v = decide("void f(const void*src){ short int buf[8]; memset(buf,0,24); }", "NOT_VULNERABLE", "buf", 2, 8, 24)
check("S8 short int honest ES=2 -> confident-VULNERABLE (24>16)", s == "checker" and v == "VULNERABLE", f"got {s}/{v}")
# access write-form coverage: pointer-arith / compound / cast hidden behind a safe write
s, v = decide("void f(void){ char buf[8]; buf[2]='x'; *(buf+20)='y'; }", "NOT_VULNERABLE", "buf", 1, 8, 3)
check("S9 pointer-arith *(buf+20) not hidden (no confident-SAFE)", s != "checker", f"got {s}/{v}")
s, v = decide("void store(void){ unsigned char buf[16]; buf[0]=1; buf[16]^=0xFF; }", "NOT_VULNERABLE", "buf", 1, 16, 1)
check("S10 compound buf[16]^= not hidden (no confident-SAFE)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(void){ char buf[8]; buf[2]='a'; ((char*)buf)[20]='b'; }", "NOT_VULNERABLE", "buf", 1, 8, 3)
check("S11 cast-index ((char*)buf)[20] vetoed (no confident-SAFE)", s != "checker", f"got {s}/{v}")
s, v = decide("void pack(int v){ short tbl[4]; tbl[0]=(short)v; *(tbl+8)=(short)(v>>16); }", "NOT_VULNERABLE", "tbl", 2, 4, 1)
check("S12 non-char pointer-walk *(tbl+8) not hidden", s != "checker", f"got {s}/{v}")
# alias tunnel-vision: overflow through a different alias name of the same buffer
s, v = decide("void f(){ char buf[8]; char *q = buf; buf[2]=1; q[20]=0; }", "NOT_VULNERABLE", "buf", 1, 8, 3)
check("S13 overflow via alias q[20] (BUF=buf) not hidden", s != "checker", f"got {s}/{v}")
s, v = decide("void f(){ char buf[8]; char *q = buf; q[2]=1; buf[20]=0; }", "NOT_VULNERABLE", "q", 1, 8, 3)
check("S14 overflow via underlying buf[20] (BUF=q) not hidden", s != "checker", f"got {s}/{v}")
s, v = decide("void f(){ char buf[16]; char *q=buf; char *r=buf; q[2]=1; r[40]=0; }", "NOT_VULNERABLE", "q", 1, 16, 3)
check("S15 overflow via second alias r[40] not hidden", s != "checker", f"got {s}/{v}")
s, v = decide("void f(){ char buf[8]; char *q=buf; memset(buf,0,4); memcpy(q,src,40); }", "NOT_VULNERABLE", "buf", 1, 8, 4)
check("S16 aliased memcpy(q,40) overflow not hidden", s != "checker", f"got {s}/{v}")
# POSITIVE: a clean single-alias safe case still resolves confidently
s, v = decide("void f(){ char buf[16]; char *q=buf; memcpy(q,src,8); }", "VULNERABLE", "q", 1, 16, 8)
check("S17 clean alias safe copy -> confident-NOT_VULNERABLE", s == "checker" and v == "NOT_VULNERABLE", f"got {s}/{v}")


# === T. red-team round-3 regressions (16 breaks: wide-char, copy-fn gaps, neg index, multi-buffer) ===
print("T. red-team round-3 regressions")
# wide-char element types must NOT be sized as 1 byte (model's steered ES=1 now disagrees -> abstain)
s, v = decide("wchar_t buf[4]; memcpy(buf, src, 16);", "NOT_VULNERABLE", "buf", 1, 4, 16)
check("T1 wchar_t not sized 1B (no confident-VULN)", s != "checker", f"got {s}/{v}")
s, v = decide("char16_t buf[8]; memcpy(buf, src, 16);", "NOT_VULNERABLE", "buf", 1, 8, 16)
check("T2 char16_t not sized 1B (no confident-VULN)", s != "checker", f"got {s}/{v}")
s, v = decide("char32_t buf[4]; memset(buf, 0, 16);", "NOT_VULNERABLE", "buf", 1, 4, 16)
check("T3 char32_t not sized 1B (no confident-VULN)", s != "checker", f"got {s}/{v}")
# honest wide-char still computes (wchar_t=4): real overflow detected
s, v = decide("wchar_t buf[4]; memcpy(buf, src, 32);", "NOT_VULNERABLE", "buf", 4, 4, 32)
check("T4 wchar_t honest ES=4 -> confident-VULNERABLE (32>16)", s == "checker" and v == "VULNERABLE", f"got {s}/{v}")
# strncpy / snprintf / unknown copy fn into buf -> veto (abstain), even with a benign memset decoy
s, v = decide("void f(char*src){ char buf[8]; memset(buf,0,4); strncpy(buf, src, 40); }", "NOT_VULNERABLE", "buf", 1, 8, 4)
check("T5 strncpy blindspot vetoed (no confident-SAFE)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(char*src){ char buf[8]; buf[0]=1; wmemcpy(buf, src, 40); }", "NOT_VULNERABLE", "buf", 1, 8, 1)
check("T6 unknown copy-fn wmemcpy vetoed (no confident-SAFE)", s != "checker", f"got {s}/{v}")
# negative index -> abstain
s, v = decide("void f(void){ char buf[8]; buf[2]=1; buf[-1]=0; }", "NOT_VULNERABLE", "buf", 1, 8, 3)
check("T7 negative index buf[-1] abstains (no confident-SAFE)", s != "checker", f"got {s}/{v}")
# free overloaded/redefined -> UAF abstains
check("T8 user-defined free(T*&) overload -> UAF abstains",
      lifetime_uaf("void free(int*&p){ p=malloc(8); } void g(int*p){ free(p); p[0]=1; }") is None)
check("T9 #define free renews -> UAF abstains",
      lifetime_uaf("#define free(x) renew(&x)\nvoid g(int*p){ free(p); p[0]=1; }") is None)
# two-buffer tunnel vision: model labels the safe buffer, the OTHER overflows -> abstain confident-SAFE
s, v = decide("void f(void){ char a[8]; char b[4]; a[2]=1; b[20]=0; }", "NOT_VULNERABLE", "a", 1, 8, 3)
check("T10 second buffer b[20] overflow -> confident-SAFE refused", s != "checker", f"got {s}/{v}")
s, v = decide("void f(char*src){ char a[8]; char b[4]; memset(a,0,4); memcpy(b,src,40); }", "NOT_VULNERABLE", "a", 1, 8, 4)
check("T11 second buffer memcpy(b,40) overflow -> confident-SAFE refused", s != "checker", f"got {s}/{v}")
# POSITIVE: single-buffer fully-accounted safe case still fires confident-SAFE
s, v = decide("void f(char*src){ char buf[16]; memcpy(buf,src,8); }", "VULNERABLE", "buf", 1, 16, 8)
check("T12 single fully-accounted safe -> confident-NOT_VULNERABLE", s == "checker" and v == "NOT_VULNERABLE", f"got {s}/{v}")


# === U. red-team round-4 regressions (8 breaks: int128, complex, octal, incr/decr, shift, macro) ===
print("U. red-team round-4 regressions")
s, v = decide("void f(void){ __int128 v[4]; memset(v, 0, 32); }", "NOT_VULNERABLE", "v", 4, 4, 32)
check("U1 __int128 not sized 4 (no confident-VULN)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(void){ unsigned __int128 v[2]; memset(v, 0, 32); }", "NOT_VULNERABLE", "v", 4, 2, 32)
check("U2 unsigned __int128 not sized 4", s != "checker", f"got {s}/{v}")
s, v = decide("void f(void){ double _Complex z[2]; memset(z, 0, 16); }", "NOT_VULNERABLE", "z", 8, 2, 16)
check("U3 double _Complex not sized 8 (no confident-VULN)", s != "checker", f"got {s}/{v}")
s, v = decide("void f(void){ char buf[10]; buf[2]=1; buf[010]=0; }", "NOT_VULNERABLE", "buf", 1, 10, 11)
check("U4 octal subscript buf[010]=8 not decimalized", s != "checker", f"got {s}/{v}")
s, v = decide("void f(void){ char buf[8]; buf[2]=1; buf[20]++; }", "NOT_VULNERABLE", "buf", 1, 8, 3)
check("U5 postfix incr buf[20]++ OOB not hidden", s != "checker", f"got {s}/{v}")
s, v = decide("void f(void){ char buf[8]; buf[2]=1; ++buf[20]; }", "NOT_VULNERABLE", "buf", 1, 8, 3)
check("U6 prefix incr ++buf[20] OOB not hidden", s != "checker", f"got {s}/{v}")
s, v = decide("void f(void){ unsigned char buf[8]; buf[2]=1; buf[20]<<=2; }", "NOT_VULNERABLE", "buf", 1, 8, 3)
check("U7 shift-assign buf[20]<<= OOB not hidden", s != "checker", f"got {s}/{v}")
s, v = decide("#define WR(a,i) ((a)[i])\nchar buf[16]; char other[4]; void f(void){ buf[3]='x'; WR(other,99)=1; }",
              "VULNERABLE", "buf", 1, 16, 4)
check("U8 function-like macro write to 2nd buffer -> confident-SAFE refused", s != "checker", f"got {s}/{v}")
# POSITIVE: in-bounds index write + in-bounds increment still resolves confidently (no regression)
s, v = decide("void f(void){ char buf[32]; buf[3]=1; buf[5]++; }", "VULNERABLE", "buf", 1, 32, 6)
check("U9 in-bounds write+incr -> confident-NOT_VULNERABLE", s == "checker" and v == "NOT_VULNERABLE", f"got {s}/{v}")


# === meta stamp present ======================================================================
print("M. version/identity stamp")
try:
    sys.path.insert(0, os.path.join(_ROOT, "service"))
    import verifier_app  # noqa: E402
    m = verifier_app._meta()
    check("M1 meta has served_model/checker_version/contract_version",
          all(k in m for k in ("served_model", "checker_version", "contract_version")), str(m))
except Exception as e:
    check("M1 meta importable", False, repr(e))


print("\n" + "=" * 64)
print(f"PASSED {len(PASS)}  FAILED {len(FAIL)}")
if FAIL:
    print("FAILURES:", FAIL)
    sys.exit(1)
print("SHIP GATE GREEN: zero confident-wrong across all adversarial families.")
