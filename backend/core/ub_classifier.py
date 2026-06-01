"""
Deliverable 3 — UB pattern classifier.

Turns IR structural diffs (and corroborating source patterns) into UBBomb
findings, each mapped to a UB category, CWE, the responsible LLVM pass, and a
source line.

Line attribution strategy (Deliverable 4 "trace back to source"):
  1. PRIMARY: read clang's `-g` !DILocation metadata for the relevant O0
     instruction (genuine IR -> source line).
  2. FALLBACK: a source-pattern regex pass that also catches categories with no
     reliable IR signal (shift overflow) and supplies a line when DILocation is
     unavailable.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from core.ir_analyzer import IRDiff, build_diloc_map, function_ir_snippet, normalize_ir, _DBG_REF
from models.schemas import UBBomb


# ── category registry ─────────────────────────────────────────────────────────

CATEGORIES: Dict[str, dict] = {
    "signed_integer_overflow": {
        "label": "Signed Integer Overflow",
        "icon": "+/-",
        "cwe": "CWE-190",
        "cwe_url": "https://cwe.mitre.org/data/definitions/190.html",
        "pass": "InstCombine + SimplifyCFG",
        "reasoning": (
            "The C/C++ standard makes signed overflow undefined, so LLVM may "
            "assume `x + 1 > x` is always true. InstCombine folds the comparison "
            "to a constant and SimplifyCFG deletes the now-dead guard."
        ),
        "o0": "Signed arithmetic wraps (two's-complement) so the guard can be false at INT_MAX.",
        "opt": "Comparison folded to a constant; the overflow guard is removed as dead code.",
        "suggest": "Use unsigned math, __builtin_add_overflow(), or compile with -fwrapv.",
    },
    "null_pointer_dereference": {
        "label": "Null Pointer Dereference Assumption",
        "icon": "null",
        "cwe": "CWE-476",
        "cwe_url": "https://cwe.mitre.org/data/definitions/476.html",
        "pass": "GVN + SimplifyCFG",
        "reasoning": (
            "A dereference implies the pointer is non-null (else it would be UB). "
            "GVN propagates that fact, so a later `== NULL` check is proven false "
            "and SimplifyCFG removes the guarding branch."
        ),
        "o0": "The null check runs and can return early / protect the path.",
        "opt": "Optimizer infers non-null from the earlier dereference and deletes the null check.",
        "suggest": "Move the null check BEFORE any dereference; validate inputs at entry.",
    },
    "strict_aliasing_violation": {
        "label": "Strict Aliasing Violation",
        "icon": "pun",
        "cwe": "CWE-843",
        "cwe_url": "https://cwe.mitre.org/data/definitions/843.html",
        "pass": "Type-Based Alias Analysis (TBAA)",
        "reasoning": (
            "Accessing a value through an incompatible pointer type violates "
            "strict aliasing. TBAA assumes such pointers never alias, so at -O2 "
            "loads/stores may be reordered or cached, yielding stale values."
        ),
        "o0": "Bytes are reinterpreted in program order; the value read is current.",
        "opt": "TBAA treats the accesses as non-aliasing and may reorder/cache the load.",
        "suggest": "Type-pun via memcpy() or a union, or mark types __attribute__((may_alias)).",
    },
    "uninitialized_variable": {
        "label": "Uninitialized Variable Use",
        "icon": "?",
        "cwe": "CWE-457",
        "cwe_url": "https://cwe.mitre.org/data/definitions/457.html",
        "pass": "Mem2Reg + CorrelatedValuePropagation",
        "reasoning": (
            "An uninitialized read is `undef`/`poison` in optimized IR. The "
            "optimizer may propagate it through comparisons to fold branches, "
            "producing deterministic-but-wrong behavior."
        ),
        "o0": "Reads leftover stack contents (often, but not reliably, zero).",
        "opt": "Value becomes undef/poison; comparisons on it may be folded, deleting branches.",
        "suggest": "Initialize every variable at declaration; build with -Wuninitialized.",
    },
    "shift_overflow": {
        "label": "Shift Amount Overflow",
        "icon": "<<",
        "cwe": "CWE-190",
        "cwe_url": "https://cwe.mitre.org/data/definitions/190.html",
        "pass": "InstCombine (poison propagation)",
        "reasoning": (
            "Shifting by >= the bit width (or a negative amount) is undefined. "
            "The result is poison, which the optimizer may propagate to remove "
            "dependent safety checks. Detected from the source pattern, since a "
            "constant shift folds away and a variable shift emits a plain `shl`."
        ),
        "o0": "x86 masks the shift amount, so it appears to produce a value.",
        "opt": "Result is poison; guards depending on it may be eliminated.",
        "suggest": "Bound the shift amount (< bit width); cast to a wider type before shifting.",
    },
}

_SEVERITY = [("critical", 0.85), ("high", 0.65), ("medium", 0.40), ("low", 0.0)]


def _severity(conf: float) -> str:
    for name, thresh in _SEVERITY:
        if conf >= thresh:
            return name
    return "low"


def _snippet(lines: List[str], center0: int, ctx: int = 3) -> str:
    lo = max(0, center0 - ctx)
    hi = min(len(lines), center0 + ctx + 1)
    out = []
    for i in range(lo, hi):
        mark = ">>" if i == center0 else "  "
        out.append(f"{mark} {i + 1:4d} | {lines[i]}")
    return "\n".join(out)


def _make_bomb(idx: int, line: int, cat: str, conf: float, *, func="", detected_by="ir",
               description="", ir_evidence="", o0_snip="", opt_snip="", source_snip="",
               end_line=0) -> UBBomb:
    info = CATEGORIES[cat]
    return UBBomb(
        id=idx, line=line, end_line=end_line or line, func_name=func,
        category=cat, category_label=info["label"], category_icon=info["icon"],
        cwe=info["cwe"], cwe_url=info["cwe_url"],
        severity=_severity(conf), confidence=round(conf, 3), detected_by=detected_by,
        description=description, o0_behavior=info["o0"], opt_behavior=info["opt"],
        suggestion=info["suggest"], compiler_reasoning=info["reasoning"],
        ir_evidence=ir_evidence, o0_ir_snippet=o0_snip, opt_ir_snippet=opt_snip,
        source_snippet=source_snip,
    )


# ── DILocation line lookup (IR -> source) ─────────────────────────────────────

def _func_body(ir: str, func_name: str) -> str:
    m = re.search(rf'define\b[^@\n]*@{re.escape(func_name)}\s*\([^{{]*\{{\n(.*?)\n\}}', ir, re.DOTALL)
    return m.group(1) if m else ""


def _diloc_line(ir: str, diloc: Dict[int, int], func_name: str, instr_pat: re.Pattern) -> int:
    """Source line of the first instruction matching `instr_pat` inside func_name."""
    body = _func_body(ir, func_name)
    for raw in body.splitlines():
        if instr_pat.search(raw):
            ref = _DBG_REF.search(raw)
            if ref:
                ln = diloc.get(int(ref.group(1)))
                if ln:
                    return ln
    return 0


_ICMP_ANY = re.compile(r'=\s*icmp\b')
_ICMP_NULL_LINE = re.compile(r'icmp\s+\w+\s+[^,\n]+,\s*null\b')


# ── IR-driven detection ───────────────────────────────────────────────────────

def detect_from_ir(diffs: List[IRDiff], source: str, o0_ir: str, opt_ir: str,
                   start_idx: int = 0) -> List[UBBomb]:
    bombs: List[UBBomb] = []
    o0_ir, opt_ir = normalize_ir(o0_ir), normalize_ir(opt_ir)
    diloc = build_diloc_map(o0_ir)
    src_lines = source.splitlines()
    idx = start_idx

    for d in diffs:
        o0_snip = function_ir_snippet(o0_ir, d.func_name)
        opt_snip = function_ir_snippet(opt_ir, d.func_name)

        # 1. Signed overflow — comparison folded to a constant.
        #    Gated on the function actually doing signed arithmetic (add/sub/mul
        #    nsw); otherwise a fold is benign constant propagation (e.g. an
        #    inlined call in main), or a different UB (see uninitialized).
        if d.comparison_folded and d.has_nsw_arith_o0:
            line = _diloc_line(o0_ir, diloc, d.func_name, _ICMP_ANY)
            conf = 0.93 if d.constant_ret_opt else 0.8
            bombs.append(_make_bomb(
                idx, line, "signed_integer_overflow", conf, func=d.func_name,
                description=(
                    f"'{d.func_name}': a comparison present at -O0 "
                    f"({d.comparisons_o0} icmp) folds to a constant return "
                    f"({', '.join(sorted(set(d.constant_ret_opt))) or 'const'}) when optimized."
                ),
                ir_evidence=(
                    f"O0: {d.comparisons_o0} icmp / {d.cond_branches_o0} cond-branch\n"
                    f"opt: {d.comparisons_opt} icmp / {d.cond_branches_opt} cond-branch; "
                    f"constant return(s): {', '.join(d.constant_ret_opt) or '-'}"
                ),
                o0_snip=o0_snip, opt_snip=opt_snip,
                source_snip=_snippet(src_lines, line - 1) if line else "",
            ))
            idx += 1

        # 2. Null deref — null check eliminated.
        if d.null_checks_eliminated > 0:
            line = _diloc_line(o0_ir, diloc, d.func_name, _ICMP_NULL_LINE)
            conf = min(0.96, 0.82 + 0.05 * d.null_checks_eliminated)
            bombs.append(_make_bomb(
                idx, line, "null_pointer_dereference", conf, func=d.func_name,
                description=(
                    f"'{d.func_name}': {d.null_checks_eliminated} null check(s) present at -O0 "
                    f"are eliminated when optimized — the optimizer inferred the pointer is "
                    f"non-null from an earlier dereference."
                ),
                ir_evidence=(
                    f"null icmp  O0={d.null_checks_o0}  opt={d.null_checks_opt}\n"
                    f"blocks     O0={d.o0_block_count}  opt={d.opt_block_count} "
                    f"(eliminated: {', '.join(d.eliminated_blocks) or '-'})"
                ),
                o0_snip=o0_snip, opt_snip=opt_snip,
                source_snip=_snippet(src_lines, line - 1) if line else "",
            ))
            idx += 1

    return bombs


# ── source-pattern detection (line numbers + IR-less categories) ──────────────

def _enclosing_func(lines: List[str], center0: int) -> str:
    pat = re.compile(r'^\s*[A-Za-z_][\w\s\*]*\s+([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{?\s*$')
    for i in range(center0, max(-1, center0 - 60), -1):
        m = pat.match(lines[i])
        if m and m.group(1) not in ("if", "for", "while", "switch", "return"):
            return m.group(1)
    return ""


# (regex, category, confidence, description template)
_SOURCE_PATTERNS = [
    (re.compile(r'\b(\w+)\s*\+\s*\d+\s*[<>]=?\s*\1\b'),
     "signed_integer_overflow", 0.95,
     "overflow guard '{m}' is folded to a constant at -O2 (signed overflow assumed impossible)"),
    (re.compile(r'\bINT_MAX\s*[+\-]|\bINT_MIN\s*[+\-]'),
     "signed_integer_overflow", 0.9,
     "arithmetic on INT_MAX/INT_MIN '{m}' is signed overflow (UB)"),
    (re.compile(r'\*\s*\(\s*(?:unsigned\s+)?(?:long|int|short|float|double|u?int\d+_t)\s*\*\s*\)\s*&'),
     "strict_aliasing_violation", 0.9,
     "type-pun '{m}' reads storage through an incompatible pointer type (strict aliasing)"),
]

# Shift patterns are handled separately so a variable shift amount (the common
# real-world case, e.g. FFmpeg parsers) is flagged, not just constant shifts.
_SHIFT_CONST = re.compile(r'\w+\s*<<\s*(\d+)')
_SHIFT_VAR = re.compile(r'\w+\s*<<\s*([A-Za-z_]\w*)')
# right operands that are obviously safe small constants / bounded names
_SHIFT_SAFE_NAMES = {"i", "j", "k", "n", "bit", "b"}


def detect_from_source(source: str, start_idx: int = 0) -> List[UBBomb]:
    bombs: List[UBBomb] = []
    lines = source.splitlines()
    idx = start_idx
    deref: Dict[str, int] = {}     # ptr -> 1-based line of first deref

    for n, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue

        matched = False
        for pat, cat, conf, tmpl in _SOURCE_PATTERNS:
            m = pat.search(raw)
            if m:
                bombs.append(_make_bomb(
                    idx, n, cat, conf, func=_enclosing_func(lines, n - 1), detected_by="source",
                    description=f"Line {n}: " + tmpl.format(m=m.group(0).strip()[:60]),
                    source_snip=_snippet(lines, n - 1),
                ))
                idx += 1
                matched = True
                break

        # shift overflow: constant >= 32 (definite UB on 32-bit) or a non-trivial
        # variable shift amount (potential UB if the amount reaches the width).
        if not matched:
            mc = _SHIFT_CONST.search(raw)
            mv = _SHIFT_VAR.search(raw)
            if mc and int(mc.group(1)) >= 32:
                conf, detail = 0.9, f"shift by constant {mc.group(1)} (>= 32) is UB on a 32-bit value"
                hit = mc
            elif mv and mv.group(1) not in _SHIFT_SAFE_NAMES:
                conf, detail = 0.6, (f"shift by variable '{mv.group(1)}' is UB if it reaches the "
                                     f"type width; bound it before shifting")
                hit = mv
            else:
                hit = None
            if hit is not None:
                bombs.append(_make_bomb(
                    idx, n, "shift_overflow", conf, func=_enclosing_func(lines, n - 1),
                    detected_by="source",
                    description=f"Line {n}: {detail}", source_snip=_snippet(lines, n - 1),
                ))
                idx += 1

        # track pointer dereferences for "null check after deref"
        for dm in re.finditer(r'\b(\w+)\s*->\s*\w+|\*\s*(\w+)\b', raw):
            p = dm.group(1) or dm.group(2)
            if p and p not in ("void", "NULL", "nullptr") and p not in deref:
                deref[p] = n
        for nm in re.finditer(r'\b(\w+)\s*==\s*(?:NULL|nullptr|0)\b|!\s*(\w+)\b', raw):
            p = nm.group(1) or nm.group(2)
            if p and p in deref and deref[p] < n:
                dl = deref.pop(p)
                bombs.append(_make_bomb(
                    idx, dl, "null_pointer_dereference", 0.9,
                    func=_enclosing_func(lines, dl - 1), detected_by="source", end_line=n,
                    description=(f"Lines {dl}-{n}: '{p}' is dereferenced at line {dl} before the "
                                f"null check at line {n}; the optimizer removes the check."),
                    source_snip=_snippet(lines, dl - 1),
                ))
                idx += 1

    bombs.extend(_detect_uninitialized(lines, idx))
    return bombs


# A scalar declared without an initializer, used while it may still be
# unassigned. We track whether each assignment is CONDITIONAL — including the
# brace-less `if (...) x = 1;` form — via a one-shot guard flag, so a variable
# only assigned inside a conditional is still flagged when later returned.
_DECL = re.compile(r'^\s*(?:unsigned\s+|signed\s+)?'
                   r'(?:int|char|short|long|float|double|size_t|ssize_t|_Bool|bool)\s+'
                   r'([A-Za-z_]\w*)\s*;')
_CTRL = re.compile(r'^\s*(?:if|else\s+if|else|for|while|switch|case\b)')


def _detect_uninitialized(lines: List[str], start_idx: int) -> List[UBBomb]:
    out: List[UBBomb] = []
    idx = start_idx
    brace = 0
    pending_guard = False                 # next statement is conditionally executed
    # var -> {decl_line, decl_brace, cond_only}
    declared: Dict[str, dict] = {}

    for n, raw in enumerate(lines, 1):
        stripped = raw.strip()
        dm = _DECL.match(raw)
        if dm and not stripped.startswith(("//", "*")):
            declared[dm.group(1)] = {"line": n, "brace": brace, "cond_only": True,
                                     "assigned": False}
        else:
            for var, st in list(declared.items()):
                if re.search(rf'\b{re.escape(var)}\s*=[^=]', raw):
                    st["assigned"] = True
                    if not pending_guard and brace <= st["brace"]:
                        st["cond_only"] = False          # unconditional init — safe
                        declared.pop(var, None)
                elif re.search(rf'\breturn\s+{re.escape(var)}\b'
                               rf'|\b{re.escape(var)}\s*[<>)]'
                               rf'|[-+*/]\s*{re.escape(var)}\b', raw):
                    if st["cond_only"]:
                        out.append(_make_bomb(
                            idx, st["line"], "uninitialized_variable", 0.85,
                            func=_enclosing_func(lines, st["line"] - 1),
                            detected_by="source", end_line=n,
                            description=(f"Line {st['line']}: '{var}' is declared without an "
                                         f"initializer and is only assigned on a conditional path; "
                                         f"at line {n} it may be read uninitialized."),
                            source_snip=_snippet(lines, st["line"] - 1),
                        ))
                        idx += 1
                    declared.pop(var, None)

        # update guard + brace AFTER processing the statement on this line
        if _CTRL.match(raw) and "{" not in raw:
            pending_guard = True
        elif stripped and not stripped.startswith(("//", "*", "/*")):
            pending_guard = False
        brace += raw.count("{") - raw.count("}")
        if brace <= 0:
            brace = 0
            declared.clear()
    return out


# ── merge ─────────────────────────────────────────────────────────────────────

def classify(diffs: List[IRDiff], source: str, o0_ir: str, opt_ir: str) -> List[UBBomb]:
    ir_bombs = detect_from_ir(diffs, source, o0_ir, opt_ir, 0)
    src_bombs = detect_from_source(source, len(ir_bombs))

    merged: List[UBBomb] = []
    seen = set()

    def key(b: UBBomb):
        return (b.line, b.category)

    # IR findings first (higher trust); borrow a line from a same-category source
    # finding if DILocation gave us nothing.
    for b in ir_bombs:
        if b.line == 0:
            for s in src_bombs:
                if s.category == b.category and s.line:
                    b.line, b.source_snippet = s.line, s.source_snippet
                    b.detected_by = "ir+source"
                    break
        if key(b) not in seen:
            seen.add(key(b))
            merged.append(b)

    for s in src_bombs:
        # if an IR finding already covers this category+line, mark corroboration
        dup = next((b for b in merged if b.category == s.category and b.line == s.line), None)
        if dup:
            if dup.detected_by == "ir":
                dup.detected_by = "ir+source"
            continue
        if key(s) not in seen:
            seen.add(key(s))
            merged.append(s)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    merged.sort(key=lambda b: (b.line or 9999, sev_rank.get(b.severity, 9)))
    for i, b in enumerate(merged, 1):
        b.id = i
    return merged
