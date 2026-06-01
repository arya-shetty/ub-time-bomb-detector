"""
Deliverable 2 — Behavioral-change detector.

Parses LLVM IR text (CRLF-safe) into functions and basic blocks, builds a
DILocation map (IR debug metadata -> source line), and computes a structural
diff between two optimization levels that captures *optimizer-driven* behavioral
changes.

Important correctness notes (from review):
  * We do NOT treat "nsw added at O2" as a signal: clang's C frontend already
    emits `nsw` at -O0, so that diff is empty by construction. The real
    signed-overflow tell is a comparison *folding to a constant* (the `icmp`
    disappears and a constant `ret` appears).
  * `undef`/`poison` appear at -O2/-O3 (after mem2reg/SROA), not at -O0, so we
    record them as APPEARING at the optimized level.
  * Block-count drops happen for benign reasons too; the classifier treats them
    as weak corroboration only, never as a standalone "signed overflow".
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


# ── data model ────────────────────────────────────────────────────────────────

@dataclass
class BasicBlock:
    name: str
    instructions: List[str] = field(default_factory=list)
    terminator: str = ""
    successors: List[str] = field(default_factory=list)


@dataclass
class IRFunction:
    name: str
    signature: str
    return_type: str
    blocks: Dict[str, BasicBlock] = field(default_factory=dict)
    raw: str = ""

    @property
    def block_count(self) -> int:
        return len(self.blocks)

    @property
    def instruction_count(self) -> int:
        return sum(len(b.instructions) for b in self.blocks.values())


# ── regexes (all matching applied to LF-normalized text) ──────────────────────

_FUNC_PATTERN = re.compile(
    r'define\s+[^@\n]*?@([\w.$]+)\s*\(([^)]*)\)[^{]*\{\n(.*?)\n\}',
    re.DOTALL,
)
_RET_TYPE = re.compile(r'define\s+(?:[a-z]+\s+)*?(\S+)\s+@')
_BLOCK_LABEL = re.compile(r'^([\w.$]+):')              # e.g. "if.then:" or "12:"
_BR_COND = re.compile(r'\bbr\s+i1\s+%[\w.]+,\s*label\s+%([\w.]+),\s*label\s+%([\w.]+)')
_BR_UNCOND = re.compile(r'\bbr\s+label\s+%([\w.]+)')
_DILOC = re.compile(r'!(\d+)\s*=\s*!DILocation\(line:\s*(\d+)')   # !N = !DILocation(line: L, ...)
_DBG_REF = re.compile(r'!dbg\s+!(\d+)')


def normalize_ir(ir_text: str) -> str:
    """Normalize CRLF/CR to LF so all line-based regexes are platform-safe."""
    return ir_text.replace("\r\n", "\n").replace("\r", "\n")


def parse_ir_functions(ir_text: str) -> Dict[str, IRFunction]:
    """Extract all defined functions from LLVM IR."""
    ir_text = normalize_ir(ir_text)
    functions: Dict[str, IRFunction] = {}
    for m in _FUNC_PATTERN.finditer(ir_text):
        name = m.group(1)
        body = m.group(3)
        rt = _RET_TYPE.search(m.group(0))
        func = IRFunction(
            name=name,
            signature=m.group(0).split("{")[0].strip(),
            return_type=rt.group(1) if rt else "?",
            raw=body,
        )
        _parse_blocks(func, body)
        functions[name] = func
    return functions


def _parse_blocks(func: IRFunction, body: str) -> None:
    current = BasicBlock(name="entry")
    func.blocks["entry"] = current
    for raw in body.splitlines():            # CRLF-safe
        line = raw.strip()
        if not line:
            continue
        m = _BLOCK_LABEL.match(line)
        if m and line.endswith(":"):
            current = BasicBlock(name=m.group(1))
            func.blocks[m.group(1)] = current
            continue
        current.instructions.append(line)
        if line.startswith(("ret ", "br ", "switch ", "unreachable")):
            current.terminator = line

    for block in func.blocks.values():
        t = block.terminator
        if not t:
            continue
        mc = _BR_COND.search(t)
        if mc:
            block.successors = [mc.group(1), mc.group(2)]
        else:
            mu = _BR_UNCOND.search(t)
            if mu:
                block.successors = [mu.group(1)]


def build_diloc_map(ir_text: str) -> Dict[int, int]:
    """Map metadata-id -> source line for every !DILocation in the module."""
    return {int(mid): int(line) for mid, line in _DILOC.findall(normalize_ir(ir_text))}


# ── structural diff ───────────────────────────────────────────────────────────

@dataclass
class IRDiff:
    func_name: str
    o0_block_count: int = 0
    opt_block_count: int = 0
    o0_instr_count: int = 0
    opt_instr_count: int = 0
    eliminated_blocks: List[str] = field(default_factory=list)

    # Signed overflow: a comparison folding to a constant return.
    comparisons_o0: int = 0
    comparisons_opt: int = 0
    cond_branches_o0: int = 0
    cond_branches_opt: int = 0
    constant_ret_opt: List[str] = field(default_factory=list)
    comparison_folded: bool = False        # icmp dropped AND constant ret appeared
    has_nsw_arith_o0: bool = False         # function does signed arithmetic (add/sub/mul nsw)

    # Null deref: a null icmp present at O0 that disappears when optimized.
    null_checks_o0: int = 0
    null_checks_opt: int = 0
    null_checks_eliminated: int = 0

    # Uninitialized: undef/poison APPEARING at the optimized level.
    poison_appeared: bool = False

    # Strict aliasing: weak corroboration only.
    load_types_o0: Set[str] = field(default_factory=set)
    load_types_opt: Set[str] = field(default_factory=set)
    load_types_changed: bool = False

    o0_snippet: str = ""
    opt_snippet: str = ""


_ICMP = re.compile(r'=\s*icmp\b')
_ICMP_NULL = re.compile(r'icmp\s+\w+\s+[^,\n]+,\s*null\b')   # opaque-pointer safe
_BR_I1 = re.compile(r'\bbr\s+i1\b')
_CONST_RET = re.compile(r'\bret\s+i\d+\s+(true|false|-?\d+)\b')
_LOAD_TYPE = re.compile(r'=\s*load\s+([^,]+),')
_NSW_ARITH = re.compile(r'\b(?:add|sub|mul|shl)\s+nsw\b')


def _count(pat: re.Pattern, text: str) -> int:
    return len(pat.findall(text))


def compare_functions(name: str, f0: IRFunction, fopt: IRFunction) -> IRDiff:
    r0, ro = f0.raw, fopt.raw
    d = IRDiff(
        func_name=name,
        o0_block_count=f0.block_count,
        opt_block_count=fopt.block_count,
        o0_instr_count=f0.instruction_count,
        opt_instr_count=fopt.instruction_count,
    )
    d.eliminated_blocks = sorted(set(f0.blocks) - set(fopt.blocks))

    d.comparisons_o0 = _count(_ICMP, r0)
    d.comparisons_opt = _count(_ICMP, ro)
    d.cond_branches_o0 = _count(_BR_I1, r0)
    d.cond_branches_opt = _count(_BR_I1, ro)
    d.constant_ret_opt = _CONST_RET.findall(ro)
    d.has_nsw_arith_o0 = bool(_NSW_ARITH.search(r0))
    # Folded comparison: O0 had comparisons/branches, optimized has fewer and a
    # constant return appeared. This is robust regardless of nsw.
    d.comparison_folded = bool(
        d.comparisons_o0 > 0
        and d.comparisons_opt < d.comparisons_o0
        and d.constant_ret_opt
    )

    d.null_checks_o0 = _count(_ICMP_NULL, r0)
    d.null_checks_opt = _count(_ICMP_NULL, ro)
    d.null_checks_eliminated = max(0, d.null_checks_o0 - d.null_checks_opt)

    d.poison_appeared = (("poison" in ro or "undef" in ro)
                         and "poison" not in r0 and "undef" not in r0)

    d.load_types_o0 = {t.strip() for t in _LOAD_TYPE.findall(r0)}
    d.load_types_opt = {t.strip() for t in _LOAD_TYPE.findall(ro)}
    d.load_types_changed = (
        len(d.load_types_o0) >= 2 and d.load_types_o0 != d.load_types_opt
    )

    d.o0_snippet = "\n".join(r0.splitlines()[:60])
    d.opt_snippet = "\n".join(ro.splitlines()[:60])
    return d


def diff_all_functions(o0_ir: str, opt_ir: str) -> List[IRDiff]:
    o0_ir, opt_ir = normalize_ir(o0_ir), normalize_ir(opt_ir)
    f0 = parse_ir_functions(o0_ir)
    fo = parse_ir_functions(opt_ir)
    diffs: List[IRDiff] = []
    for name, fn0 in f0.items():
        if name in fo:
            diffs.append(compare_functions(name, fn0, fo[name]))
    return diffs


def unified_ir_diff(o0_ir: str, opt_ir: str, opt_label: str = "O2") -> str:
    a = normalize_ir(o0_ir).splitlines(keepends=True)
    b = normalize_ir(opt_ir).splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, fromfile="IR @ -O0", tofile=f"IR @ -{opt_label}", n=3))


def function_ir_snippet(ir: str, func_name: str, max_lines: int = 60) -> str:
    ir = normalize_ir(ir)
    pat = re.compile(rf'define\b[^@\n]*@{re.escape(func_name)}\s*\([^{{]*\{{\n(.*?)\n\}}', re.DOTALL)
    m = pat.search(ir)
    if not m:
        return ""
    lines = m.group(1).splitlines()
    out = "\n".join(lines[:max_lines])
    return out + ("\n  ; ..." if len(lines) > max_lines else "")
