"""
Unit tests for the detection logic.

These feed hand-written LLVM IR (deliberately with CRLF line endings, to lock in
the Windows-safe parsing) into the analyzer/classifier so the core logic is
tested without invoking clang. A separate live test runs clang if present.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from core.ir_analyzer import diff_all_functions, parse_ir_functions  # noqa: E402
from core.ub_classifier import classify, detect_from_source  # noqa: E402


# ── hand-written IR fixtures (CRLF on purpose) ────────────────────────────────

# `int f(int x){ return x+1 > x; }` — O0 keeps the icmp, O2 folds to a constant.
O0_OVERFLOW = "\r\n".join([
    'define i32 @f(i32 %x) !dbg !4 {',
    'entry:',
    '  %add = add nsw i32 %x, 1, !dbg !7',
    '  %cmp = icmp sgt i32 %add, %x, !dbg !7',
    '  %conv = zext i1 %cmp to i32',
    '  ret i32 %conv, !dbg !7',
    '}',
    '!7 = !DILocation(line: 3, column: 5, scope: !4)',
])
O2_OVERFLOW = "\r\n".join([
    'define i32 @f(i32 %x) !dbg !4 {',
    'entry:',
    '  ret i32 1, !dbg !7',
    '}',
])

# pointer dereferenced, then null-checked — O2 removes the null icmp + block.
O0_NULL = "\r\n".join([
    'define i32 @g(ptr %p) !dbg !4 {',
    'entry:',
    '  %v = load i32, ptr %p, align 4, !dbg !7',
    '  %isnull = icmp eq ptr %p, null, !dbg !7',
    '  br i1 %isnull, label %then, label %else',
    'then:',
    '  ret i32 -1',
    'else:',
    '  ret i32 %v',
    '}',
    '!7 = !DILocation(line: 5, column: 9, scope: !4)',
])
O2_NULL = "\r\n".join([
    'define i32 @g(ptr %p) !dbg !4 {',
    'entry:',
    '  %v = load i32, ptr %p, align 4, !dbg !7',
    '  ret i32 %v',
    '}',
])

# a benign function whose blocks merge but with no UB — must NOT be flagged.
O0_BENIGN = "\r\n".join([
    'define i32 @h(i32 %a) {',
    'entry:',
    '  br label %next',
    'next:',
    '  %r = add i32 %a, %a',
    '  ret i32 %r',
    '}',
])
O2_BENIGN = "\r\n".join([
    'define i32 @h(i32 %a) {',
    'entry:',
    '  %r = add i32 %a, %a',
    '  ret i32 %r',
    '}',
])


def test_crlf_parsing_finds_blocks():
    funcs = parse_ir_functions(O0_NULL)
    assert "g" in funcs
    # entry/then/else must be separate blocks (CRLF must not collapse them).
    assert funcs["g"].block_count >= 3


def test_signed_overflow_folded_comparison():
    diffs = diff_all_functions(O0_OVERFLOW, O2_OVERFLOW)
    bombs = classify(diffs, "int f(int x){ return x + 1 > x; }", O0_OVERFLOW, O2_OVERFLOW)
    cats = {b.category for b in bombs}
    assert "signed_integer_overflow" in cats
    d = diffs[0]
    assert d.comparison_folded and d.has_nsw_arith_o0


def test_null_check_eliminated():
    diffs = diff_all_functions(O0_NULL, O2_NULL)
    assert diffs[0].null_checks_eliminated == 1
    bombs = classify(diffs, "int g(int *p){ int v=*p; if(p==0) return -1; return v; }",
                     O0_NULL, O2_NULL)
    assert any(b.category == "null_pointer_dereference" for b in bombs)
    # DILocation should attach the finding to source line 5.
    nb = next(b for b in bombs if b.category == "null_pointer_dereference")
    assert nb.line == 5


def test_benign_merge_not_flagged_as_overflow():
    diffs = diff_all_functions(O0_BENIGN, O2_BENIGN)
    bombs = classify(diffs, "int h(int a){ return a + a; }", O0_BENIGN, O2_BENIGN)
    assert not any(b.category == "signed_integer_overflow" for b in bombs)


def test_source_uninitialized_conditional_assignment():
    src = "\n".join([
        "int auth(int role, int need) {",
        "    int granted;",
        "    if (role >= need)",
        "        granted = 1;",
        "    return granted;",
        "}",
    ])
    bombs = detect_from_source(src)
    assert any(b.category == "uninitialized_variable" and b.line == 2 for b in bombs)


def test_source_variable_shift():
    src = "unsigned f(unsigned v, unsigned s){ return v << s; }"
    bombs = detect_from_source(src)
    assert any(b.category == "shift_overflow" for b in bombs)


def test_source_does_not_flag_safe_loop_shift():
    src = "unsigned f(unsigned v){ for (int i=0;i<4;i++) v = v << i; return v; }"
    bombs = detect_from_source(src)
    # `<< i` uses a conventional loop counter name; should be treated as safe.
    assert not any(b.category == "shift_overflow" for b in bombs)
