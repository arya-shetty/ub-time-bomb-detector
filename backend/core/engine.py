"""
Pipeline orchestrator: source -> differential IR -> diff -> classify -> response.

Shared by the FastAPI router and the headless CLI so both prove deliverables
1-4 through exactly the same code path.
"""
from __future__ import annotations

from collections import Counter
from typing import List, Optional

from core.cfg_analyzer import cfg_for_function
from core.compiler import compile_differential
from core.ir_analyzer import IRDiff, diff_all_functions, unified_ir_diff
from core.ub_classifier import classify
from models.schemas import (AnalyzeResponse, FunctionChange, IRColumn, UBBomb)

# The optimized level we diff O0 against for classification.
_PRIMARY_OPT = "O2"


def _function_changes(diffs: List[IRDiff]) -> List[FunctionChange]:
    out: List[FunctionChange] = []
    for d in diffs:
        changed = (
            d.opt_block_count != d.o0_block_count
            or d.comparison_folded
            or d.null_checks_eliminated > 0
            or d.poison_appeared
        )
        if not changed:
            continue
        out.append(FunctionChange(
            func_name=d.func_name,
            o0_blocks=d.o0_block_count,
            opt_blocks=d.opt_block_count,
            blocks_eliminated=len(d.eliminated_blocks),
            comparisons_o0=d.comparisons_o0,
            comparisons_opt=d.comparisons_opt,
            null_checks_eliminated=d.null_checks_eliminated,
            comparison_folded=d.comparison_folded,
            poison_appeared=d.poison_appeared,
        ))
    return out


async def analyze_source(source: str, language: str = "c", filename: str = "source.c",
                         include_o3: bool = True) -> AnalyzeResponse:
    levels = ["O0", "O2", "O3"] if include_o3 else ["O0", "O2"]
    comp = await compile_differential(source, language, filename, levels)

    columns = [IRColumn(opt_level=lvl, ir=comp.get_ir(lvl),
                        ok=comp.results[lvl].ok, error=comp.results[lvl].error)
               for lvl in levels]

    if not comp.has_clang:
        return AnalyzeResponse(
            ok=False, has_clang=False, clang_version=comp.clang_version,
            language=language, filename=filename, error=comp.global_error,
            ir_columns=columns,
        )

    o0_ir = comp.get_ir("O0")
    opt_ir = comp.get_ir(_PRIMARY_OPT) or comp.get_ir("O3")

    bombs: List[UBBomb] = []
    diffs: List[IRDiff] = []
    if o0_ir and opt_ir:
        diffs = diff_all_functions(o0_ir, opt_ir)
        bombs = classify(diffs, source, o0_ir, opt_ir)

    cfg = cfg_for_function(o0_ir, opt_ir) if (o0_ir and opt_ir) else None
    cat_counts = Counter(b.category for b in bombs)
    sev_counts = Counter(b.severity for b in bombs)

    return AnalyzeResponse(
        ok=comp.ok,
        has_clang=True,
        clang_version=comp.clang_version,
        language=language,
        filename=filename,
        error=comp.global_error,
        bombs=bombs,
        function_changes=_function_changes(diffs),
        ir_columns=columns,
        unified_diff=unified_ir_diff(o0_ir, opt_ir, _PRIMARY_OPT) if (o0_ir and opt_ir) else "",
        cfg=cfg,
        summary={
            "bomb_count": len(bombs),
            "by_category": dict(cat_counts),
            "by_severity": dict(sev_counts),
            "functions_changed": len(_function_changes(diffs)),
        },
    )
