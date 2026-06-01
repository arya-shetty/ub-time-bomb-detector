"""
Deliverable 5 — evaluation harness.

Runs the analyzer over the bundled real-world UB cases and scores detections
against datasets/evaluation/expected_results.json.

A case counts as detected when the expected category is found anywhere in the
file; line_match additionally requires the reported line to be within +/-2 of
the expected line (the bomb may attach to the declaration vs. the use).
"""
from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException

from config import DATASETS_DIR
from core.engine import analyze_source
from models.schemas import EvalCaseResult, EvalReport

router = APIRouter(prefix="/api/v1", tags=["evaluation"])

_LINE_TOLERANCE = 2


def _load_expected() -> list[dict]:
    path = DATASETS_DIR / "evaluation" / "expected_results.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="expected_results.json not found")
    return json.loads(path.read_text(encoding="utf-8"))


@router.post("/evaluate", response_model=EvalReport)
async def evaluate() -> EvalReport:
    expected = _load_expected()
    cases: list[EvalCaseResult] = []
    detected = cat_hits = line_hits = 0

    for spec in expected:
        src_path = DATASETS_DIR / "real_world" / spec["filename"]
        if not src_path.exists():
            continue
        source = src_path.read_text(encoding="utf-8", errors="replace")
        resp = await analyze_source(source, "c", spec["filename"], include_o3=True)

        match = next((b for b in resp.bombs if b.category == spec["expected_category"]), None)
        is_detected = match is not None
        line_match = bool(match and abs(match.line - spec["expected_line"]) <= _LINE_TOLERANCE)

        detected += int(is_detected)
        cat_hits += int(is_detected)
        line_hits += int(line_match)

        cases.append(EvalCaseResult(
            id=spec["id"], name=spec["name"], filename=spec["filename"],
            reference=spec["reference"], expected_category=spec["expected_category"],
            expected_line=spec["expected_line"], detected=is_detected,
            detected_category=match.category if match else "",
            detected_line=match.line if match else 0,
            category_match=is_detected, line_match=line_match,
        ))

    total = len(cases)
    return EvalReport(
        total=total, detected=detected, category_matches=cat_hits, line_matches=line_hits,
        precision=round(cat_hits / detected, 3) if detected else 0.0,
        recall=round(cat_hits / total, 3) if total else 0.0,
        cases=cases,
    )
