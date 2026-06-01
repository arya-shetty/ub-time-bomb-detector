"""Scan history + aggregate stats for the dashboard."""
from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, HTTPException

from models.database import get_scan, list_scans
from models.schemas import AnalyzeResponse, ScanSummary

router = APIRouter(prefix="/api/v1", tags=["scans"])


@router.get("/scans", response_model=list[ScanSummary])
async def scans():
    rows = await list_scans()
    return [ScanSummary(id=r.id, created_at=r.created_at.isoformat(), filename=r.filename,
                        language=r.language, bomb_count=r.bomb_count, top_severity=r.top_severity)
            for r in rows]


@router.get("/scans/{scan_id}", response_model=AnalyzeResponse)
async def scan_detail(scan_id: int):
    row = await get_scan(scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="scan not found")
    return AnalyzeResponse(**row.result_json)


@router.get("/stats")
async def stats():
    rows = await list_scans(limit=500)
    by_cat: Counter = Counter()
    by_sev: Counter = Counter()
    for r in rows:
        for b in r.result_json.get("bombs", []):
            by_cat[b.get("category", "?")] += 1
            by_sev[b.get("severity", "low")] += 1
    return {
        "total_scans": len(rows),
        "total_bombs": sum(by_cat.values()),
        "by_category": dict(by_cat),
        "by_severity": dict(by_sev),
    }
