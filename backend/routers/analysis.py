"""Analysis endpoints: run the differential pipeline and return findings."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from config import MAX_SOURCE_BYTES
from core.engine import analyze_source
from core.report_generator import build_pdf
from models.database import save_scan
from models.schemas import AnalyzeRequest, AnalyzeResponse

router = APIRouter(prefix="/api/v1", tags=["analysis"])


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    if len(req.source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise HTTPException(status_code=413, detail="Source too large.")
    resp = await analyze_source(req.source, req.language, req.filename, req.include_o3)
    if resp.has_clang:
        try:
            resp.scan_id = await save_scan(req.filename, req.language, req.source,
                                           resp.model_dump())
        except Exception:
            resp.scan_id = None
    return resp


@router.post("/analyze/pdf")
async def analyze_pdf(req: AnalyzeRequest):
    resp = await analyze_source(req.source, req.language, req.filename, req.include_o3)
    if not resp.has_clang:
        raise HTTPException(status_code=503, detail=resp.error or "clang unavailable")
    pdf = build_pdf(resp)
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{req.filename}.report.pdf"'})
