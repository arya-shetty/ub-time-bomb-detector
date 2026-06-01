"""Pydantic request/response models shared by the API and the CLI."""
from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    source: str = Field(..., description="C/C++ source to analyze")
    language: str = Field("c", pattern="^(c|cpp)$")
    filename: str = "source.c"
    include_o3: bool = Field(True, description="Also compile/diff at -O3")


class UBBomb(BaseModel):
    """A single detected undefined-behavior time bomb."""
    id: int
    line: int                       # source line (0 if unknown)
    end_line: int = 0
    func_name: str = ""
    category: str                   # machine key, e.g. "signed_integer_overflow"
    category_label: str
    category_icon: str = ""
    cwe: str = ""
    cwe_url: str = ""
    severity: str                   # critical | high | medium | low
    confidence: float
    detected_by: str = "ir"         # "ir" | "source" | "ir+source"
    description: str
    o0_behavior: str
    opt_behavior: str               # behavior at -O2/-O3
    suggestion: str
    compiler_reasoning: str = ""
    ir_evidence: str = ""
    o0_ir_snippet: str = ""
    opt_ir_snippet: str = ""
    source_snippet: str = ""


class FunctionChange(BaseModel):
    """Deliverable 2 surface: where the optimizer changed a function."""
    func_name: str
    o0_blocks: int
    opt_blocks: int
    blocks_eliminated: int
    comparisons_o0: int
    comparisons_opt: int
    null_checks_eliminated: int
    comparison_folded: bool
    poison_appeared: bool


class IRColumn(BaseModel):
    opt_level: str
    ir: str = ""
    ok: bool = True
    error: Optional[str] = None


class AnalyzeResponse(BaseModel):
    ok: bool
    has_clang: bool
    clang_version: str = ""
    language: str = "c"
    filename: str = "source.c"
    error: Optional[str] = None
    bombs: List[UBBomb] = []
    function_changes: List[FunctionChange] = []
    ir_columns: List[IRColumn] = []
    unified_diff: str = ""
    cfg: Optional[dict] = None
    summary: dict = {}
    scan_id: Optional[int] = None


class ScanSummary(BaseModel):
    id: int
    created_at: str
    filename: str
    language: str
    bomb_count: int
    top_severity: str


class EvalCaseResult(BaseModel):
    id: int
    name: str
    filename: str
    reference: str
    expected_category: str
    expected_line: int
    detected: bool
    detected_category: str = ""
    detected_line: int = 0
    category_match: bool = False
    line_match: bool = False


class EvalReport(BaseModel):
    total: int
    detected: int
    category_matches: int
    line_matches: int
    precision: float
    recall: float
    cases: List[EvalCaseResult]
