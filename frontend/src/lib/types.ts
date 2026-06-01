export interface UBBomb {
  id: number;
  line: number;
  end_line: number;
  func_name: string;
  category: string;
  category_label: string;
  category_icon: string;
  cwe: string;
  cwe_url: string;
  severity: "critical" | "high" | "medium" | "low";
  confidence: number;
  detected_by: string;
  description: string;
  o0_behavior: string;
  opt_behavior: string;
  suggestion: string;
  compiler_reasoning: string;
  ir_evidence: string;
  o0_ir_snippet: string;
  opt_ir_snippet: string;
  source_snippet: string;
}

export interface FunctionChange {
  func_name: string;
  o0_blocks: number;
  opt_blocks: number;
  blocks_eliminated: number;
  comparisons_o0: number;
  comparisons_opt: number;
  null_checks_eliminated: number;
  comparison_folded: boolean;
  poison_appeared: boolean;
}

export interface IRColumn {
  opt_level: string;
  ir: string;
  ok: boolean;
  error?: string | null;
}

export interface CFGNode { id: string; instructions: number; }
export interface CFGEdge { from: string; to: string; }
export interface CFGSide { nodes: CFGNode[]; edges: CFGEdge[]; }
export interface CFG { function: string; o0: CFGSide; opt: CFGSide; eliminated_blocks: string[]; }

export interface AnalyzeResponse {
  ok: boolean;
  has_clang: boolean;
  clang_version: string;
  language: string;
  filename: string;
  error?: string | null;
  bombs: UBBomb[];
  function_changes: FunctionChange[];
  ir_columns: IRColumn[];
  unified_diff: string;
  cfg?: CFG | null;
  summary: Record<string, any>;
  scan_id?: number | null;
}

export interface EvalCase {
  id: number; name: string; filename: string; reference: string;
  expected_category: string; expected_line: number;
  detected: boolean; detected_category: string; detected_line: number;
  category_match: boolean; line_match: boolean;
}
export interface EvalReport {
  total: number; detected: number; category_matches: number; line_matches: number;
  precision: number; recall: number; cases: EvalCase[];
}
