import type { AnalyzeResponse, EvalReport } from "./types";

export interface ScanSummary {
  id: number; created_at: string; filename: string; language: string;
  bomb_count: number; top_severity: string;
}

async function post<T>(url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
  return res.json();
}

async function get<T>(url: string): Promise<T> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
  return res.json();
}

export const api = {
  health: () => get<{ status: string; clang_available: boolean; clang: string }>("/api/v1/health"),
  analyze: (source: string, language: string, filename: string, include_o3 = true) =>
    post<AnalyzeResponse>("/api/v1/analyze", { source, language, filename, include_o3 }),
  evaluate: () => post<EvalReport>("/api/v1/evaluate"),
  scans: () => get<ScanSummary[]>("/api/v1/scans"),
  scan: (id: number) => get<AnalyzeResponse>(`/api/v1/scans/${id}`),
  stats: () => get<any>("/api/v1/stats"),
  pdfUrl: "/api/v1/analyze/pdf",
};
