import { useState } from "react";
import { api } from "../lib/api";
import type { EvalReport } from "../lib/types";

export default function Evaluation() {
  const [rep, setRep] = useState<EvalReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function run() {
    setBusy(true); setErr(null);
    try { setRep(await api.evaluate()); }
    catch (e: any) { setErr(String(e.message || e)); }
    finally { setBusy(false); }
  }

  return (
    <div>
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="row" style={{ alignItems: "center" }}>
          <div>
            <h3 style={{ margin: 0 }}>Evaluation — 5 real-world UB cases (Deliverable 5)</h3>
            <div className="muted">CVE / compiler-tracker bugs; scored on category and line match.</div>
          </div>
          <span style={{ flex: 1 }} />
          <button onClick={run} disabled={busy}>{busy ? "Running…" : "Run evaluation"}</button>
        </div>
      </div>

      {err && <div className="panel" style={{ borderColor: "var(--crit)" }}>{err}</div>}

      {rep && (
        <>
          <div className="kpi" style={{ marginBottom: 16 }}>
            <div className="card"><div className="muted">Detected</div>
              <div className="num">{rep.detected}/{rep.total}</div></div>
            <div className="card"><div className="muted">Category match</div>
              <div className="num">{rep.category_matches}/{rep.total}</div></div>
            <div className="card"><div className="muted">Line match</div>
              <div className="num">{rep.line_matches}/{rep.total}</div></div>
            <div className="card"><div className="muted">Precision</div>
              <div className="num">{rep.precision}</div></div>
            <div className="card"><div className="muted">Recall</div>
              <div className="num">{rep.recall}</div></div>
          </div>

          <div className="panel">
            <table>
              <thead><tr><th>#</th><th>Case</th><th>Reference</th><th>Expected</th>
                <th>Detected</th><th>Line</th><th>Result</th></tr></thead>
              <tbody>
                {rep.cases.map((c) => (
                  <tr key={c.id}>
                    <td>{c.id}</td>
                    <td>{c.name}<div className="muted mono">{c.filename}</div></td>
                    <td className="muted">{c.reference}</td>
                    <td className="mono">{c.expected_category}</td>
                    <td className="mono">{c.detected_category || "—"}</td>
                    <td>{c.detected_line}/{c.expected_line}</td>
                    <td className={c.category_match && c.line_match ? "pass" : "fail"}>
                      {c.category_match && c.line_match ? "PASS" : c.category_match ? "CAT" : "FAIL"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
