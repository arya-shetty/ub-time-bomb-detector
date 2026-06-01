import { useRef, useState } from "react";
import Editor, { type OnMount } from "@monaco-editor/react";
import { api } from "../lib/api";
import { SAMPLES } from "../lib/samples";
import type { AnalyzeResponse } from "../lib/types";
import BombCard from "../components/BombCard";

const SEV_COLOR: Record<string, string> = {
  critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#6b7280",
};

export default function Scan() {
  const [code, setCode] = useState(SAMPLES[0].code);
  const [language, setLanguage] = useState("c");
  const [filename, setFilename] = useState("source.c");
  const [resp, setResp] = useState<AnalyzeResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [irTab, setIrTab] = useState("O0");
  const editorRef = useRef<any>(null);
  const monacoRef = useRef<any>(null);
  const decoRef = useRef<string[]>([]);

  const onMount: OnMount = (editor, monaco) => {
    editorRef.current = editor;
    monacoRef.current = monaco;
  };

  function decorate(bombs: AnalyzeResponse["bombs"]) {
    const editor = editorRef.current, monaco = monacoRef.current;
    if (!editor || !monaco) return;
    const decos = bombs.filter((b) => b.line > 0).map((b) => ({
      range: new monaco.Range(b.line, 1, b.line, 1),
      options: {
        isWholeLine: true,
        className: "",
        glyphMarginClassName: "",
        overviewRuler: { color: SEV_COLOR[b.severity], position: 4 },
        linesDecorationsClassName: undefined,
        marginClassName: undefined,
        hoverMessage: { value: `**${b.category_label}** (${b.cwe}) — ${b.description}` },
        inlineClassName: undefined,
        glyphMarginHoverMessage: { value: b.category_label },
        // colored left border via line decoration
        firstLineDecorationClassName: undefined,
      },
    }));
    // also set squiggly markers
    const markers = bombs.filter((b) => b.line > 0).map((b) => ({
      startLineNumber: b.line, startColumn: 1, endLineNumber: b.line, endColumn: 200,
      message: `${b.category_label} (${b.cwe}): ${b.description}`,
      severity: monaco.MarkerSeverity.Warning,
    }));
    const model = editor.getModel();
    if (model) monaco.editor.setModelMarkers(model, "ub", markers);
    decoRef.current = editor.deltaDecorations(decoRef.current, decos);
  }

  async function analyze() {
    setBusy(true); setErr(null);
    try {
      const r = await api.analyze(code, language, filename);
      setResp(r);
      if (!r.has_clang) setErr(r.error || "clang unavailable");
      decorate(r.bombs);
    } catch (e: any) {
      setErr(String(e.message || e));
    } finally {
      setBusy(false);
    }
  }

  async function downloadPdf() {
    const res = await fetch(api.pdfUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: code, language, filename }),
    });
    if (!res.ok) { setErr("PDF generation failed"); return; }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `${filename}.report.pdf`; a.click();
    URL.revokeObjectURL(url);
  }

  function loadSample(i: number) {
    setCode(SAMPLES[i].code);
    setLanguage(SAMPLES[i].language);
    setResp(null);
    decoRef.current = [];
  }

  const irCol = resp?.ir_columns.find((c) => c.opt_level === irTab);

  return (
    <div className="row">
      <div className="col" style={{ flexBasis: "48%" }}>
        <div className="panel">
          <div className="row" style={{ alignItems: "center", marginBottom: 10 }}>
            <select onChange={(e) => loadSample(Number(e.target.value))} defaultValue="0">
              {SAMPLES.map((s, i) => <option key={i} value={i}>{s.name}</option>)}
            </select>
            <select value={language} onChange={(e) => setLanguage(e.target.value)}>
              <option value="c">C</option>
              <option value="cpp">C++</option>
            </select>
            <input value={filename} onChange={(e) => setFilename(e.target.value)} style={{ width: 120 }} />
            <span style={{ flex: 1 }} />
            <button onClick={analyze} disabled={busy}>{busy ? "Analyzing…" : "Analyze"}</button>
          </div>
          <Editor
            height="60vh"
            language={language === "cpp" ? "cpp" : "c"}
            theme="vs-dark"
            value={code}
            onChange={(v) => setCode(v ?? "")}
            onMount={onMount}
            options={{ minimap: { enabled: false }, fontSize: 13, glyphMargin: true,
              scrollBeyondLastLine: false }}
          />
        </div>
      </div>

      <div className="col" style={{ flexBasis: "48%" }}>
        {err && <div className="panel" style={{ borderColor: "var(--crit)", marginBottom: 14 }}>{err}</div>}
        {!resp && !err && (
          <div className="panel muted">
            Pick a sample (or paste C/C++), then <strong>Analyze</strong>. The backend compiles your
            code at -O0, -O2 and -O3, diffs the LLVM IR, and reports undefined behavior the optimizer
            exploits.
          </div>
        )}
        {resp && resp.has_clang && (
          <>
            <div className="panel" style={{ marginBottom: 14 }}>
              <div className="row" style={{ alignItems: "center" }}>
                <div>
                  <strong>{resp.bombs.length}</strong> UB time bomb(s) ·{" "}
                  <strong>{resp.summary.functions_changed ?? 0}</strong> function(s) changed by optimizer
                </div>
                <span style={{ flex: 1 }} />
                <button className="secondary" onClick={downloadPdf}>Download PDF</button>
              </div>
            </div>

            {resp.bombs.map((b) => <BombCard key={b.id} bomb={b} />)}
            {resp.bombs.length === 0 && <div className="panel muted">No UB time bombs detected.</div>}

            {resp.function_changes.length > 0 && (
              <div className="panel" style={{ marginTop: 14 }}>
                <h3>Optimizer behavioral changes (Deliverable 2)</h3>
                <table>
                  <thead><tr><th>Function</th><th>Blocks O0→opt</th><th>icmp O0→opt</th>
                    <th>Null checks removed</th><th>Folded</th></tr></thead>
                  <tbody>
                    {resp.function_changes.map((f) => (
                      <tr key={f.func_name}>
                        <td className="mono">{f.func_name}</td>
                        <td>{f.o0_blocks} → {f.opt_blocks}</td>
                        <td>{f.comparisons_o0} → {f.comparisons_opt}</td>
                        <td>{f.null_checks_eliminated}</td>
                        <td>{f.comparison_folded ? "✓" : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {resp.cfg && (
              <div className="panel" style={{ marginTop: 14 }}>
                <h3>CFG · {resp.cfg.function}{" "}
                  <span className="muted">({resp.cfg.eliminated_blocks.length} block(s) eliminated)</span>
                </h3>
                <div className="row">
                  <div className="col">
                    <div className="muted">-O0</div>
                    {resp.cfg.o0.nodes.map((n) => <span key={n.id} className="cfg-node">{n.id}</span>)}
                  </div>
                  <div className="col">
                    <div className="muted">-O2</div>
                    {resp.cfg.o0.nodes.map((n) => {
                      const elim = resp.cfg!.eliminated_blocks.includes(n.id);
                      const kept = resp.cfg!.opt.nodes.some((m) => m.id === n.id);
                      return (kept || elim) ?
                        <span key={n.id} className={`cfg-node ${elim ? "elim" : ""}`}>{n.id}</span> : null;
                    })}
                  </div>
                </div>
              </div>
            )}

            <div className="panel" style={{ marginTop: 14 }}>
              <h3>LLVM IR (Deliverable 1)</h3>
              <div className="row" style={{ marginBottom: 8 }}>
                {resp.ir_columns.map((c) => (
                  <button key={c.opt_level} className={irTab === c.opt_level ? "" : "secondary"}
                    onClick={() => setIrTab(c.opt_level)}>-{c.opt_level}</button>
                ))}
              </div>
              <pre className="snip" style={{ maxHeight: "40vh" }}>
                {irCol?.ok ? irCol.ir : (irCol?.error || "")}
              </pre>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
