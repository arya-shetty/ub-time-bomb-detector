import type { UBBomb } from "../lib/types";

export default function BombCard({ bomb }: { bomb: UBBomb }) {
  return (
    <div className={`bomb ${bomb.severity}`}>
      <div className="head">
        <span className={`tag ${bomb.severity}`}>{bomb.severity}</span>
        <strong>{bomb.category_label}</strong>
        <a className="muted" href={bomb.cwe_url} target="_blank" rel="noreferrer">{bomb.cwe}</a>
        <span className="spacer" style={{ flex: 1 }} />
        <span className="muted">
          line {bomb.line || "?"} · conf {bomb.confidence} · via {bomb.detected_by}
        </span>
      </div>
      <div className="why">{bomb.description}</div>
      <div className="grid2">
        <div className="behav">
          <div className="lbl">AT -O0 (works)</div>
          {bomb.o0_behavior}
        </div>
        <div className="behav">
          <div className="lbl">AT -O2 / -O3 (breaks)</div>
          {bomb.opt_behavior}
        </div>
      </div>
      <div className="muted" style={{ marginTop: 8 }}>
        <strong>Why the optimizer does this:</strong> {bomb.compiler_reasoning}
      </div>
      <div style={{ marginTop: 6, fontSize: 13 }}>
        <strong>Fix:</strong> {bomb.suggestion}
      </div>
      {bomb.source_snippet && <pre className="snip">{bomb.source_snippet}</pre>}
      {bomb.ir_evidence && (
        <pre className="snip"><strong>IR evidence{"\n"}</strong>{bomb.ir_evidence}</pre>
      )}
    </div>
  );
}
