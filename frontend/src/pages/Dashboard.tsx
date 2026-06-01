import { useEffect, useState } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell,
  PieChart, Pie, Legend } from "recharts";
import { api, type ScanSummary } from "../lib/api";

const SEV_COLOR: Record<string, string> = {
  critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#6b7280",
};
const CAT_LABEL: Record<string, string> = {
  signed_integer_overflow: "Signed overflow",
  null_pointer_dereference: "Null deref",
  strict_aliasing_violation: "Strict aliasing",
  uninitialized_variable: "Uninitialized",
  shift_overflow: "Shift overflow",
};

export default function Dashboard() {
  const [stats, setStats] = useState<any>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);

  useEffect(() => {
    api.stats().then(setStats).catch(() => {});
    api.scans().then(setScans).catch(() => {});
  }, []);

  const catData = stats ? Object.entries(stats.by_category || {}).map(
    ([k, v]) => ({ name: CAT_LABEL[k] || k, value: v as number })) : [];
  const sevData = stats ? Object.entries(stats.by_severity || {}).map(
    ([k, v]) => ({ name: k, value: v as number })) : [];

  return (
    <div>
      <div className="kpi" style={{ marginBottom: 16 }}>
        <div className="card"><div className="muted">Scans</div>
          <div className="num">{stats?.total_scans ?? "—"}</div></div>
        <div className="card"><div className="muted">Total bombs</div>
          <div className="num">{stats?.total_bombs ?? "—"}</div></div>
      </div>

      <div className="row">
        <div className="col panel">
          <h3>Findings by UB category</h3>
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={catData}>
              <XAxis dataKey="name" stroke="#8a97ad" fontSize={11} />
              <YAxis stroke="#8a97ad" fontSize={11} allowDecimals={false} />
              <Tooltip contentStyle={{ background: "#121826", border: "1px solid #243049" }} />
              <Bar dataKey="value" fill="#5b9dff" />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="col panel">
          <h3>By severity</h3>
          <ResponsiveContainer width="100%" height={240}>
            <PieChart>
              <Pie data={sevData} dataKey="value" nameKey="name" outerRadius={85} label>
                {sevData.map((d) => <Cell key={d.name} fill={SEV_COLOR[d.name] || "#6b7280"} />)}
              </Pie>
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="panel" style={{ marginTop: 16 }}>
        <h3>Recent scans</h3>
        <table>
          <thead><tr><th>#</th><th>File</th><th>Lang</th><th>Bombs</th><th>Top severity</th><th>When</th></tr></thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.id}>
                <td>{s.id}</td><td className="mono">{s.filename}</td><td>{s.language}</td>
                <td>{s.bomb_count}</td>
                <td><span className={`tag ${s.top_severity}`}>{s.top_severity}</span></td>
                <td className="muted">{new Date(s.created_at).toLocaleString()}</td>
              </tr>
            ))}
            {scans.length === 0 && <tr><td colSpan={6} className="muted">No scans yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
