import { useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import { api } from "./lib/api";
import Scan from "./pages/Scan";
import Dashboard from "./pages/Dashboard";
import Evaluation from "./pages/Evaluation";

export default function App() {
  const [clang, setClang] = useState<{ ok: boolean; ver: string }>({ ok: false, ver: "checking…" });

  useEffect(() => {
    api.health()
      .then((h) => setClang({ ok: h.clang_available, ver: h.clang }))
      .catch(() => setClang({ ok: false, ver: "backend unreachable" }));
  }, []);

  return (
    <>
      <nav className="nav">
        <span className="brand">⏲ UB Time Bomb Detector</span>
        <NavLink to="/" end>Scan</NavLink>
        <NavLink to="/dashboard">Dashboard</NavLink>
        <NavLink to="/evaluation">Evaluation</NavLink>
        <span className="spacer" />
        <span className="clang">
          <span className="dot" style={{ background: clang.ok ? "var(--ok)" : "var(--crit)" }} />
          {clang.ok ? clang.ver.replace(/\(.*\)/, "").trim() : clang.ver}
        </span>
      </nav>
      <div className="container">
        <Routes>
          <Route path="/" element={<Scan />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/evaluation" element={<Evaluation />} />
        </Routes>
      </div>
    </>
  );
}
