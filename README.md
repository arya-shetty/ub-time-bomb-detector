# UB Time Bomb Detector

> Assignment 35 — a tool that statically finds C/C++ **undefined behavior (UB)** that is benign at
> `-O0` but exploited by the optimizer at `-O2`/`-O3`: "time bombs" that work today and silently
> break when optimization settings change.

It compiles the same source **twice** (`clang -O0` vs `-O2`/`-O3`, both `-emit-llvm`), **diffs the
LLVM IR**, finds functions where the optimizer changed control flow or deleted code because of a UB
assumption, **classifies** the UB category, and produces a **source-level report**
("works at -O0, breaks at -O2 because of *[specific UB]*").

## Deliverables → where they live

| # | Deliverable | Location |
|---|---|---|
| 1 | Differential compilation engine (IR at -O0 / -O2 / -O3) | [backend/core/compiler.py](backend/core/compiler.py) |
| 2 | Behavioral-change detector | [backend/core/ir_analyzer.py](backend/core/ir_analyzer.py) |
| 3 | UB pattern classifier | [backend/core/ub_classifier.py](backend/core/ub_classifier.py) |
| 4 | Source-level report (web UI + PDF) | [backend/core/report_generator.py](backend/core/report_generator.py), [frontend/](frontend/) |
| 5 | Evaluation on 5 real-world UB bugs | [datasets/](datasets/), [backend/routers/evaluation.py](backend/routers/evaluation.py), [EVALUATION.md](EVALUATION.md) |

## Requirements

- **LLVM/Clang** on PATH (developed and verified with **clang 22.1.6**). Install on Windows with
  `winget install LLVM.LLVM`. The backend auto-detects `C:\Program Files\LLVM\bin\clang.exe`; override
  with the `CLANG_PATH` environment variable.
- **Python 3.10+**, **Node 18+** (built on Node 24).

## Run the backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn main:app --port 8000
```

- API docs (Swagger): http://127.0.0.1:8000/api/docs
- Health (shows detected clang): http://127.0.0.1:8000/api/v1/health

## Run the frontend

```powershell
cd frontend
npm install
npm run dev        # http://localhost:5173  (proxies /api to the backend)
```

## Headless CLI (no web stack needed)

Proves deliverables 1–4 directly:

```powershell
cd backend
.\.venv\Scripts\python.exe analyze_cli.py ..\datasets\real_world\01_signed_overflow.c
.\.venv\Scripts\python.exe analyze_cli.py ..\datasets\real_world\02_null_deref.c --json
```

## Run the evaluation (Deliverable 5)

```powershell
cd backend
.\.venv\Scripts\python.exe run_eval.py
```

Or `POST /api/v1/evaluate`, or the **Evaluation** page in the UI.

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest ..\tests -q
```

The tests feed hand-written LLVM IR (with CRLF line endings) into the analyzer so the detection logic
is validated without recompiling, and assert that benign optimizations are **not** flagged.

## UB categories detected

| Category | CWE | Primary signal |
|---|---|---|
| Signed integer overflow | CWE-190 | comparison folds to a constant return at -O2 (gated on signed `nsw` arithmetic) |
| Null pointer deref assumption | CWE-476 | null `icmp` present at -O0 disappears at -O2; guarding block removed |
| Strict aliasing violation | CWE-843 | type-pun source pattern; load-type change corroborates |
| Uninitialized variable use | CWE-457 | scalar assigned only on a conditional path then used; `undef`/`poison` at -O2 |
| Shift amount overflow | CWE-190 | shift by a large constant or an unbounded variable amount (source pattern) |

See [DESIGN.md](DESIGN.md) for why differential IR analysis (vs. AST linting or UBSan) and an honest
account of which signals are IR-derived vs. source-derived.
