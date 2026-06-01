"""
Central configuration for the UB Time Bomb Detector backend.

clang is resolved to an ABSOLUTE path on purpose: on Windows, `winget`/`choco`
do not update the PATH of an already-running shell, so relying on a bare
`clang` command is unreliable. We probe a list of well-known install locations
and fall back to whatever is on PATH.
"""
import os
import shutil
from pathlib import Path

# ── clang location ────────────────────────────────────────────────────────────

_DEFAULT_CLANG_LOCATIONS = [
    r"C:\Program Files\LLVM\bin\clang.exe",
    r"C:\Program Files (x86)\LLVM\bin\clang.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Programs\LLVM\bin\clang.exe"),
]


def _resolve_clang() -> str:
    # 1. explicit override
    env = os.environ.get("CLANG_PATH")
    if env and Path(env).exists():
        return env
    # 2. known Windows install dirs
    for cand in _DEFAULT_CLANG_LOCATIONS:
        if Path(cand).exists():
            return cand
    # 3. anything on PATH
    found = shutil.which("clang")
    if found:
        return found
    # 4. last-resort bare name (will surface a clean "clang unavailable" error)
    return "clang"


CLANG_PATH = _resolve_clang()
# clang also compiles C++ (driver picks language by extension / -std), so reuse it.
CLANGPP_PATH = CLANG_PATH

# ── analysis settings ─────────────────────────────────────────────────────────

# Default optimization levels to diff. O3 is included because the assignment
# objective explicitly says "-O2/-O3".
DEFAULT_OPT_LEVELS = ["O0", "O2", "O3"]
COMPILE_TIMEOUT = 20  # seconds per clang invocation
MAX_SOURCE_BYTES = 200_000

# ── web / persistence ─────────────────────────────────────────────────────────

DB_URL = "sqlite+aiosqlite:///./ub_detector.db"
CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
]

# ── repo paths ────────────────────────────────────────────────────────────────

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
DATASETS_DIR = PROJECT_ROOT / "datasets"
