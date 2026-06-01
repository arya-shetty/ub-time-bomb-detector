"""
Deliverable 1 — Differential compilation engine.

Compiles a single C/C++ translation unit to LLVM IR at several optimization
levels (default O0/O2/O3) so the rest of the pipeline can diff them. The source
is only ever *compiled*, never executed.

Windows notes:
  * clang is invoked via its absolute path (config.CLANG_PATH).
  * Temp source is written with UTF-8 + '\n' newlines.
  * All IR text is normalized to '\n' so downstream splitlines()-based parsing
    is unaffected by CRLF.
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from config import CLANG_PATH, CLANGPP_PATH, COMPILE_TIMEOUT, DEFAULT_OPT_LEVELS


@dataclass
class CompileResult:
    opt_level: str
    ir: str = ""
    error: Optional[str] = None
    ok: bool = True


@dataclass
class DifferentialResult:
    language: str = "c"
    source: str = ""
    filename: str = "source.c"
    has_clang: bool = True
    clang_version: str = ""
    global_error: Optional[str] = None
    results: Dict[str, CompileResult] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.has_clang and all(r.ok for r in self.results.values())

    def get_ir(self, level: str) -> str:
        r = self.results.get(level)
        return r.ir if r and r.ok else ""


def _clang_bin(language: str) -> str:
    return CLANGPP_PATH if language == "cpp" else CLANG_PATH


def probe_clang(language: str = "c") -> Tuple[bool, str]:
    """Return (available, version_string)."""
    try:
        r = subprocess.run(
            [_clang_bin(language), "--version"],
            capture_output=True, text=True, timeout=8,
        )
        if r.returncode == 0:
            first = (r.stdout or "").splitlines()
            return True, (first[0].strip() if first else "clang (unknown version)")
        return False, ""
    except Exception:
        return False, ""


def _compile_sync(src_path: str, ir_path: str, opt: str, language: str) -> Tuple[bool, str, str]:
    """Compile `src_path` to LLVM IR at -<opt>. Returns (ok, ir_text, error)."""
    compiler = _clang_bin(language)
    cmd = [
        compiler,
        f"-{opt}",
        "-S", "-emit-llvm",
        "-fno-discard-value-names",   # keep readable %names in IR
        "-g",                          # emit DILocation -> source-line mapping
        "-Wall", "-Wno-unused",
        "-std=c++17" if language == "cpp" else "-std=c11",
        "-o", ir_path, src_path,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=COMPILE_TIMEOUT)
        if proc.returncode != 0:
            return False, "", (proc.stderr or "compilation failed").strip()
        with open(ir_path, "r", encoding="utf-8", errors="replace") as f:
            ir = f.read()
        # Normalize CRLF -> LF up front; everything downstream assumes LF.
        ir = ir.replace("\r\n", "\n").replace("\r", "\n")
        return True, ir, ""
    except subprocess.TimeoutExpired:
        return False, "", f"Compilation timed out after {COMPILE_TIMEOUT}s"
    except FileNotFoundError:
        return False, "", f"Compiler not found: {compiler}"
    except Exception as e:  # pragma: no cover - defensive
        return False, "", str(e)


async def compile_differential(
    source: str,
    language: str = "c",
    filename: str = "source.c",
    opt_levels: Optional[List[str]] = None,
) -> DifferentialResult:
    """Compile `source` at each optimization level concurrently."""
    levels = opt_levels or list(DEFAULT_OPT_LEVELS)
    result = DifferentialResult(language=language, source=source, filename=filename)

    available, version = probe_clang(language)
    result.has_clang = available
    result.clang_version = version
    if not available:
        result.global_error = (
            "clang not found — install LLVM/Clang (winget install LLVM.LLVM) "
            "or set the CLANG_PATH environment variable."
        )
        for opt in levels:
            result.results[opt] = CompileResult(opt_level=opt, ok=False, error=result.global_error)
        return result

    suffix = ".cpp" if language == "cpp" else ".c"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        src_path = os.path.join(tmp, f"source{suffix}")
        with open(src_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(source)

        loop = asyncio.get_event_loop()
        tasks = [
            loop.run_in_executor(
                None, _compile_sync, src_path, os.path.join(tmp, f"{opt}.ll"), opt, language
            )
            for opt in levels
        ]
        compiled = await asyncio.gather(*tasks)

    for opt, (ok, ir, err) in zip(levels, compiled):
        result.results[opt] = CompileResult(opt_level=opt, ir=ir, ok=ok, error=err or None)
        if not ok and not result.global_error:
            result.global_error = err
    return result
