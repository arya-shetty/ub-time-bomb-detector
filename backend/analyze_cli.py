"""
Headless CLI — proves deliverables 1-4 without the web stack.

Usage:
    python analyze_cli.py path/to/file.c [--json] [--no-o3]

Prints a human-readable UB time-bomb report (or raw JSON with --json).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from core.engine import analyze_source


def _language_for(path: Path) -> str:
    return "cpp" if path.suffix.lower() in (".cpp", ".cc", ".cxx", ".hpp") else "c"


def _print_report(resp) -> None:
    print(f"clang: {resp.clang_version or 'unavailable'}")
    if not resp.has_clang:
        print(f"ERROR: {resp.error}")
        return
    print(f"file : {resp.filename}   functions changed by optimizer: "
          f"{resp.summary.get('functions_changed', 0)}")
    print(f"found: {len(resp.bombs)} UB time bomb(s)\n")
    for b in resp.bombs:
        loc = f"line {b.line}" if b.line else "line ?"
        print(f"  [{b.severity.upper():8}] {b.category_label}  ({b.cwe})  {loc}  "
              f"conf={b.confidence}  via {b.detected_by}")
        print(f"      {b.description}")
        print(f"      -O0 : {b.o0_behavior}")
        print(f"      -O2 : {b.opt_behavior}")
        print(f"      fix : {b.suggestion}")
        if b.ir_evidence:
            print("      IR  : " + b.ir_evidence.replace("\n", "\n            "))
        print()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="UB Time Bomb Detector (CLI)")
    ap.add_argument("file", help="C/C++ source file to analyze")
    ap.add_argument("--json", action="store_true", help="emit raw JSON")
    ap.add_argument("--no-o3", action="store_true", help="skip -O3 compile")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.exists():
        print(f"no such file: {path}", file=sys.stderr)
        return 2

    source = path.read_text(encoding="utf-8", errors="replace")
    resp = asyncio.run(analyze_source(
        source, _language_for(path), path.name, include_o3=not args.no_o3))

    if args.json:
        print(json.dumps(resp.model_dump(), indent=2))
    else:
        _print_report(resp)
    return 0 if resp.has_clang else 1


if __name__ == "__main__":
    raise SystemExit(main())
