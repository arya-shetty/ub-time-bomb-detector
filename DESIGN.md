# DESIGN — UB Time Bomb Detector

## 1. Problem

C/C++ compilers may treat undefined behavior as impossible. At `-O2`/`-O3` the optimizer exploits
this: it folds overflow guards to constants, deletes null checks after a dereference, reorders
type-punned loads, and propagates `undef` from uninitialized reads. The same code that "works" in a
debug (`-O0`) build silently changes behavior in a release build. These are *time bombs*: correct
today, broken when the optimization level changes.

UBSan finds UB **at runtime on executed paths**. This tool finds it **statically**, by showing what
the optimizer *would* exploit — no execution, no triggering input required.

## 2. Approach — differential IR analysis

Compile once per optimization level:

```
clang -O0 -S -emit-llvm -fno-discard-value-names -g  src.c -o O0.ll
clang -O2 -S -emit-llvm -fno-discard-value-names -g  src.c -o O2.ll
clang -O3 ...                                          src.c -o O3.ll
```

Then structurally diff `O0.ll` vs `O2.ll` per function. A construct is a time bomb precisely because
it **behaves differently between optimization levels**, so diffing maps directly to what a developer
observes (debug vs. release divergence). `-O3` is compiled too, because the objective names `-O2/-O3`
and some folds only complete at `-O3`.

### Pipeline

```
source ──> compiler.py ──> ir_analyzer.py ──> ub_classifier.py ──> report (PDF / JSON / UI)
           (O0/O2/O3 IR)    (IRDiff per fn)    (UBBomb + CWE + line)
                                  │
                            cfg_analyzer.py (block-elimination view)
```

`engine.py` orchestrates it; the FastAPI router and the headless `analyze_cli.py` call the **same**
pipeline, so the web app and the CLI cannot disagree.

## 3. Detection signals (and what we learned calibrating against clang 22)

The single most important design correction came from actually reading clang's output rather than
assuming it. **The naive "the optimizer added `nsw` at -O2" signal is wrong:** clang's C frontend
already emits `add nsw` at `-O0`. Verified:

```
; -O0:  %add = add nsw i32 %0, 1      ; nsw already here
;       %cmp = icmp sgt i32 %add, %1
;       ret i32 %conv
; -O2:  ret i32 1                     ; comparison folded to a constant
```

So the robust signed-overflow signal is the **comparison folding to a constant return** (the `icmp`
count drops and a constant `ret` appears), **gated** on the function actually doing signed `nsw`
arithmetic. The gate matters: without it, `main()` calling `can_increment(INT_MAX)` folds after
inlining and would be mislabeled as its own overflow bug, and an uninitialized variable that folds to
`ret 1` would be mislabeled as overflow. Both were observed during calibration and fixed.

| Category | Detection | IR-derived? |
|---|---|---|
| Signed overflow | `icmp` → constant `ret` **and** `add/sub/mul nsw` present in the function | **Yes** |
| Null deref | count of `icmp … , null` drops O0→O2; line via `!DILocation` | **Yes** (+ source) |
| Strict aliasing | source pattern `*(T*)&x`; differing `load` types corroborates | Source-primary |
| Uninitialized | scalar assigned only on a conditional path then used; `undef`/`poison` appears at O2 | Source-primary |
| Shift overflow | shift by constant ≥ width, or unbounded variable amount | **Source-only** |

**Honesty note (per design review):** not every category is IR-derived. Shift overflow has no
reliable IR signal — a constant shift folds at compile time and a variable shift emits a plain `shl` —
so it is detected from the source pattern, and the report says so. Uninitialized use and strict
aliasing are source-primary with IR corroboration. Signed overflow and null-check elimination are the
genuinely IR-diff-driven detectors.

### Line attribution

Findings must point at a **source line** (Deliverable 4). IR findings read clang's `-g` `!DILocation`
metadata: we find the relevant O0 instruction (the folded `icmp`, the null `icmp`) and map its
`!dbg !N` reference to the source line. Source-pattern findings carry their own line. This is why
`-g` is passed and the DILocation metadata is preserved rather than stripped.

## 4. Design decisions

- **LLVM IR, not AST or binary.** IR is post-parse, pre-machine-code: optimizer decisions are visible
  in readable text. AST linters (clang-tidy) can't see the optimizer; binaries lose the mapping back
  to source.
- **Text/regex IR parsing, not `llvmlite`.** `llvmlite` ships a ~100 MB LLVM and is oriented to IR
  *generation*. The flag/instruction patterns we need are simple to match in the textual `.ll`. All
  parsing is `splitlines()`-based and CRLF-normalized so it is correct on Windows (an early bug:
  `split("\n")` left `\r` on block labels and collapsed every function to one block).
- **Absolute `CLANG_PATH`.** `winget`/`choco` don't update a running shell's PATH, so the backend
  resolves clang's absolute install path instead of relying on a bare `clang` command.
- **Source never executed.** Input is written to a sandboxed temp dir and only compiled.
- **Same engine for CLI and API.** Guarantees the headless proof and the UI agree, and gives a demo
  path that doesn't depend on the frontend toolchain.

## 5. Alternatives considered

- **UBSan / `-fsanitize=undefined`** — requires execution with inputs that trigger the UB; a time
  bomb may only manifest under the optimizer's assumption, which `-O0` UBSan won't show.
- **`llvmlite` / LLVM C bindings** — heavyweight; unnecessary for textual signal matching.
- **Tailwind for the UI** — dropped in favor of plain CSS to minimize the Node-24 build surface; the
  toolchain risk wasn't worth the styling convenience.
- **Tracking only `-O2`** — misses the whole point; the *difference* between levels is the signal.

## 6. Limitations

- Heuristic detection over textual IR; tuned to clang 22. Other major versions may shift IR details —
  keep the regexes permissive and re-run the evaluation when changing LLVM.
- Single translation unit (no whole-project `compile_commands.json`).
- Source-pattern detectors (shift, some aliasing/uninitialized cases) can false-positive on unusual
  code; confidence scores reflect this.
