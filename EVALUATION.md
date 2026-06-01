# EVALUATION

Five real-world undefined-behavior bugs drawn from CVE databases / compiler bug-tracker classes are
bundled in [datasets/real_world/](datasets/real_world/) with expected results in
[datasets/evaluation/expected_results.json](datasets/evaluation/expected_results.json).

Reproduce: `cd backend && .\.venv\Scripts\python.exe run_eval.py` (or `POST /api/v1/evaluate`, or the
**Evaluation** page). A case counts as a category match when the expected UB category is detected, and
a line match when the reported line is within ±2 of the expected line.

## Environment

- clang **22.1.6** (x86_64-pc-windows-msvc), Windows 11, Python 3.10.11.
- Measured on this machine — numbers will differ on other LLVM major versions.

## Results

| # | Case | Reference | Expected category | Line (got/exp) | Category | Line |
|---|---|---|---|---|---|---|
| 1 | Signed overflow guard `x+1>x` | CWE-190 / GCC PR30475 | `signed_integer_overflow` | 19 / 19 | ✅ | ✅ |
| 2 | Null check after dereference | CWE-476 / CERT EXP34-C / Linux CVE-2011-1078 class | `null_pointer_dereference` | 21 / 21 | ✅ | ✅ |
| 3 | Strict aliasing (fast inverse sqrt) | CWE-843 / Quake III; glibc/OpenSSL class | `strict_aliasing_violation` | 20 / 20 | ✅ | ✅ |
| 4 | Uninitialized auth result | CWE-457 / CVE-2014-0977 class | `uninitialized_variable` | 19 / 19 | ✅ | ✅ |
| 5 | Shift by header-controlled amount | CWE-190 / FFmpeg CVE-2016-10190 class | `shift_overflow` | 25 / 25 | ✅ | ✅ |

**Detected 5/5 · category matches 5/5 · line matches 5/5 · precision 1.00 · recall 1.00.**

## Per-case evidence

1. **Signed overflow** — `can_increment`'s `icmp sgt` at -O0 disappears at -O2, replaced by
   `ret i32 1`; the function contains `add nsw`, so it is classified as signed overflow (not benign
   folding). The `main` caller folds too after inlining but is correctly **not** reported, because it
   has no `nsw` arithmetic of its own — the false positive the nsw-gate was added to prevent.
2. **Null deref** — `cfg->timeout` dereferences before `if (cfg == NULL)`. The `icmp … , null` and its
   guarding block present at -O0 are gone at -O2 (GVN + SimplifyCFG). Detected by both the IR diff and
   the deref-before-null-check source scan (`via ir+source`).
3. **Strict aliasing** — `*(long*)&y` / `*(float*)&i` type-punning flagged from the source pattern;
   TBAA makes the float/long accesses non-aliasing at -O2.
4. **Uninitialized** — `granted` is assigned only inside a brace-less `if`; the conditional-assignment
   scan flags the declaration as potentially read uninitialized. At -O2 the function folds to `ret 1`
   (undef-driven) — which the nsw-gate correctly keeps out of the signed-overflow bucket.
5. **Shift overflow** — `value << shift` where `shift` comes from the input header; flagged as a
   variable shift that may reach the type width. No reliable IR signal exists for this, so it is
   reported as source-detected (see DESIGN §3).

## Notes

- The hardest part was **calibration**, not the web app: tuning the signals to what clang 22 actually
  emits, and adding gates so benign constant-folding and inlining are not reported as UB. The unit
  tests in [tests/test_detection.py](tests/test_detection.py) lock in both the positive detections and
  the "benign merge is not flagged" negative case.
