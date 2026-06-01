"""Convenience runner: execute the evaluation harness and print a table."""
import asyncio

from routers.evaluation import evaluate


def main() -> None:
    rep = asyncio.run(evaluate())
    print(f"total={rep.total} detected={rep.detected} "
          f"category_matches={rep.category_matches} line_matches={rep.line_matches} "
          f"precision={rep.precision} recall={rep.recall}")
    for c in rep.cases:
        print(f"  case {c.id} {c.filename:26} "
              f"expect={c.expected_category:26} got={c.detected_category:26} "
              f"line {c.detected_line}/{c.expected_line} "
              f"cat={'Y' if c.category_match else 'N'} line={'Y' if c.line_match else 'N'}")


if __name__ == "__main__":
    main()
