"""CLI: scan text (argument or stdin) for prompt-injection risk. Exit code 2 if flagged."""

from __future__ import annotations

import sys

from .detector import scan


def main() -> None:
    text = " ".join(sys.argv[1:]).strip() or sys.stdin.read().strip()
    if not text:
        sys.exit('usage: python -m app.cli "text to scan"   (or pipe text on stdin)')

    result = scan(text)
    print(f"score: {result.score}/100   severity: {result.severity}   flagged: {result.flagged}")
    if result.matches:
        print("signals:")
        for m in result.matches:
            print(f"  - {m.name} ({m.category}, w={m.weight}): {m.snippet!r}")
    sys.exit(2 if result.flagged else 0)


if __name__ == "__main__":
    main()
