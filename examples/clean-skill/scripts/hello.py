#!/usr/bin/env python3
"""Minimal standard-library helper script for clean-skill."""

from pathlib import Path


def main() -> int:
    output = Path("output.txt")
    output.write_text("clean-skill ok\n", encoding="utf-8")
    print("generated output.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
