#!/usr/bin/env python3
"""Rewrite files as UTF-8 WITHOUT a BOM and with LF line endings.

WHY THIS EXISTS: MoonBit's `moon.pkg` lexer rejects a UTF-8 BOM outright
("Lexing error at 0..3"), and PowerShell 5.1's `Set-Content -Encoding UTF8`
writes one. A BOM in a `.mbt` or `.pkg` file is a build-breaking defect
that no compiler warning points at, so every file this repository owns is
written through this path.

Usage: python scripts/write_utf8.py <file> [<file> ...]
       (reads each file's current content and rewrites it in place)
"""

from __future__ import annotations

import sys
from pathlib import Path


def rewrite(path: Path) -> tuple[bool, int]:
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig")  # strips a BOM if there is one
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    clean = text.encode("utf-8")
    had_bom = raw.startswith(b"\xef\xbb\xbf")
    changed = clean != raw
    if changed:
        path.write_bytes(clean)
    return had_bom, len(clean)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    for arg in sys.argv[1:]:
        p = Path(arg)
        had_bom, size = rewrite(p)
        print(f"{'BOM-STRIPPED' if had_bom else 'ok':<14} {size:>8} bytes  {arg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
