#!/usr/bin/env python3
"""Vendor the community tree-sitter grammars into this module.

WHY THE GRAMMARS ARE VENDORED
-----------------------------
The grammar packages as published in the registry DO NOT COMPILE with the
pinned toolchain. Their `binding.mbt` calls `e.to_string()` on a
`CompactError` that carries only a `Show` impl, and moonc 0.10 does not
promote a trait method into a method call -- MEASURED on 0.10.21+06da1ed44
and on 0.10.22+124d61d05 alike.

That is survivable while the project only BUILDS, because
`scripts/patch_grammars.py` rewrites the one line in the fetched copy. It is
not survivable while the project PUBLISHES: the registry verifies a published
package by building it from source with the dependencies AS PUBLISHED, and
that build has no patch step. MEASURED 2026-12-01, `moon publish --dry-run`:
10 errors, one per grammar, and the publish could not proceed.

So the grammars are VENDORED: trimmed to the files the scanner uses, patched
once, and committed. This is what `grammars/moonbit` already is -- the same
shape, the same reason. The published package then needs the tree-sitter
RUNTIME from the registry and nothing else, which makes the artifact
self-contained.

WHAT IS KEPT
-------------
  binding.mbt            the `language()` entry points, with the patch applied
  language*_tables.mbt   the embedded parser tables those entry points decode
  LICENSE                the upstream licence, verbatim

What is dropped: the node types, the highlight/tags/injections queries, the
corpus tests and the package's own manifest. The scanner asks a grammar for
its `language()` and nothing else.

Usage:
    python3 scripts/vendor_grammars.py            # re-vendor from .mooncakes
    python3 scripts/vendor_grammars.py --check    # verify what is committed

The sources are read from `.mooncakes/`, so the grammars have to be fetched
once (`moon update`) before re-vendoring. `--check` needs no sources: it
verifies what is committed.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MOONCAKES = ROOT / ".mooncakes" / "moonbit-community"
REPOS = ROOT / ".repos" / "moonbit-community"
VENDOR_ROOT = ROOT / "grammars" / "ts"

BROKEN = "e.to_string()"
FIXED = "Show::to_string(e)"

# (registry module, registry version, local directory)
GRAMMARS = [
    ("tree-sitter-c", "0.24.2", "c"),
    ("tree-sitter-c-sharp", "0.23.5", "c_sharp"),
    ("tree-sitter-cpp", "0.23.4", "cpp"),
    ("tree-sitter-go", "0.25.0", "go"),
    ("tree-sitter-java", "0.23.5", "java"),
    ("tree-sitter-javascript", "0.25.0", "javascript"),
    ("tree-sitter-json", "0.24.8", "json"),
    ("tree-sitter-php", "0.24.2", "php"),
    ("tree-sitter-python", "0.23.6", "python"),
    ("tree-sitter-rust", "0.24.0", "rust"),
    ("tree-sitter-typescript", "0.23.2", "typescript"),
]

# The tree-sitter runtime, and only the packages the bindings name.
#
# `treesitter/scanners` is needed by the four grammars with an EXTERNAL
# scanner (C#, C++, JavaScript, PHP). An import a binding does not name is an
# unused import, and an unused import is a warning -- and this tree carries
# no new ones.
MOON_PKG_BASE = """import {
  "moonbit-community/treesitter",
  "moonbit-community/treesitter/language",
}
"""

MOON_PKG_SCANNERS = """import {
  "moonbit-community/treesitter",
  "moonbit-community/treesitter/language",
  "moonbit-community/treesitter/scanners",
}
"""

README = """# Vendored `{module}@{version}`

The upstream package `{module}` from the Mooncakes registry, trimmed to the
files the scanner uses:

  binding.mbt            the `language()` entry points
  language*_tables.mbt   the embedded parser tables they decode

and PATCHED: upstream writes `e.to_string()` on a `CompactError` that carries
only a `Show` impl, and moonc 0.10 does not promote a trait method into a
method call. The line is now `Show::to_string(e)`.

The reason this is vendored at all is the publish path: the registry verifies
a published package by BUILDING it from source with the dependencies as
published, and a build with no patch step cannot compile the upstream
binding. See `scripts/vendor_grammars.py`.

Regenerate with:

    moon update && python3 scripts/vendor_grammars.py

Upstream licence: `LICENSE` in this directory.
"""


def patch_binding(text: str) -> str:
    """The one-line compatibility patch, applied idempotently."""
    return text.replace(BROKEN, FIXED)


def source_dir(module: str, version: str) -> Path | None:
    """Where the upstream package is, if it is on this machine.

    Two places, because the grammars are no longer dependencies of this
    module: the fetched `.mooncakes` copy (when they still are) and an
    explicitly fetched `.repos` copy.
    """
    for candidate in (MOONCAKES / module, REPOS / module / version):
        if candidate.is_dir():
            return candidate
    return None


def keep_files(source: Path) -> list[Path]:
    """The files a vendored grammar keeps."""
    out = [source / "binding.mbt"]
    out.extend(sorted(source.glob("language*_tables.mbt")))
    license_file = source / "LICENSE"
    if license_file.is_file():
        out.append(license_file)
    return out


def vendor(module: str, version: str, name: str, check: bool) -> list[str]:
    """Vendor one grammar. Returns the problems found."""
    problems: list[str] = []
    source = source_dir(module, version)
    target = VENDOR_ROOT / name
    if source is None:
        problems.append(
            f"{module}@{version}: not fetched (run `moon fetch "
            f"moonbit-community/{module}@{version}`)"
        )
        return problems

    files = keep_files(source)
    if not (source / "binding.mbt").is_file():
        problems.append(f"{module}: no binding.mbt at {source}")
        return problems

    binding_text = (source / "binding.mbt").read_text(encoding="utf-8")
    needs_scanners = "@scanners" in binding_text
    moon_pkg = MOON_PKG_SCANNERS if needs_scanners else MOON_PKG_BASE

    for path in files:
        raw = path.read_bytes()
        if path.name == "binding.mbt":
            text = patch_binding(raw.decode("utf-8"))
            if BROKEN in text:
                problems.append(f"{module}: the patch did not apply")
            raw = text.encode("utf-8")
        if check:
            dest = target / path.name
            if not dest.is_file():
                problems.append(f"{name}: missing {path.name}")
            elif dest.read_bytes() != raw:
                problems.append(f"{name}: {path.name} differs from the fetched copy")
        else:
            target.mkdir(parents=True, exist_ok=True)
            (target / path.name).write_bytes(raw)

    pkg_file = target / "moon.pkg"
    if check:
        if not pkg_file.is_file():
            problems.append(f"{name}: missing moon.pkg")
        elif pkg_file.read_text(encoding="utf-8") != moon_pkg:
            problems.append(f"{name}: moon.pkg differs from the expected imports")
    else:
        pkg_file.write_text(moon_pkg, encoding="utf-8", newline="\n")

    readme = target / "README.md"
    body = README.format(module=module, version=version)
    if check:
        if not readme.is_file():
            problems.append(f"{name}: missing README.md")
        elif readme.read_text(encoding="utf-8") != body:
            problems.append(f"{name}: README.md differs from the expected provenance")
    else:
        readme.write_text(body, encoding="utf-8", newline="\n")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true",
                    help="verify what is committed instead of writing it")
    args = ap.parse_args()

    problems: list[str] = []
    total = 0
    for module, version, name in GRAMMARS:
        problems.extend(vendor(module, version, name, args.check))
        target = VENDOR_ROOT / name
        if target.is_dir():
            size = sum(p.stat().st_size for p in target.iterdir() if p.is_file())
            total += size
            print(f"  {name:<12} {module}@{version}  {size:>9,} B")

    if problems:
        print("\nFAILED:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1

    mode = "CHECK" if args.check else "VENDORED"
    print(f"OK: {len(GRAMMARS)} grammar(s) {mode} ({total:,} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
