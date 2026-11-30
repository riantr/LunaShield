# Vendored `tree-sitter-typescript@0.23.2`

The upstream package `tree-sitter-typescript` from the Mooncakes registry, trimmed to the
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
