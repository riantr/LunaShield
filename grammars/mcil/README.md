# Vendored MCIL fork

Source: `Lampese/MCIL@0.1.1` (MIT, https://github.com/Lampese/MCIL).

This is a minimal local fork adapted to the current MoonBit toolchain
(`moonc v1.0.0-rc1+3c0520448`). Only `src/cil` and `src/frontc` are kept;
upstream test data and the `ext` package are intentionally excluded.

Applied patches:

- `moon.mod.json` / `moon.pkg.json` migrated to `moon.mod` / `moon.pkg`.
- Pinned `moonbitlang/async` to `0.22.10` (same version as the main workspace).
- Added explicit `moonbitlang/core/hashset` imports.
- Rewrote legacy `for ... else` loops to explicit post-loop expressions.
- Rewrote legacy `suberror X String` declarations to constructors with positional payloads.
- Replaced auto-promoted `to_string()` calls with `Show::to_string(...)`.

Module name is `sast/mcil` so it cannot collide with the upstream registry package.
The fork is used only by `libs/lang-c` for C IR/CFG analysis; no upstream
runtime behavior beyond syntax/API compatibility was changed.
