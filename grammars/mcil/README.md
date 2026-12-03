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

Behavioural patches, all measured:

- **An unknown type name is an opaque type** (`lexer.mbt`, `parser.mbt`,
  `cabs2cil.mbt`). The front end learns a typedef name from the file that
  declares it, and the lexer skips an `#include` line with the rest of the
  directive -- so a typedef that lives in a header was unknown, and the
  declaration failed: "Expected ';', got identifier 'st'". MEASURED on
  `riantr/moonbit_openssh@0.2.4` (68 C/H files): **60** of them failed that
  way, so the C IR rules ran on nothing. The analysis needs the STRUCTURE of
  the code,
  not its types, so an identifier in a type position is now taken as an
  opaque type and registered; the lookahead (`T v;` / `T *v;` against
  `v = 1;`) is what tells a declaration from an expression.
- **A `#define` that ends with a backslash continues onto the next line**,
  and the continuation line belongs to the directive (`lexer.mbt`). Without
  that, the body of a multi-line macro was parsed as C code -- MEASURED on
  the same tree: `triple_check/chacha/chacha.c` failed with "Expected ')',
  got LtLt" on the macro's own shift operator.
- **A token's location is the place the token STARTS** (`lexer.mbt`,
  `parser.mbt`). The lexer recorded the position BEFORE it skipped the
  whitespace, so every token that starts a line carried the line the
  PREVIOUS token ended on -- and a finding that pointed at an instruction
  landed on the line ABOVE its own statement. MEASURED on the same tree: a
  `malloc` on line 11 was reported on line 10, a `free` on line 4 on line 3.
  The byte offset was off by the same amount.
- **An IR instruction carries the location of its statement**
  (`cabs2cil.mbt`). The CIL IR kept `unknown_location` on its instructions
  -- the conversion does not thread the C source's positions through the
  expression converter -- so a finding would have landed on line 1 of the
  file, which is not a place a reader can act on. Every instruction of a
  statement belongs to that statement, so the statement's location is the
  right one.

Still not supported, and it is a whole subsystem rather than a patch: the
front end does **not** expand macros, and it does not run the C
preprocessor. A macro invocation that expands to a statement therefore fails
to parse (MEASURED on the same tree: `triple_check/c/ed25519.c`, whose
`F(0)` expands to `differentbits |= x[i] ^ y[i];`). Running the platform C
preprocessor would need a compiler and the right SDK headers on the machine
that runs the scan, and the front end's own `preprocess.mbt` is unused by
the scan path.

The fork is a package of THIS module -- `riantr/LunaShield/grammars/mcil`, with
no `moon.mod` of its own -- so it cannot collide with the upstream registry
package. The fork is used only by `libs/lang-c` for C IR/CFG analysis; no
upstream runtime behavior beyond syntax/API compatibility was changed.
