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
- **A statement's instructions carry its location in EVERY branch**
  (`cabs2cil.mbt`). The rule above was applied to the COMPUTATION branch and
  to the declaration branch, but the RETURN branch and the control-flow
  branches -- `if`, `while` and `for`, with its init expression, its init
  declaration, its condition and its update -- built their instruction lists
  without the stamp, so those instructions kept `unknown_location`. A
  finding that pointed at one landed on line 1 of the file, and the file it
  named was not the file the finding was about. MEASURED on
  `riantr/moonbit_PlatformIO@0.1.0`: `internal/nativemem/stub.c` returns
  `(int64_t)(uintptr_t)malloc(..)` and the `C009` finding was reported at
  line 1; in a sweep of 41 trees, **4** of the **51** findings pointed at
  line 1, and every one of them was an allocation inside a `return`.

- **A UTF-8 BOM is not code** (`lexer.mbt`). The BOM decodes to U+FEFF, and the
  lexer's fallback turns every unknown character into an identifier -- so the BOM
  became a stray name and the declaration that followed it was read as its
  continuation. MEASURED: a C file whose first three bytes are `EF BB BF` failed
  with "Expected ';', got '{'", and the same file without the BOM parsed.
- **The body of an `#if 0` is dead code** (`lexer.mbt`). The preprocessor never
  compiles it, so the front end must not analyse it either: the lexer skipped the
  directive LINE but parsed the block that follows it as live code. MEASURED on
  `riantr/moonbit_openssh@0.2.4`: `verify_c/bsd-sha2.h` keeps `__BEGIN_DECLS` and
  `__END_DECLS` inside such a block, the two bare identifiers were read as live
  code, and the whole file failed with "Expected ';', got end of file". The block
  now ends at the `#endif` that MATCHES it -- the nesting is counted -- and an
  `#else` or an `#elif` ends the dead part instead, because the condition is false
  and the `#else` branch is the live one.
- **The C11 `_Noreturn` specifier is accepted** (`cabs.mbt`, `parser.mbt`,
  `cabs2cil.mbt`). `_Noreturn` is a FUNCTION SPECIFIER: it goes in the declaration
  specifier list, in front of the return type. The lexer knew the token
  (`KwNoreturn`) but the parser had no branch for it, so the specifier list
  stopped there and the parser demanded a `;` where the return type started --
  the whole file failed to parse and the IR rules ran on nothing. MEASURED on
  `riantr/moonbit_openssl@0.1.0`: `.ref/core/async/internal/test_util/stub.c`
  declares `_Noreturn void moonbit_panic();` and the front end failed with
  "Expected ';', got KwNoreturn at line 23". It is carried across as the
  `noreturn` ATTRIBUTE of the function, because that is what
  `__attribute__((noreturn))` produces and what the CFG's fall-through check
  (`instr_falls_through`) reads -- it is not a type qualifier, so it does not
  belong to the type.

- **A `__declspec` in a BLOCK-SCOPE declaration is accepted** (`parser.mbt`).
  `__declspec(align(16)) CONTEXT ctx;` inside a function body opens the
  declaration's specifier list with an annotation. The token was already
  known and already handled in nine places -- the declaration's specifier
  list, the struct and union members, the struct field, the enumerator, the
  trailing attribute list, the pointer declarator, the parenthesised
  declarator, and the two label forms -- but the STATEMENT parser had no arm
  for it, and it is the statement parser that reads a local variable. So the
  front end failed with "Unexpected token
  KwDeclspec", and the whole file lost its IR analysis. MEASURED on
  `riantr/Workbuddy/moonbit_winappdbg`: `win32_shim.c` declares
  `__declspec(align(16)) CONTEXT ctx;` at line 509 and the front end failed
  there -- **730** lines of C, including the file's two `free` calls, got no
  `C009`/`C010` analysis. The annotation is carried in the specifier list as
  an attribute, the way `__attribute__` is; its MEANING (the alignment, the
  `dllexport`) is not modelled, because the analysis needs the structure of
  the code and not its layout.

Still not supported, and it is a whole subsystem rather than a patch: the
front end does **not** expand macros, and it does not run the C
preprocessor. A macro invocation that expands to a statement therefore fails
to parse (MEASURED on the same tree: `triple_check/c/ed25519.c`, whose
`F(0)` expands to `differentbits |= x[i] ^ y[i];`). Running the platform C
preprocessor would need a compiler and the right SDK headers on the machine
that runs the scan, and the front end's own `preprocess.mbt` is unused by
the scan path.

The macro boundary has a second shape, and it is worth stating because it
reads like a defect: a macro that stands where a DECLARATION SPECIFIER is
expected is an unknown identifier there, so the front end reads it as a type
name and then wants a `;`. MEASURED on `riantr/moonbit_openssl@0.1.0`:
`.ref/core/async/raw_fd/internal/raw_fd_test_util/stub.c` puts
`MOONBIT_FFI_EXPORT` in front of a function definition, and the front end
fails with "Expected ';', got '{'". Expanding that macro is the same missing
subsystem, not a separate patch.

That boundary reaches the TREE-SITTER C grammar too, and that grammar is a
different component: `grammars/ts/c` is the vendored community grammar, it
evaluates no condition, and it parses the body of an `#if 0` as live code. A
header that guards an old API with `#if 0` AND uses a macro as a statement --
`verify_c/bsd-sha2.h` uses `__BEGIN_DECLS` -- therefore still reports a
`syntax error` from THAT parser. MEASURED: the same file with the `#if 0`
removed and nothing else changed fails in BOTH parsers, so what is left is the
macro boundary and not the dead-code one.

The fork is a package of THIS module -- `riantr/LunaShield/grammars/mcil`, with
no `moon.mod` of its own -- so it cannot collide with the upstream registry
package. The fork is used only by `libs/lang-c` for C IR/CFG analysis; no
upstream runtime behavior beyond syntax/API compatibility was changed.
