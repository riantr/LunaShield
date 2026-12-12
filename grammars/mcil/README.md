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

- **A parenthesized name this file never declared is an EXPRESSION, not a cast**
  (`parser.mbt`). `(NAME)` is a cast to a type from a header only when
  something follows it that the cast could apply to; `(NAME)` where an operand
  cannot follow is a parenthesized expression. The front end read every
  `(NAME)` as a cast, so a parenthesized name that the file never declared
  made the parser want an operand that was not there. MEASURED on
  `riantr/moonbit_openssh@0.2.4`: `verify_c/knownhosts_harness.c` has
  `memcmp((actual), (expected), (len))` in a macro body, and `V4_HASH` is a
  name from a header the file does not read, so `(V4_HASH)` was read as a
  cast -- and the whole file failed with "Unexpected token ',' at line 706".
  The cast is still a cast when an operand follows it: `(HANDLE)x` is one.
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
- **The `#if 0` block really does end at its `#endif`** (`lexer.mbt`). The entry
  above claimed that the nesting is counted, and the code did not: the block was
  skipped TWO lines at a time with the directive read from the SECOND one, so the
  `#endif` was skipped WITHOUT being counted, the nesting never reached zero, and
  **the rest of the file was swallowed as dead code** -- with no error about it.
  MEASURED: a file whose `#if 0` block ends on line 3 lost every line after it,
  and the front end reported nothing. The test that pinned the entry above could
  not see it: a file whose whole tail is swallowed produces no warnings, which is
  exactly what that test asserted. The rule that can see it is in
  `libs/lang-c/analyze_test.mbt` -- "the code after an #if 0 block is analysed" --
  and it puts an unchecked `malloc` AFTER the block, so a finding for it is the
  only thing that proves the tail was read.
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

The macro boundary is CLOSED -- but it is closed in the SCAN PATH and not in
the front end, and that is where it belongs. `libs/c-preproc` expands the
macros and removes the directives BEFORE either C front end reads the file:
the vendored MCIL front end here is still a pure parser, and the expansion
happens in the TEXT, so the MCIL front end and the vendored tree-sitter C
grammar read the SAME program and cannot disagree about it.

The expansion keeps the LINE COUNT of the file: the expansion goes on the
invocation's own line and the lines a directive or a continuation occupied are
emptied rather than removed. A report that says "line 189" has to mean line
189 of the file the user has, and that is the invariant this buys.

MEASURED on `riantr/moonbit_openssh@0.2.4` (68 C/H files): before it, **5**
of them failed to parse at all -- a macro that expands to a statement, read as
an unknown identifier followed by a parenthesised list -- and the other **63**
carried syntax errors from the tree-sitter grammar, whose ERROR nodes hide the
code around them from every rule. After it, **68** of **68** parse and **none**
carries a warning. The macro BODY is analysed too, which is more than the file
was analysed before.

What is still not supported, and it is a whole subsystem rather than a patch:
the platform C preprocessor (`gcc -E`, which this package's own
`preprocess.mbt` wraps) is not run. So a macro that lives in an INCLUDED
HEADER is not expanded, and a header that is not in the tree cannot be read.
MEASURED: the five files above define every macro they use, so the boundary
does not bite there, but it is a real limit and it is stated rather than
implied.

The macro boundary has a second shape, and it is worth stating because it
reads like a defect: a macro that stands where a DECLARATION SPECIFIER is
expected is an unknown identifier there, so the front end reads it as a type
name and then wants a `;`. MEASURED on `riantr/moonbit_openssl@0.1.0`:
`.ref/core/async/raw_fd/internal/raw_fd_test_util/stub.c` puts
`MOONBIT_FFI_EXPORT` in front of a function definition, and the front end
fails with "Expected ';', got '{'". The expansion closes that one too -- the
macro is expanded before the front end reads the file -- but a macro that
comes from a HEADER is still not expanded, so the shape survives there.

The fork is a package of THIS module -- `riantr/LunaShield/grammars/mcil`, with
no `moon.mod` of its own -- so it cannot collide with the upstream registry
package. The fork is used only by `libs/lang-c` for C IR/CFG analysis; no
upstream runtime behavior beyond syntax/API compatibility was changed.
