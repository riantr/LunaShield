# MoonBit grammar binding

This directory contains the vendored MoonBit binding used by the scanner:

- `grammar.json`: upstream `moonbitlang/tree-sitter-moonbit` grammar with one local patch.
- `language_tables.mbt`: compact parse tables generated from `grammar.json`.
- `scanner.mbt`: port of upstream `src/scanner.c` (external tokens, ASI, multiline strings).
- `binding.mbt`: loads the tables and installs the scanner.

## Local patch

Upstream `package_identifier` only accepts `_`, Unicode identifier characters and `/`
after the leading `@`. MoonBit package names in this project use hyphens
(`@source-file`, `@query-engine`, `@lang-registry`), so the continue class is
extended with `-`:

```text
@[_\\p{XID_Start}\\/][_\\p{XID_Continue}\\/-]*
```

Without this patch every qualified call, constant or pattern with a hyphenated package
name produces a `syntax error` warning, even though the tree remains usable.

A second local change normalizes `!(...)` to `not(...)` in `scanner.mbt`. Upstream's
ASI scanner treats `!(` as a fallible-call marker and suppresses the semicolon after
`if` / `while` / `for` blocks, so a statement starting with `!(` after such a block
fails to parse. `not(...)` is the equivalent prefix operator and avoids the ambiguity
without changing scanner state semantics.

A third local change makes the ASI scanner accept a CRLF line ending. The
automatic-semicolon branch skips blanks with `iswblank` -- space and tab only -- and
then requires the next character to be `\n`. On a CRLF checkout the next character is
`\r`, so the branch bails out, no automatic semicolon is inserted, the following line is
glued to the current one, and the file reports a `syntax error` that is not in the
source. The fix skips `\r` the same way the LF path skips the indentation before the
newline.

MEASURED 2026-12-02 on `riantr/moonbit_doubleML@0.158.0` (247 `.mbt` files, all CRLF):
before the patch 245 of 247 files reported parse errors, 1138 warnings in total, and
every MoonBit rule was effectively dead -- the trees were broken, so the rules matched
nothing. After the patch the same tree reports **0 warnings** and all 247 files parse.

This is not a cosmetic warning count. A CRLF checkout is the normal state of a Windows
clone, and on such a tree the scanner silently reports "no MoonBit findings" while
having read broken trees. The `try { ... }` block form and `catch { pat => expr }` are
supported by this grammar; a bare `try { ... }` with no `catch` clause is not.

## Regenerating

The generator lives in `p0-spike/moonbit-grammar/bin`. From that directory:

```sh
mkdir -p out
moon run --target native bin
```

The tool writes `out/language_tables.txt`. Wrap it into `language_tables.mbt` as
96-character lines prefixed with `#|`, keeping the generated header, then copy the
file to both `p0-spike/moonbit-grammar/pkg/language_tables.mbt` and this directory.

Run `moon run --target native verify` in the spike afterwards; the corpus includes a
hyphenated-package regression case.
