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

A second local change is in the ASI scanner (`scanner.mbt`). Upstream removes the
automatic semicolon whenever a line starts with `!` followed by `(`, `!` or `=`. The `=`
case is right: `!=` is a BINARY operator, so an expression on one line and `!= b` on the
next is one expression and the semicolon must not be inserted. The `(` and `!` cases are
wrong: `!(x)` and `!!(x)` are PREFIX expressions, so a line that starts with one is a
statement of its own.

Upstream keeps the semicolon OUT, which glues the line to the previous one. That is
harmless when the previous token can be called -- `f` on one line and `!(args)` on the
next then reads as the apply-operator call `f!(args)` -- and a SYNTAX ERROR when it
cannot. MEASURED on `riantr/moonbit_openssh@0.2.4`: `src/keyfile/public.mbt` ends a
function with a bare `!(...)` after a `match` block, and the whole file was reported as
`src/keyfile/public.mbt:482:3 syntax error` and left unanalysed.

The MoonBit compiler is the authority here, and it splits the two. MEASURED with
`moon check` on a two-line package: `f` on one line and `!(1)` on the next is reported
as "`f` -- this expression has type (Int) -> Int raise, its value cannot be implicitly
ignored", so `f` is a statement of its own and `!(1)` is the next one; the same holds
for `!!(1)`. The local patch therefore removes the semicolon only for `=` and inserts it
for `(` and `!`, which is what the compiler does.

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
