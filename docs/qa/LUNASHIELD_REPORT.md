# QA rounds, LunaShield side — what was reported, what was measured, what changed

This file is the ledger of the QA rounds that came from **outside** this
project. Each round is its own section below, with its own date, its own
corpus, and its own verdicts.

The rule of every round is the same: **a number is a claim about a tree**, and
the tree is named before the number is written. A registry package, a git
checkout, and a checkout in another line-ending shape are three trees, and
their counts are not interchangeable.

---

# The openssl round, LunaShield side — what was reported, what was measured, what changed

**Date:** 2026-12-04.
**Corpus:** `riantr/moonbit_openssl@0.1.0` — a local checkout at
`D:\src\MiniMax\Projects\MoonBit\moonbit_openssl`.
**Tool:** this tree, **0.4.6** plus the repair this document describes.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

This is the record of the LunaShield half of a report that came from
**outside** the project. The report named five things about this scanner:
the skipped files, the size limit, the taint default, the way it was run,
and the parse warnings. **Two** of them were defects in this scanner and
are fixed here; three are not, and the reasons are written down rather
than argued about.

---

## 1. What was reported, and what the measurement says

| the report | the measurement | the verdict |
| --- | --- | --- |
| **417** skips: **416** `unregistered-language` (its own examples are `moon.mod`, `AGENTS.md`, `MODULES.md`, each package's `moon.pkg`) and **1** `too-large` (`vectors/nist_test.json`) | **424** skips on the tree as it stands: **423** `unregistered-language` and **1** `too-large` | **TRUE, and the tree has moved** — the tree is not a git checkout, so the difference cannot be diffed; it now carries `evidence/` and `tools/` directories whose **14** files are all in the skip list |
| the §8 table gives ONE number per reason, so 423 files are one number | the 423 files are **twelve** extensions, and **not one** of them is a source file in a language the scanner does not know | **A DEFECT — fixed: §8 now breaks the group down by extension** |
| the size limit cannot be raised, so `vectors/nist_test.json` is lost from the scan | the limit was a **constant inside the scanner** (`DEFAULT_MAX_BYTES`), with no switch anywhere | **A DEFECT — fixed: `--max-bytes`** |
| the report's §1 says `Taint mode | off` | `off` is the **documented default** and `--taint off\|report\|strict` exists | **NOT A DEFECT** — see §4 |
| the reproduction is `scan . --format markdown --out <dir>`, and `moonx` cannot pass those options | `moonx` runs the published WASM artifact and cannot pass **any** option to it | **NOT FIXABLE HERE** — it is the toolchain's interface, not this scanner's; see §4 |
| **11** parse warnings, all in `.ref/core/**/*.c` | they are the MCIL front end's known **macro-boundary** failures, and they are in a **vendored dependency** | **RECORDED** — the README already states what the front end cannot do; see §4 |

---

## 2. The skips, counted by extension

The reason table answers **how many** files were skipped. It did not answer
**what they were**, and on this tree that is the whole question: a number
like "423 files of `unregistered-language`" cannot be read, because the
tree's own metadata (`moon.mod`, `moon.pkg`, `pkg.generated.mbti`) and a
source file in a language the scanner does not know are not the same kind
of skip. Only the second is a gap in the scan.

MEASURED on the tree as it stands, with the default limit:

| the reason | files |
| --- | ---: |
| `unregistered-language` | **423** |
| `too-large` | **1** |
| **total skipped** | **424** |
| files scanned | **1,611** |

And the 423, by extension — this is §8.1, printed by the scanner on the
tree, verbatim:

```text
### 8.1 What the unregistered-language files are

| Extension | Files | Examples |
| --- | ---: | --- |
| pkg | 144 | `bn/moon.pkg`, `md/moon.pkg`, `kdf/moon.pkg`, `rsa/moon.pkg`, `ssl/moon.pkg`, `asn1/moon.pkg`, `hmac/moon.pkg`, `x509/moon.pkg` |
| mbti | 143 | `bn/pkg.generated.mbti`, `md/pkg.generated.mbti`, `kdf/pkg.generated.mbti`, `rsa/pkg.generated.mbti`, `ssl/pkg.generated.mbti`, `asn1/pkg.generated.mbti`, `hmac/pkg.generated.mbti`, `x509/pkg.generated.mbti` |
| md | 109 | `AGENTS.md`, `MODULES.md`, `findings.md`, `.ref/core/AGENTS.md`, `.ref/core/README.md`, `.ref/core/CHANGELOG.md`, `.ref/mb-hash/README.md`, `.ref/core/CONTRIBUTING.md` |
| txt | 6 | `evidence/qa/_tree-after.txt`, `evidence/verify-modules.txt`, `evidence/qa/_tree-before.txt`, `evidence/qa/_mbt-hash-after.txt`, `evidence/qa/_mbt-hash-before.txt`, `.ref/core/test/__snapshot__/test.txt` |
| log | 5 | `evidence/qa/lunaflow.log`, `evidence/qa/fmt-check.log`, `evidence/qa/lunashield.log`, `evidence/qa/static_analysis.log`, `evidence/qa/lunashield-tools.log` |
| (none) | 4 | `.ref/core/NOTICE`, `.ref/core/LICENSE`, `.ref/core/double/__snapshot__/pow`, `.ref/core/test/__snapshot__/test_output` |
| html | 3 | `.ref/core/diff/__snapshot__/hunk.html`, `.ref/core/diff/__snapshot__/word_diff.html`, `.ref/core/diff/__snapshot__/real_world.html` |
| pyc | 3 | `tools/__pycache__/moonfmt.cpython-313.pyc`, `tools/__pycache__/gen_rsa_vectors.cpython-313.pyc`, `tools/__pycache__/gen_cipher_vectors.cpython-313.pyc` |
| mod | 2 | `moon.mod`, `.ref/core/moon.mod` |
| toml | 2 | `.ref/core/_typos.toml`, `.ref/core/licenserc.toml` |
| jsonl | 1 | `.ref/core/symbols.jsonl` |
| ps1 | 1 | `tools/verify-modules.ps1` |
```

**Not one of the 423 is a source file.** They are package manifests
(`moon.pkg`), generated interface files (`pkg.generated.mbti`),
documentation, logs and snapshots: files the scanner is not supposed to
read. So the gap in the scan on this tree is **zero**, and before this
round the report could not say that — it said "423", and "423" reads like a
lot of unread code.

The rule for the extension is the one `source-file` already uses to decide
a file's language: the part after the file's **last** dot, lower-cased, and
`(none)` for a file with no dot in its name (or a dotfile). The two answers
must agree, so the report's table and the scanner's decision are the same
rule.

---

## 3. The size limit

**Before:** `DEFAULT_MAX_BYTES` was a constant inside the scanner
(`8 * 1024 * 1024` = **8,388,608** bytes). Nothing on the command line
could change it, so a file above it was skipped as `too-large` and the
reader could do nothing but be told which files were lost.

MEASURED on this tree: `vectors/nist_test.json` is **18,009,307** bytes, so
at the default limit it is skipped and **not** scanned.

**After:** the limit is a **setting**. `ScanConfig` carries `max_bytes`,
`default_config` fills it with the same 8 MiB, and `--max-bytes` raises it:

```sh
scan.exe <tree> --max-bytes 20000000 --format json --out <dir>
```

MEASURED, the same tree with the same command and the limit raised past the
biggest skipped file:

| | the default limit | `--max-bytes 20000000` |
| --- | ---: | ---: |
| files scanned | **1,611** | **1,612** |
| files skipped | **424** | **423** |
| of those, `too-large` | **1** | **0** |

The file that was lost is in the scan, and the file count is the proof: one
more file read, one fewer skip, and the `too-large` reason is gone from the
report.

The number is defined **once**: `config` owns `DEFAULT_MAX_BYTES`, and
`source-file` publishes the same constant under its own name by referring
to that one, so the two cannot drift apart. The daemon's request parser
reads `max_bytes` too, so the resident scanner and the command line agree.

**A value that does not fit is an argument error, not a wrapped number.**
The limit is an `Int32` and it is compared with a file size, so a value
that does not fit would wrap: the scanner would be handed a limit the user
never wrote, and `0` or a negative one would change what the scanner does
with every file. `--max-bytes 99999999999` exits **2**.

**The published interface grows, additively.** `config` publishes one new
constant and one new field; `source-file`'s own `DEFAULT_MAX_BYTES` keeps
its name and its value, so nothing a consumer can see breaks.

---

## 4. The three that are not defects

**`Taint mode | off` is the default, and the default is a decision.** The
taint analysis is off unless a run asks for it, so every invocation that
existed before keeps its output byte for byte, and `--taint report` and
`--taint strict` are there for the runs that want it. The report states
the mode in §1 so a reader knows which analysis was in effect. Nothing to
fix.

**`moonx` cannot pass options, and that is the toolchain's interface.**
The published artifact is the WASM one, `moonx` runs it, and every option
the report lists — `--help`, `--json`, `--taint`, and now `--max-bytes` —
turns into "cannot locate source for target". So the fix in §3 is
reachable from the scanner's own command line and **not** through `moonx`.
That is worth saying out loud rather than leaving a reader to discover it:
the flag exists, and the way the toolchain runs published modules cannot
use it.

**The 11 parse warnings are the front end's known limit, in vendored
code.** They are all in `.ref/core/**/*.c`, they are the **macro boundary**
the README documents (a macro that expands to a statement is a missing
subsystem, not a patch), and they are in a copy of `moonbitlang/core` that
the module under scan vendored. A scan that reads a vendored dependency
reads its C files too; `--exclude .ref` keeps a vendored tree out of the
scan, and that flag existed before this round — the toolchain's interface
is what cannot reach it.

---

## 5. What is pinned, and how it can fail

| the change | the pin |
| --- | --- |
| the limit is in the configuration, and the default is 8 MiB | `libs/config/config_test.mbt` — "defaults: the per-file size limit is in the configuration" |
| the number is defined once | `libs/source-file/source_file_test.mbt` — "the published default is the configuration's default, so the two agree" |
| the report groups the `unregistered-language` files by extension | `libs/report/markdown_test.mbt` — "markdown: the unregistered-language files are counted by extension", and "a tree with nothing unregistered has no 8.1" |
| the limit can be raised, and the default still skips the big file | `tests/cram/scan.md` — end-to-end cases |
| an invalid `--max-bytes` is an argument error | `tests/cram/scan.md` — exit **2**, for `0` and for a value that does not fit an `Int32` |

The warning baseline is unchanged: **330** warnings and **0** errors on
`native` and on `wasm`, **11** on `js` and **10** on `wasm-gc` — the same
four numbers as before the change, measured on all four backends. The
import that `source-file` needs for the one number it reads from `config`
is guarded with the file that uses it, so the backends without that file
do not carry an unused import.

---

## 6. Reproduce

```sh
# the scanner
moon build --target native apps/scan

# the skips, at the default limit
_build/native/debug/build/apps/scan/scan.exe \
  D:/src/MiniMax/Projects/MoonBit/moonbit_openssl \
  --format json --out _build/qa/openssl_default --fail-on never
node scripts/qa/measure_skips.mjs _build/qa/openssl_default/findings.json

# the same tree with the limit raised past the biggest skipped file
_build/native/debug/build/apps/scan/scan.exe \
  D:/src/MiniMax/Projects/MoonBit/moonbit_openssl \
  --max-bytes 20000000 \
  --format json --out _build/qa/openssl_raised --fail-on never
node scripts/qa/measure_skips.mjs _build/qa/openssl_raised/findings.json

# the gate
bash scripts/verify.sh
```

---

# The doubleML round, LunaShield side — a tree with no findings, and the claims that say so

**Date:** 2026-12-06.
**Corpus:** `riantr/moonbit_doubleML` — the registry package
`0.158.0` and `0.164.71`, and the git checkout of the repository
`https://gitee.com/ren-yongxiang/moonbit_doubleml.git` at tags `v0.158.0`
and `v0.164.71`.
**Tool:** this tree, **0.4.6** — the published `0.4.6` artifact, and the
published `0.4.0`, `0.4.2` and `0.4.5` artifacts for the claims that name
them.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

This round was not a report from outside the project: it was the request to
**use this scanner on `moonbit_doubleML`** and say what it finds. The corpus
is a numerical library in MoonBit with a large Python verification harness,
so it is a good tree for a scanner that has to tell a MoonBit library apart
from the scripts that check it — and it is the tree the README's own claims
about the MoonBit grammar and about false positives are measured on.

---

## 1. The trees, named before the numbers

Five trees carry numbers in this round, and they are **not** the same tree.

| the tree | what it is | files | `.mbt` | `.py` | line endings |
| --- | --- | ---: | ---: | ---: | --- |
| `0.164.71` **package** | the registry package, as a user gets it | **223** | **220** | **0** | LF |
| `0.164.71` package, CRLF twin | the same bytes with every file converted | **223** | **220** | **0** | CRLF in 223/223 |
| `v0.164.71` **checkout** | the working tree a reader makes | **986** | **265** | **329** | LF — the repository pins `eol=lf` |
| `v0.158.0` **package** | the registry package of the version the README cites | **221** | **218** | **0** | LF |
| `v0.158.0` **checkout** | the tree the README's claims are about | **504** | **247** | **36** | **CRLF in 247/247** |

The two checkouts are different trees, and the difference is not cosmetic:
the **current** repository pins its line endings with a `.gitattributes`
(`*.mbt text eol=lf` and the rest), added in the very commit that is
`v0.164.71`, so a Windows clone today is **LF**. At `v0.158.0` that file did
not exist, so a Windows clone was **CRLF** — and that CRLF checkout was
reproduced here from the repository itself, with `247` of `247` `.mbt` files
carrying CRLF.

The counts reconcile on every tree: the `v0.164.71` checkout's **607** scanned
files are its **265** `.mbt`, **329** `.py` and **13** `.json`; the
`v0.158.0` checkout's **285** are its **247** `.mbt`, **36** `.py` and **2**
`.json`.

---

## 2. What was measured

| the tree | the scanner | scanned | skipped | raw hits | findings | warnings |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0.164.71` package | this tree | **220** | 3 | **0** | **0** | **0** |
| `0.164.71` package, CRLF twin | this tree | **220** | 3 | **0** | **0** | **0** |
| `0.164.71` package | published 0.4.6 | **220** | 3 | **0** | **0** | **0** |
| `0.164.71` package, CRLF twin | published 0.4.6 | **220** | 3 | **0** | **0** | **0** |
| `v0.164.71` checkout | this tree | **607** | 379 | **8** | **8** | **0** |
| `v0.164.71` checkout | published 0.4.6 | **607** | 379 | **8** | **8** | **0** |
| `v0.164.71` checkout, CRLF shape | this tree | **607** | 380 | **8** | **8** | **0** |
| `0.158.0` package | published 0.4.5 | **218** | 3 | **0** | **0** | **0** |
| `0.158.0` package | this tree | **218** | 3 | **0** | **0** | **0** |
| `v0.158.0` checkout (CRLF) | this tree, published 0.4.6, published 0.4.5 | **285** | 220 | **1** | **1** (medium) | **0** |
| `v0.158.0` checkout (CRLF) | published 0.4.2 | **285** | 220 | **15** | **15** (14 low, 1 medium) | **0** |
| `v0.158.0` checkout (CRLF) | published 0.4.0 | **285** | 220 | **15** | **15** (14 low, 1 medium) | **1138** |

Three of those rows are the same tree under the same scanner and they agree
**byte for byte**: the published `0.4.6` artifact and this tree's build
report the same eight findings, with the same fingerprints, and the LF
checkout and its CRLF shape report the same eight findings with the same
fingerprints. The CRLF shape reads **380** skips against the checkout's
**379** because a worktree carries its `.git` as a **file** and a clone
carries it as a **directory** that is never descended into — one more
extension-less file, one more skip.

---

## 3. Every claim the README makes about this corpus, reproduced

| the README says | the measurement | the verdict |
| --- | --- | --- |
| the published **0.4.5** artifact reports **0** parse warnings on the CRLF checkout and all **247** files parse | **0** warnings; **247** of **247** `.mbt` files parsed | **TRUE** |
| the published **0.4.0** artifact reports **1,138** warnings across **245** files on that tree | **1138** warnings across **245** distinct files, every one of them a `.mbt` | **TRUE** |
| the published **0.4.2** artifact reports **15** findings there, **14** of them `PY010` and one `PY009` | **15** findings: `PY010` × **14**, `PY009` × **1** | **TRUE** |
| the published **0.4.5** artifact reports **1** on that same checkout, the MD5 fingerprint | **1** finding: `PY009`, medium, `_verify/dupcheck.py:87` | **TRUE** |
| the registry package of that version is a different tree — **218** `.mbt`, no Python — and the published 0.4.5 reports **0** findings on it, as does this tree's 0.4.6 build | **218** scanned, **0** findings, **0** warnings, on both | **TRUE** |
| the CRLF checkout is "the shape a Windows clone with `core.autocrlf=true` produces" | true **at `v0.158.0`**, where the tree has no `.gitattributes`; the repository has since pinned `eol=lf`, so a clone of `v0.164.71` is LF | **TRUE for the tag the claim names** — and the shape it describes has since been pinned away |

---

## 4. The eight findings on the current tree, one by one

**All eight are in `_verify/` — the repository's own verification scratch.
Not one is in a library source.** That is the first thing a reader of this
corpus needs to know: a scan of `moonbit_doubleML` measures its QA harness,
not the library.

| the finding | the source | the verdict |
| --- | --- | --- |
| `PY005` `_verify/_selfcheck.py:84` | `subprocess.run(cmd, cwd=cwd, shell=True, ...)` where `cmd` is a **parameter** of the helper `sh(cmd, ...)` | **TRUE POSITIVE** — the command is a variable, which is the shape the rule names |
| `PY005` `_verify/mut_v1440_plr_nu2.py:65`, `mut_v1450_lplr_warn.py:63`, `mut_v1460_didcs_mhat.py:67` | `subprocess.run("moon test --target native --filter *plr_sensitivity*", ..., shell=True, ...)` — a **literal** command | **FALSE POSITIVES** — nothing can be injected into a string that is already fixed; the rule matches the keyword argument `shell=True`, not the command |
| `PY001` `_verify/_verify_contract_selfcontained_1650.py:162`, `_verify/_verify_tutorial_claims_1650.py:134`; `PY002` `_verify/_verify_dryrun_teeth_1650.py:1147` | `eval(compile(ast.Expression(node.value), "<scan>", "eval"), ns, {})`, `eval(tok.string)`, `exec(compile(ast.Module(body=[fn], ...)), ns)` — the evaluated text is an **AST the verifier parsed out of the repository's own sources** | **FALSE POSITIVES** — the code under evaluation is the code being checked, not input from outside |
| `PY009` `_verify/dupcheck.py:87` | `hashlib.md5(block.encode()).hexdigest()` — a **content fingerprint** for duplicate detection | the **accepted** one, already written down in the README: no rule on this evidence can tell a content fingerprint from a password digest |

So: **one** true positive, **six** false positives against the rules' own
stated intent, **one** accepted finding, and **zero** findings in the library
that the corpus exists to ship.

Two limits of the rule pack are visible here, and **no code changed in this
round** — the pack is generated, so changing a rule means editing
`scripts/gen_rulepack.py` and regenerating, and that is a decision for the
maintainer:

1. `PY005` matches `(keyword_argument name: (identifier) value: (true))`, so
   it fires on **`shell=True` whatever the command is**. A literal command and
   a variable command are the same finding; the rule cannot tell them apart.
2. `PY001` and `PY002` match the **call**, not the provenance of the
   argument, so `eval`/`exec` of an AST the program parsed itself is reported
   the same as `eval` of a request body.

Both are the same class of limit the README already states for `PY009` and
`PY010`: a pattern is not a proof.

---

## 5. The CRLF question, one more time

The MoonBit grammar patch that makes a CRLF checkout parse shipped in 0.4.1,
and this round tested it twice more, on trees that are not the tree the
patch was first measured on:

* the `0.164.71` **package** converted to CRLF — **0** warnings, **0**
  findings, identical to the LF package;
* the `v0.164.71` **checkout** in the CRLF shape it had before the
  repository pinned `eol=lf` — **0** warnings, and the same **8** findings
  with the same fingerprints as the LF checkout.

In that CRLF shape **252** of the checkout's **265** `.mbt` files carry CRLF
and **45** of its **329** `.py` files do; the **13** `.mbt` files left LF are
all under `_verify/`, which the converter kept as byte records — a rule
**broader** than the repository's own `-text` rules, so the shape is a mixed
one, and a mixed tree is the harder case, not the easier one.

---

## 6. Reproduce

```sh
# the scanner
moon build --target native apps/scan

# the registry package of the current version
moon fetch riantr/moonbit_doubleML@0.164.71
_build/native/debug/build/apps/scan/scan.exe \
  .repos/riantr/moonbit_doubleML/0.164.71 \
  --format json --out _build/qa/dml_pkg --fail-on never

# the checkout, and the CRLF shape it had before the repository pinned eol=lf
git -c core.autocrlf=true clone --depth 1 \
  https://gitee.com/ren-yongxiang/moonbit_doubleml.git _build/qa/dml_checkout
_build/native/debug/build/apps/scan/scan.exe \
  _build/qa/dml_checkout \
  --format json --out _build/qa/dml_checkout --fail-on never

# the published artifact, on the same tree
moonx riantr/LunaShield@0.4.6 <tree> --format json --out <dir> --fail-on never

# the published artifacts the README's claims name, on the v0.158.0 CRLF checkout
git -c core.autocrlf=true clone --depth 1 --branch v0.158.0 \
  https://gitee.com/ren-yongxiang/moonbit_doubleml.git _build/qa/dml_158
moonx riantr/LunaShield@0.4.0 _build/qa/dml_158 --format json --out _build/qa/dml_040 --fail-on never
moonx riantr/LunaShield@0.4.2 _build/qa/dml_158 --format json --out _build/qa/dml_042 --fail-on never
moonx riantr/LunaShield@0.4.5 _build/qa/dml_158 --format json --out _build/qa/dml_045 --fail-on never

# the gate
bash scripts/verify.sh
```

---

# The qoder corpus round, LunaShield side — 43 trees, 50 findings, and the two defects the sweep found

**Date:** 2026-12-06.
**Corpus:** `D:\src\qoder\Projects` — **43** directories: **42** projects
(**40** `moonbit_*`, `LesionAnalysis`, `moon_VMProtect`) and one probe
directory, `.rtsan_probe`. `moonbit_Kata` is empty.
**Tool:** this tree, native. The **baseline** sweep is the released scanner
(the build at `c401cda`, which is the published `0.4.6` behaviour), and the
**after** sweep is this tree's build with the two fixes of this round — and
neither fix is released yet.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

This round was not a report from outside the project. It was the request to
**scan every project under one directory and use the result to improve the
scanner**. So it has two halves and both are written down here: what the
sweep found on the trees, and what changed in the scanner because of it.

---

## 1. The corpus is 43 trees, not one

The scanner reads the **root-level** `.gitignore` and `.sastignore` and
nothing else, so one scan of `D:\src\qoder\Projects` would ignore every
project's own ignore file and count its ignored files as skips. Every
project was therefore scanned **on its own**, with the same working
directory in both sweeps, so the `path` field of a finding is the same in
both and a diff of the two reports is a diff of the **analysis** and not of
the machine.

---

## 2. What was measured

| the sweep | scanned | skipped | raw hits | findings | parse warnings |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | **1173** | **2082** | **203** | **51** | **129** (18 files) |
| after the two fixes | **1173** | **2082** | **201** | **50** | **129** (18 files) |

The **scanned**, **skipped** and **warning** counts are identical, and that
is the point: neither fix changes what the scanner reads, only what it says
about what it read.

The warnings by extension are **`.c` 122**, **`.mbt` 6**, **`.h` 1**. The
three `.mbt` files that fail are `moonbit_CppDepend/examples/moonbit_demo/
core/types.mbt`, `moonbit_DeepSource/tests/fixtures/issues/main.mbt` and
`moonbit_PumaScan/testdata/broken.mbt` — the last two are **deliberately
broken** fixtures of their own projects. The third one is the subject of
section 5.

---

## 3. Every finding, one by one

**50 findings** after the fixes, and every one of them was read in its
source. The table is the whole corpus.

| the rule | how many | what they are | the verdict |
| --- | ---: | --- | --- |
| `MB008` | **14** | "FFI boundary: external C linkage" — a marker of where a MoonBit package calls C | **not a vulnerability claim** — the rule's stated purpose |
| `C006` | **13** | `fopen(<a variable>, ..)` | **false positives** — the path is computed by the program itself (`name`, `path`, `cpath`, `argv[1]`), not attacker-controlled |
| `C009` | **6** | an allocation with no null check at all | **true positives** — `moonbit_Firejail/tools/fjtest.c:70`, `moonbit_Firejail/tools/installfilter.c:60`, and the `internal/nativemem/stub.c` of the four sanitizer projects |
| `MB001` | **6** | `@process.run(<a variable>, ..)` | **false positives** — a build tool running a tool it built, or `git` with fixed arguments |
| `JS001`, `JS006`, `PY001`, `PY005`, `PY009` | **6** | `eval(userInput)`, `subprocess.run(.., shell=True)`, `hashlib.md5(..)`, a hardcoded AWS key | **true positives, by design** — every one of them is in a file whose purpose is to be vulnerable (`moonbit-semgrep/tests/fixtures/sample.py`, `moonbit-Snyk/examples/vulnerable-npm/app.js`) |
| `MB002` | **2** | `@fs.read_file(<a variable>)` | **false positives** — a scanner reading the file it was told to scan |
| `MB004` | **2** | `@crypto.md5(..)` | **false positives** — inside a **vendored dependency's** test files (`.repos/moonbitlang/x/0.5.7/crypto/*_test.mbt`), not the project's own code |
| `C003` | **1** | `strcpy(copy, pattern)` | **false positive** — `copy` is `malloc(strlen(pattern) + 1)` on the line above, so the buffer is exactly the right size |

So, of the **36** findings that claim a vulnerability (the `MB008` markers
are not claims), **24 are false positives**, 6 are true positives in the
scanned code and 6 are true positives in files written to be vulnerable.

**This is a measurement of one corpus, and the corpus is a hard case**: it is
mostly ports of security tools — AFL, Firejail, the sanitizers, Snyk,
Semgrep — so it is full of `fopen`, `malloc`, `exec` and `md5` written by
people who know what they are doing. It is not a representative sample of
application code, and the numbers above are not a false-positive rate for
the rule pack in general. What they are is a **count of the wrong answers
on 1173 files**, and they say which rule produces them.

---

## 4. The two defects this round found, and what changed

### 4.1 `C009` did not read a negated null guard

**MEASURED on `riantr/moonbit_PlatformIO@0.1.0`:** `process/native.c` writes

```c
  WCHAR *quoted = (WCHAR *)malloc(capacity * sizeof(WCHAR));
  if (!quoted) return NULL;
```

and the rule reported it as an unchecked `malloc`. For a pointer, `!p` **is**
the null check — the same check written the other way round — and it is the
commonest way a C file tests an allocation. The rule read `p == NULL` and
`0 == p`, but not `!p`, so a checked allocation was reported as unchecked.

The README already promised the opposite: "a `NULL` comparison on a path
that reaches the use cancels the finding". A negated comparison is a
`NULL` comparison, so the implementation did not keep the promise.

**What changed** (`libs/lang-c/analyze.mbt`): `has_null_comparison` reads a
negated lval as a null comparison. It compares the **lvalue**, not the
name, so `!q` does not cancel a finding about `p` — the rule follows the
pointer **value**, and that is what the test now pins.

**What it bought, on this corpus:** `process/native.c` holds **two**
allocations with a `!p` guard each, and the per-`(path, fingerprint)` dedupe
folded them into one finding. The raw hits went **203 → 201** and the
findings **51 → 50**, and `C009`'s own record on this corpus went from
**3 true positives in 7** to **6 true positives in 6**.

### 4.2 An IR finding could point at line 1 of the file

**MEASURED on the same corpus:** **4** of the **51** findings pointed at
**line 1** of their file, and every one of them was an allocation inside a
`return`:

```c
  return (int64_t)(uintptr_t)malloc((size_t)n);
```

The CIL IR gives every instruction the location of its **statement**, but
the RETURN branch and the control-flow branches (`if`, `while`, `for` — its
init expression, its init declaration, its condition and its update) built
their instruction lists without that stamp, so those instructions kept
`unknown_location`. A finding that points at one lands on line 1, and line 1
is not a place a reader can act on.

**What changed** (`grammars/mcil/src/frontc/cabs2cil.mbt`): those branches
stamp their instructions with the statement's own location, the same rule
the computation branch already followed.

**What it bought, on this corpus:** the four findings now point at lines
**24**, **24**, **35** and **304** — the `return` they are about.

---

## 5. The question this round asked about the MoonBit grammar, and the answer

Three `.mbt` files in the corpus fail to parse, and one of them fails on a
form the vendored grammar does not have: `impl Trait for Type { .. }` with
the method bodies **inside** the braces. The grammar supports the other
spelling, `impl Trait for Type with fn name(..) { .. }`, and the corpus has
**822** of those, all parsed. The question was therefore: **is the vendored
grammar missing a form the MoonBit compiler accepts?** — which would be a
false-negative class, because a file that does not parse is not analysed by
any rule at all.

**The answer is no, and the authority is the MoonBit compiler.** MEASURED
with `moon check` on the pinned toolchain (`0.10.21`):

| the source | the compiler says |
| --- | --- |
| `impl Repository for MemoryRepository { pub fn find(self : .., id : Int) -> Int { .. } }` | **error 3023**: "Invalid grouped `impl` declarations. To implement a trait for a type, declare `impl` separately like `impl T1 for T2 with f(){ ... }`" |
| `impl Counter { pub fn bump(self : Counter) -> Unit { .. } }` | **error 3023**: the same, for a method |
| `impl Repository for MemoryRepository with fn find(self : .., id : Int) -> Int { .. }` | **accepted** — no parse error; only a *type* error about the method signature, and a deprecation warning for the `fn meth(self : Type, ..)` spelling |

And the file that fails in the corpus — `moonbit_CppDepend/examples/
moonbit_demo/core/types.mbt` — is **rejected by the compiler too**, with
error 3023 on the very same `impl` block, plus "The `pub(all)` modifier is
not supported here" for its `pub(all) trait`.

So the vendored grammar accepts exactly the `impl` forms the current
compiler accepts, and rejects the one the compiler rejects: **the scanner's
parse warning on that file is correct**, and the file is not analysed
because the compiler would not compile it either. The grammar was **not**
changed in this round, and the earlier suspicion — that the vendored
grammar was behind the language — is **withdrawn**.

The scanner parses the compiler-accepted spelling with **0** warnings, which
is the other half of the same measurement.

---

## 6. What the corpus says about the "a non-literal argument is user input" convention

Three rules in the pack read an argument that is **not a string literal** as
**untrusted input**, with the predicate `not_has_prefix(arg, "\"")`:

| the rule | the predicate | on this corpus |
| --- | --- | ---: |
| `C006` (`fopen`) | `not_has_prefix(arg, "\"")` | **13** findings, **13** false positives |
| `MB001` (`@process.run`) | `not_has_prefix(arg, "\"")` | **6** findings, **6** false positives |
| `JS010` (`fs.readFile`) | `not_has_prefix(arg, "\"")` | **0** findings — the corpus has no Node tree |
| `MB002` (`@fs.read_file`) | **no argument predicate at all** — every call is reported | **2** findings, **2** false positives |

Every one of the 19 `C006`/`MB001` findings is a value the program built
itself, or an argument of its own command line (`fopen(argv[1], "r")` in a
local admin tool) — never a value that arrived in a request. The convention
cannot tell "computed from the request" from "computed from a constant", so
on this corpus it is **19 of 19 wrong**.

**The convention was not changed in this round.** It is a whole-pack
decision: the host-side predicates are ANDed and carry no regex, so an OR
needs tree-sitter's own predicate inside the query, and "is this value
attacker-controlled" is not a question a predicate can answer. What this
round does is **measure** it: on 1173 files of security-tool code, the
convention produced 19 findings and 19 of them were false. That is a number
the next version has to answer for, not a patch this round is allowed to
make quietly.

---

## 7. What the taint analysis does to those findings

The convention above is the scanner's own approximation, and the scanner has
a second mechanism for the same question: the **taint analysis**. It asks
whether a source reaches the sink argument, inside one function. Three modes
exist: `off` (the default), `report` (annotate the confidence) and `strict`
(prune what the analysis refutes).

MEASURED on the same 43 trees, the same build, the only difference being the
flag:

| the sweep | findings | what `--taint strict` did |
| --- | ---: | --- |
| `--taint off` | **50** | — |
| `--taint report` | **50** | **41** high, **9** low — the 9 the analysis could not confirm |
| `--taint strict`, before this round's fix | **32** | **20** findings gone, **2** surfaced at another line → net **18** |
| `--taint strict`, after this round's fix | **42** | **9** findings gone, **1** surfaced at another line → net **8** |

The two modes agree on the nine: the findings `report` marks `low` are
**exactly** the ones `strict` removes.

**Both numbers were checked against the source, and the difference between
them is the point of this round.**

The **20** findings the old `strict` removed were: `C006` × 12, `MB001` × 6,
`C003` × 1 and `PY001` × 1. Read against the source, **19** of them were
false positives and **one** was a true positive that had merely MOVED (the
next section is about that one). So the old number looked like a clean win.

### 7.1 The pruning that was unsound

The **19** findings the old `strict` pruned were: `C006` × 12, `MB001` × 6,
`C003` × 1. Read against the source, **all 19 were false positives** — so
the old number looked like a clean win.

It was not, and the corpus says so on its own: one of the pruned findings
was **not** pruned but **moved**. The dedupe is per `(path, fingerprint)` and
the fingerprint is `rule_id + snippet`, so the `PY001` finding of
`moonbit_Semgrep/tests/fixtures/sample.py` is reported **once** for the whole
file, at the first `eval` it finds — and the first one is the case the
analysis could **not** confirm:

```python
def handle(user):          # the parameter is the source
    command = user
    eval(command)          # <- reported here
```

The next `eval` in that file is the one the analysis **can** confirm, so
pruning the first let the second surface. The finding did not disappear; it
changed lines. **A rule that reports one instance per file hides the
instances that differ.**

### 7.2 The false negative, one line long

The old `strict` decided that a finding was refuted when the taint analysis
found **no source**. That is absence of evidence, not evidence of absence,
and the corpus proves the difference with a single line:

```python
def handle(user):          # a PARAMETER
    command = user
    eval(command)
```

| the parameter is named | `--taint off` | `--taint strict` (before) |
| --- | --- | --- |
| `user` | **1** finding | **0** findings — a real vulnerability, silently dropped |
| `user_input` | **1** finding | **1** finding |

**The spelling of a parameter decided whether a real `eval` of
caller-supplied data was seen.** The source list is a list of names, and a
name it does not know is invisible to the analysis — and the analysis is
intra-function, so a parameter is invisible by construction.

### 7.3 The fix

**A function's parameters are sources.** A value that enters a function from
outside was chosen by the caller, so it is untrusted by definition, and the
analysis follows it through **one** assignment (`command = user` makes
`command` another name for the caller's value — the same one hop the engine
already took for a named source).

The rule holds across the grammars the corpus exercises, and each of them
spells the binding differently, so each is pinned by a test:

| the language | the binding | the shape |
| --- | --- | --- |
| Python | `assignment`, fields `left`/`right` | `command = user` |
| JavaScript | `assignment_expression` / `variable_declarator` | `const c = user` |
| C | `init_declarator`, field `value`, the name in a `pointer_declarator` | `char *c = u;` |
| MoonBit | `let_expression`, **no fields**, the name is a **pattern** | `let c = u` |

A **generic** function has a list of TYPE parameters as well, and it comes
first in the signature — so a search for "the parameter list" finds it and
the value parameters are never seen. MEASURED: `fn f[T](u : T) { let c = u;
@process.run(c, args=[]) }` was read as a value the function built. The type
lists are skipped by name.

MEASURED after the fix: `user` and `user_input` behave the same, the
sanitizer case still wins (`eval(escape(user))` is **sanitized**, not
confirmed), and a value the function **built** is still not a source.

### 7.4 What `strict` prunes now, and what it does not

The **9** findings the fixed analysis cannot confirm are `C006` × 6,
`MB001` × 2 and `C003` × 1, and every one of them is a value the function
built itself. **Eight** of the nine are of the "a non-literal argument is
untrusted" family of §6 — the other is the `C003`, a different rule:

| the finding | the source | the verdict |
| --- | --- | --- |
| `C006` `internal/nativemem/stub.c` × 4 | `char name[4097]` filled by `memcpy`, then `fopen(name, "ab")` | **FALSE POSITIVE** — the program builds the path |
| `C006` `lsan_native.c` / `stub.c` × 2 | a path the program assembled | **FALSE POSITIVE** |
| `C003` `lsan_native.c` | `strcpy(copy, pattern)` where `copy = malloc(strlen(pattern) + 1)` | **FALSE POSITIVE** — the buffer is exactly the right size |
| `MB001` `builder_test.mbt`, `deps_test.mbt` | `@process.run(result.program)`, `@process.run(git, ..)` — both **local** | **FALSE POSITIVE** |

**No true positive was pruned, in this round and in the round before it** —
but that is a statement about **this corpus**, not a general one: the
remaining FN class is a **local** assigned from a call the analysis does not
recognise as a source (`char *p = get_user_path(); fopen(p, "r")`), and the
corpus does not contain that shape.

### 7.5 The default did not change

`--taint` is still **off** by default, and `strict` is still not the
default. The reason is the class above: `strict` prunes on "no source
found", and the sources are found by NAME, so the class where it is wrong is
still open. The round fixed the part that was provably wrong and measured
the part that is not.

What the round changed in the DEFAULT output is smaller: the console report
now prints the **confidence** of a finding when it is not `high`, so a
reader who asks for the analysis (`--taint report`) can see which of the
claims the analysis could not confirm. With `--taint off` every verdict is
"no opinion", every confidence is `high`, and the console output is
**byte-for-byte** what it was.

MEASURED on the corpus, in `--taint report`: **41** findings `high` and **9**
`low`, and the 9 are the ones the fixed analysis cannot confirm — **all nine
are false positives**. So a reader who wants the tool's own opinion about
its claims can have it, and on this corpus the opinion is right nine times
out of nine.

**Those numbers moved in the next round.** The nine are false positives, but
six of them are false positives **in the caller**, not in the file the finding
is in — and the analysis was not wrong about the file, it could not see one
hop further out. The next section says which hop, and what the corpus says is
on the other side of it.

---

## 8. Reproduce

```sh
# the scanner
moon build --target native apps/scan

# one sweep, one tree at a time -- the scanner reads only the ROOT-level
# ignore file, so a sweep of the parent directory counts every project's
# ignored files as skips
for d in D:/src/qoder/Projects/*/; do
  n=$(basename "$d")
  _build/native/debug/build/apps/scan/scan.exe "$d" \
    --format console,json --out "_build/qa/qoder/$n" --fail-on never
done

# the same sweep with the taint analysis in strict mode
for d in D:/src/qoder/Projects/*/; do
  n=$(basename "$d")
  _build/native/debug/build/apps/scan/scan.exe "$d" \
    --format console,json --taint strict --out "_build/qa/qoder/strict/$n" --fail-on never
done

# the diff between the sweeps, by fingerprint
python _build/qa/qoder/compare_by_fingerprint.py

# the false negative, one line long
printf 'def handle(user):\n    command = user\n    eval(command)\n' > main.py
scan.exe . --taint strict --format json --out out --fail-on never

# the compiler is the authority on what MoonBit accepts
moon check   # in a package holding the source in question

# the gate
bash scripts/verify.sh
```

---

# The qoder corpus round, third time — the false negatives the taint analysis was hiding

**Date:** 2026-12-06.
**Corpus:** `D:\src\qoder\Projects` — the same **43** trees as the round above.
**Tool:** this tree, native. The **before** sweep is the tree of the round above
(`dd0915a`), the **after** sweep is this tree's build, and the fix is not
released yet.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

The instruction was **「先解决漏报再解决误报」** — the false negatives first, the
false positives after. The round above fixed one false negative (a parameter was
invisible to the analysis). This round asks the same question of everything the
analysis still refuses to confirm, and it answers it with the source of every
finding it touches.

---

## 1. The number that moved

Same 43 trees, same build, the only difference being the flag:

| the sweep | findings | what the analysis says |
| --- | ---: | --- |
| `--taint off` | **50** | — |
| `--taint report`, before this round | **50** | **41** high, **9** low — the 9 it could not confirm |
| `--taint report`, after this round | **50** | **49** high, **1** low |
| `--taint strict`, before this round | **42** | **9** findings gone |
| `--taint strict`, after this round | **49** | **1** finding gone |

**The analysis's refusals went from 9 to 1.** The two modes still agree: the
finding `report` marks `low` is exactly the one `strict` removes.

That is the whole of the movement, and the rest of this section is where each
of the 9 went and why. The 1 that stays `low` is the **right** refusal:

```moonbit
// moonbit_PlatformIO/builder/builder_test.mbt:108
let result = @builder.build(root.to_string(), environment, libraries=installed)
...
assert_eq(@process.run(result.program), 0)
```

`result.program` is the **test's own build output** — the program built the
value, so there is nothing to confirm. The analysis refuses it, and the refusal
is correct.

**What did not move is the default.** `--taint off` is the default, and the
README claims its console output is **byte-for-byte** what it always was. That
claim is checked here rather than asserted: the sweep was run again on the
final tree, in the same working directory, and the console output of **all
43** trees is byte-for-byte identical to the previous round's off sweep
(`_build/qa/qoder/round2` vs `_build/qa/qoder/round5_off`, compared by SHA-256
per tree).

## 2. The eight that moved, one by one

| the finding | the shape in the source | the verdict now | what that means |
| --- | --- | --- | --- |
| `C006` `internal/nativemem/stub.c` × **6** — AddressSanitizer:257, HWAddressSanitizer:257, KernelHWAddressSanitizer:333, MemTagSanitizer:536, RealtimeSanitizer:816, ThreadSanitizer:537 | `file_append(path, ..)` → `memcpy(name, path, ..)` → `fopen(name, "ab")`, and **`path` is a parameter** | **Confirmed** | the value is supplied by the **caller**. At the C boundary that is now visible, and it was not before. |
| `C003` `lsan_native.c:379` | `strcpy(copy, pattern)`, `copy = malloc(strlen(pattern) + 1)`, `pattern` out of `fgets` | **Confirmed** | the **taint is right** — the value comes from a file — and the **rule is wrong**: the buffer is exactly the right size, so it is not a fixed buffer. A taint analysis cannot refute that; only the rule can. |
| `MB001` `deps/deps_test.mbt:37` | `let git = match @platform.find_tool("git", ..) { Some(path) => path .. }` → `@process.run(git, ..)` | **Confirmed** | a **false confirmation**. MoonBit's `var_path` source matches any identifier containing `path`, and the match arm's local is named `path`. The value is the **git executable's** path, not user input. |

**None of the eight is a recovered true positive, and the round spent the
false-positive budget on purpose.** All eight are still false positives as
findings:

- the six `C006` are false positives whose mistake is in the **caller** — the
  taint verdict is right at the C boundary and the finding is still wrong;
- the `C003` is a **rule-level** false positive (the buffer is not fixed), and
  the taint analysis is right about the value and cannot see the rule's
  premise;
- the `MB001` is a **false confirmation** produced by a name heuristic.

So the trade of the round is plain: `--taint strict` keeps **8** findings it
used to drop, and **all eight** are false positives. That is what "the false
negatives first" costs. It is the direction the instruction asked for, but it
is a cost and not a clean win, and the false-positive round has to pay it back.

The six `C006` are **not** false confirmations either — at the C boundary the
path really does come from outside. But the origin is one hop further out, and
the corpus says what it is:

```moonbit
// moonbit_AddressSanitizer/report.mbt:332
let path = "\{self.options.log_path}.\{process_id()}"
write_log_file(path, text)
```

The path is the program's **own command-line option** (`--log_path`), not
anything a request carried. So these six remain false positives for the
program as a whole — but the mistake is now located in the **caller**, and the
analysis says so.

**This corrects a sentence in the round above.** It wrote of these findings
that "the program builds the path". At the level of the C file that was wrong:
the C file does not build the path, the caller supplies it. The two readings
differ in exactly the place this round was asked to look.

## 3. Six mechanisms, each one measured

### 3.1 A declaration is a binding

Every grammar spells a binding differently, and the analysis only read the
assignment kinds — so a **declaration** was invisible:

| the language | the binding node | the shape | before | after |
| --- | --- | --- | --- | --- |
| Python | `assignment`, fields `left`/`right` | `command = user` | read | read |
| JavaScript | `variable_declarator`, fields `name`/`value` | `const c = user` | **not read** | read |
| C | `init_declarator`, field `value`, the name inside a `pointer_declarator` | `char *c = u;` | **not read** | read |
| MoonBit | `let_expression`, **no fields**, the name is a **pattern** | `let c = u` | read | read |

MEASURED with the probes: `js_alias` and `c_alias` went from `low` back to
`high`, and the values the program built itself (`c_local`, `c_plain`) stayed
`low`.

### 3.2 The copy can be more than one hop

`a = user; b = a; eval(b)` is the caller's value two hops away, and one pass
over the tree cannot see a second copy that comes **later** in the source. The
alias set is now a **fixpoint**: it grows until it stops growing.

MEASURED: the probe `py_two_hop` went from `low` to `high`.

### 3.3 A call that receives a tainted value writes into one of its arguments

`memcpy(name, path, len)` — the call may **write** into `name`, and the value
it writes is the tainted `path`. The engine does not know which argument a
call writes into, so every variable the call is given is carried. That is
conservative on purpose: it errs towards **keeping** a finding. A literal
argument is not a variable and is not carried.

MEASURED on the corpus: the six `C006` of §2.

### 3.4 An indexed copy names the array

```c
name[n] = (char)path[n];   /* a byte-by-byte copy */
...
fopen(name, "ab");
```

An indexed assignment names no plain variable, so the copy was invisible and
the finding was pruned as if the program had built the name itself.

MEASURED on riantr/moonbit_KernelHWAddressSanitizer:
`internal/nativemem/stub.c:333` — the same shape as its five siblings, and it
now agrees with them.

The same rule reaches the languages the corpus does not exercise: a **member**
assignment (`o.x = user`) names no plain variable either, and the object it
writes into is what carries the value. MEASURED: the probe `js_member` is
`high` and `js_member_fixed` — the same code with a value the program built —
is `low`.

### 3.5 A sanitizer applies to the value it is applied to

The old rule was "a sanitizer between the source and the sink that mentions
the same **name**". That also cleared the case where the program escaped a
**copy** and then used the raw value:

```python
def handle(user):
    safe = escape(user)   # the COPY is escaped
    eval(user)             # the RAW value reaches eval
```

The value that reached `eval` was the caller's, unsanitized — a true positive,
and a false negative. The rule is now: the sanitizer neutralizes a source when
it is applied to the value that **reaches the sink** — it wraps the source, it
covers the sink's argument, or its result is the name the sink uses.

MEASURED: the probe `py_copy_sanitized` went from `low` to `high`, and
`py_sanitized_copy` (the same code with `eval(safe)`) stayed `low`.

The rule needs the **position** of the sink's argument, not its text: the text
of `escape(user)` **contains** the text of the argument `user`, so a text test
would say that `eval(user)` is sanitized by an `escape(user)` two lines above
it. The position is found by looking the captured text up in the sink
statement's own subtree.

MEASURED: the probes `py_twice` (`eval(user, user)` — the argument's text
appears twice) and `py_twice_sanitized` (`safe = escape(user); eval(user,
user)`) are both `high`, so the repeated text does not pick the wrong node and
does not bring the sanitizer back.

### 3.6 A type is not a value the caller supplied

The signature carries the **types** as well as the names, and a type is not
something the caller supplied. With the types in the set, every local declared
with that type was carried, and the analysis confirmed findings it had no
business confirming.

MEASURED on the same function, before and after:

| the function | the parameter's name set, before | after |
| --- | --- | --- |
| `lsan_load_suppressions_file` (moonbit_LeakSanitizer/lsan_native.c) | `const`, `char`, `path`, **`lsan_load_suppressions_file`**, `file`, `copy` | `path`, `file`, `line`, `len`, `pattern`, `copy` |

The type names and **the function's own name** are gone, and the aliases are
now the real data flow (`path` → `file` → `line` → `len` → `pattern` → `copy`)
instead of an artifact of the type names. `copy` is in both sets, but for a
different reason: before it was there because the cast `(char *)` mentioned a
type name, and now it is there because the chain reaches it.

MEASURED on riantr/moonbit_AddressSanitizer:
`mbasan_raw_file_append` → `path path_len text text_len name f` — the four
parameter names and the two copies, with no type and no function name.

## 4. What was measured on the probes

The probes are one file each, under `_build/qa/qoder/gram/`, and they are the
unit of the taint analysis. `high` is a confirmation, `low` is a refusal:

| the probe | the shape | the verdict |
| --- | --- | --- |
| `taintprobe/param_user` | `def handle(user): command = user; eval(command)` | **high** |
| `taintprobe/param_user_input` | the same, the parameter named `user_input` | **high** |
| `taintprobe2/c_alias` | `char *c = u; fopen(c, "r")` | **high** |
| `taintprobe2/js_alias` | `const c = user; eval(c)` | **high** |
| `taintprobe2/c_local` | `char n[8]; fopen(n, "r")` — the program built it | **low** |
| `taintprobe2/js_sanitized` | `eval(escapeHtml(req.query.x))` | **low** |
| `taintprobe2/py_sanitized` | `eval(escape(user))` | **low** |
| `taintprobe3/mb_noarg` | `@process.run()` with no argument | **low** |
| `taintprobe5/py_two_hop` | `a = user; b = a; eval(b)` | **high** |
| `taintprobe5/py_copy_sanitized` | `safe = escape(user); eval(user)` | **high** |
| `taintprobe5/py_sanitized_copy` | `safe = escape(user); eval(safe)` | **low** |
| `fnprobe/c_userpath` | `get_user_path()` — a source the C manifest names | **high** |
| `fnprobe/c_plain` | `build_path()` — a source it does not | **low** |
| `fnprobe/py_userpath` | `get_user_path()` in Python | **low** — see §5.2 |
| `fnprobe/js_userpath` | `get_user_path()` in JavaScript | **low** — see §5.2 |
| `taintprobe6/js_member` | `o.x = user; eval(o.x)` — the copy is a **member** | **high** |
| `taintprobe6/js_member_fixed` | `o.x = "fixed"; eval(o.x)` — the member is the program's own | **low** |
| `taintprobe6/py_twice` | `eval(user, user)` — the argument's text appears twice | **high** |
| `taintprobe6/py_twice_sanitized` | `safe = escape(user); eval(user, user)` | **high** |

## 5. Two things this round did **not** change, and why

### 5.1 MoonBit's call node is not a call kind

MoonBit spells a call `apply_expression`, and that name contains no `call`, so
the engine does not see it as one. Two consequences: MoonBit's **sanitizers are
never detected** (`escape_shell`, `to_int`, `is_allowed_path`), and MoonBit's
sink boundary is the enclosing statement rather than the call.

Adding `apply_expression` to the call kinds would make the sanitizer half work
— and it would **prune more**, which is the false-positive direction. The
instruction was the false negatives first, so this round **measured** it and
**left it**: the MoonBit probes (`mb_direct`, `mb_alias`, `mb_generic`,
`mb_noarg`) behave correctly either way, and the corpus's six MoonBit findings
are unaffected by it. It is the first item of the false-positive round.

### 5.2 The taint manifest lists a name convention per language

The manifest is **hand-written** and lists, per language, the names it treats as
sources. C and C++ list a `path` convention (`user_path`); Python,
JavaScript, TypeScript and Java do not. So `get_user_path()` is a source in C
and **not** in Python or JavaScript — which is why the last two probes are
`low`.

Adding a name convention is **not** a local change: the manifest's exact bytes
travel **inside** the published artifact (`rulepacks/official/embedded.mbt`), so
it changes what the registry serves. And it cannot be measured here — this
corpus holds **no Python and no JavaScript code**, so a new name convention
would ship unmeasured.

So it is **recorded, not guessed**: the gap is named, the probe that shows it is
named, and the next version has to answer it with a number.

## 6. The gate on this tree

`bash scripts/verify.sh` — **14 steps, ALL CHECKS PASSED**:

| the gate | the number |
| --- | --- |
| `moon check` on the four backends | **330 / 330 / 11 / 10 warnings, 0 errors** — unchanged |
| the unit suite | **307 / 307** on `native` and `wasm`, **237 / 237** on `js`, **236 / 236** on `wasm-gc` |
| the golden rule pack | **84** rules, detection **100.0 %**, false-positive **0.0 %** |
| the coverage gate | `libs/**` aggregates **91.5 %** (floor 90 %), every file ≥ 75 % |

The unit suite is **+8** on every backend, which is exactly the number of
cases this round added to `libs/taint`.

**And this corrects the README.** It carried **285 / 220 / 219** — the numbers
of the round **before** the last one, which added six cases and did not
update them. The measured numbers on the tree that was `dd0915a` were
**299 / 229 / 299 / 228**. A README that quotes a count of a tree that no
longer exists is a claim about nothing, so it is corrected here.

## 7. Reproduce

```sh
# the scanner
moon build --target native apps/scan

# one sweep, one tree at a time, in the two modes
for d in D:/src/qoder/Projects/*/; do
  n=$(basename "$d")
  _build/native/debug/build/apps/scan/scan.exe "$d" --format console,json \
    --taint report --out "_build/qa/qoder/round5/report/$n" --fail-on never
  _build/native/debug/build/apps/scan/scan.exe "$d" --format console,json \
    --taint strict --out "_build/qa/qoder/round5/strict/$n" --fail-on never
done

# the findings the analysis could not confirm
grep -r "confidence: low" _build/qa/qoder/round5/report/*/console.txt

# the default sweep, and the byte-for-byte check against the previous round
powershell -File _build/qa/qoder/scan_round5_off.ps1
# then compare _build/qa/qoder/round5_off/<tree>/console.txt with
# _build/qa/qoder/round2/<tree>/console.txt, by SHA-256 per tree

# the probes, one file each (PowerShell)
powershell -File _build/qa/qoder/gram/run_probes.ps1 report

# the gate
bash scripts/verify.sh
```

---

# The qoder corpus round, fourth time — the false positives the taint analysis kept

**Date:** 2026-12-05.
**Corpus:** `D:\src\qoder\Projects` — the same **43** trees as the three rounds above.
**Tool:** this tree, **0.4.6** plus the three repairs this document describes.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

This is the round the third one pointed at. Its §5 named two things it did
**not** change and said where they belonged: **§5.1** — "MoonBit's call node is
not a call kind … It is the first item of the false-positive round" — and
**§5.2**, the per-language name convention, where "the gap is named, the probe
that shows it is named, and the next version has to answer it with a number".

This round answers both with numbers, and it answers the third question the
round before it left open: **of the findings the analysis kept alive, which
ones were kept alive by a mechanism the analysis can see, and which by one it
cannot?**

The short answer: of the **26** findings whose rule is a taint sink, **one** was
kept alive by a mechanism the analysis could see, and it is now refused; **one**
was already refused; and the other **24** were kept alive by the **caller**, by
the **rule**, by the **manifest**, or by the analysis being
**flow-insensitive** — four things that are one hop out of an intra-function
analysis, and four things this round did not pretend to fix.

## 1. The three questions and the three answers

| the question | the answer | where |
| --- | --- | --- |
| **1.** Which of the taint sinks' findings were kept alive by something the analysis can see? | **1** of **26**: a name heuristic. The other **24** are the caller's, the rule's, the manifest's, or the analysis's flow-insensitivity, and **1** was already refused. | §2 |
| **2.** Is MoonBit's `apply_expression` a call? | **Yes** — in three places at once: the sanitizer, the call's argument, and the sink's boundary. The corpus does not see it; the probes do. | §3.2 |
| **3.** The name convention per language. | **3** conventions were too wide and **5** languages had none. | §3.3 |

## 2. The 26, one by one: what kept each of them alive

The family is the findings on this corpus whose rule is a **taint sink** in
`taint.json` — the findings the analysis was asked about at all. It is **26**
in `report` mode and **24** in `strict` mode.

| the findings | n | what kept them alive | could the analysis refute it? |
| --- | ---: | --- | --- |
| `C006` — the `internal/nativemem/stub.c` family (**6**: AddressSanitizer, HWAddressSanitizer, KernelHWAddressSanitizer, MemTagSanitizer, RealtimeSanitizer, ThreadSanitizer), LeakSanitizer `lsan_native.c:353`, CppDepend `fileio.c:62`, DependencyWalker `fs_native.c:47` and `local_zone_native.c:238`, Firejail `fjsys.c:100`, Sangfor `platform_native.c:206` | **12** | the value is a **function parameter** (`char *path` in `cppdepend_read_file`, `uint8_t *path` in `fj_read_file`), and the caller feeds it the program's own option | **No** — one hop out of reach |
| `C006` — Firejail `tools/installfilter.c:40` | **1** | `argv` is a **source in the manifest** (CWE-73), and `fopen(argv[1], "r")` uses it | **No** — the manifest says so |
| `C003` — LeakSanitizer `lsan_native.c:379` | **1** | the **taint is right** (the value comes from a file) and the **rule is wrong** (`copy = malloc(strlen(pattern) + 1)` is the right size, not a fixed buffer) | **No** — only the rule can refute it |
| `MB002` — Merico `report/config.mbt:203` and `source/scan.mbt:179` | **2** | the path is a **parameter**, and the caller fills it with the **root the user named on the command line** | **No** — and the rule's premise **holds**: the path really is the user's |
| `MB001` — PlatformIO `builder/builder.mbt:476`, `cli/cli.mbt:291`, `uploader/uploader.mbt:153` | **3** | the command is a **parameter** (`run(program, arguments, directory, verbose)`), and the caller supplies the program it just built | **No** — one hop out of reach |
| `MB001` — PlatformIO `deps/deps.mbt:148` | **1** | the parameter `name` is **referenced inside the match arm's interpolated error string**, and the analysis is **flow-insensitive**, so the command becomes an alias of it | **No** — flow-insensitivity, not a name |
| `MB001` — PlatformIO `deps/deps_test.mbt:37` | **1** | the **name heuristic**: MoonBit's `var_path` matched the match arm's local `path` (`Some(path) => path`), and the local's *binding* is the command | **YES — fixed in this round** |
| `MB001` — PlatformIO `builder/builder_test.mbt:108` | **1** | the program built it — the test's own build output | already refused |
| `JS001` ×2, `PY001` ×1, `PY005` ×1 — Semgrep's `tests/fixtures/` and Snyk's `examples/vulnerable-npm/` | **4** | **true positives by construction**: the corpora trees' own deliberately vulnerable fixtures | correctly kept |

**So the false-positive budget of this round is one finding**, and it is the
only one of the 26 whose mistake was inside the analysis.

### 2.1 The one that was not the caller's fault

`deps/deps_test.mbt:37` is worth writing out, because the third round's table
already said it was a false confirmation and did not yet say why:

```moonbit
// moonbit_PlatformIO/deps/deps_test.mbt:33-37
let git = match @platform.find_tool("git", search_paths=[]) {
  Some(path) => path
  None => fail("git is required for this test")
}
ignore(@process.run(git, args=["init", source.to_string()]))
```

`git` is the **git executable's** path. The analysis confirmed the finding
because MoonBit's `var_path` source matched **any** identifier containing
`path` — and the match arm's local is called `path`. The local's *binding* is
`git`, so the source reached the sink by name.

That is a **name** saying "path" where the code says "the program found a
tool". §3.3 narrows the convention to the one the C and C++ blocks already
use.

### 2.2 The one that is not a name

`deps/deps.mbt:148` has the same shape and was **not** fixed by §3.3, and the
reason is worth naming, because it is the difference between a bug and a
limit:

```moonbit
// moonbit_PlatformIO/deps/deps.mbt:138-148
let git = match @platform.find_tool("git", search_paths=[]) {
  Some(path) => path
  None =>
    raise DependencyError("Git dependency '\{name}' requires git on PATH")
}
...
@process.run(git, args=["clone", "--recursive", url, path])
```

The parameter `name` is **referenced inside the error string**, and the
analysis is flow-insensitive: it reads the whole match expression as the
value of `git`, so `git` becomes an alias of the tainted parameter `name`, and
the command is confirmed. Narrowing the name convention does not touch it —
the reference is real, it is in the other branch, and only a flow-sensitive
analysis could tell the two apart. **This is a limit of the analysis, not a
defect of it**, and it is recorded as one.

## 3. The three repairs, each one measured

### 3.1 A labelled argument is not a write target

A call carries a tainted value into one of its arguments, because the engine
cannot know which one the call writes into. But a **labelled** argument names
its parameter — `args=[..]`, `key=value`, `..?` — and a value inside it does
not land in a sibling argument.

MEASURED, on the corpus's own code: `@process.run(git, args=["clone",
"--recursive", url, path])` marked **`git`** — the command, which the program
built itself with `find_tool("git")` — as carrying the tainted `url`, and the
finding on that command was confirmed because of it.

The probe that pins it:

| the probe | the shape | before | after |
| --- | --- | --- | --- |
| `copy/py_keyword_arg` | `prog = build(); eval(prog, globals=user)` | **kept** | **refused** |
| `copy/c_positional_write` | `memcpy(name, path, strlen(path)); fopen(name, "r")` | kept | **kept** |

The second row is the shape the copy hop exists for, and it is the row that
says the repair did not cut the wrong thing.

**And what it costs.** A call that receives a tainted value in a **labelled**
argument no longer carries it into a sibling: `f(dst, src=tainted)` does not
mark `dst` as tainted, so a finding on `dst` is pruned where it used to be
kept. That is a false negative this repair buys on purpose, and it is the one
shape in this round that loses a finding. MEASURED: **nothing** moved in that
direction — on the corpus the `--taint report` sweep is byte-for-byte
identical before and after §3.1 and §3.2 together, and the twelve probes that
moved in the whole round (§5) are six pruned and six kept, none of them in
this direction.

### 3.2 MoonBit's call is a call

MoonBit spells a call `apply_expression` (`f(..)`, `@pkg.f(..)`,
`obj.f(..)`), and no name of that shape holds `call`. The engine did not see
it as one, so a **sanitizer was never collected** and a **call never
propagated its argument**.

MEASURED, on the probes: `fn f(user : String) { let c = escape_shell(user);
@process.run(c, args=[]) }` was reported as **CONFIRMED** on a value the
program had escaped.

| the probe | the shape | before | after |
| --- | --- | --- | --- |
| `sanitize/mb_sanitized` | `let c = escape_shell(user); @process.run(c, args=[])` | **kept** | **refused** |
| `sanitize/mb_sanitized_inline` | `@process.run(escape_shell(user), args=[])` | **kept** | **refused** |
| `sanitize/mb_sanitized_copy` | `let safe = escape_shell(user); @process.run(user, args=[])` | kept | **kept** — the raw value still reaches the sink |

The third row is the one that says the repair did not turn a sanitizer into a
blanket excuse.

**And the corpus does not see this repair at all**: the `--taint report`
sweep of all **43** trees is **byte-for-byte identical** before and after
§3.1 and §3.2 together. The third round's §5.1 predicted exactly that — that
the corpus's MoonBit findings are unaffected by it — and the measurement
agrees. It is also why the probes had to be built at all: the corpus is
MoonBit and C, and every finding it produces is one the taint analysis
already had an opinion about.

### 3.3 The name convention, per language

The manifest is **hand-written** and lists, per language, the names it treats
as sources. Two things were wrong with it, and both were measured.

**Too wide, in three places.** The matching is a substring match, so a
convention that says `path` also says `full_path`, `build_path` and
`outpath`; a convention that says `id` also says `valid`, `void` and
`provided`; a convention that says `uid` also says `guid`.

| the language | the convention | was | now | the probe |
| --- | --- | --- | --- | --- |
| MoonBit | `path` | `path` | **`user_path`** | `fp/mb_path_local` — **kept** → **refused** |
| Java | `id` | `id` | **`userId`** | `fp/java_valid_local` — **kept** → **refused** |
| Python | `uid` | `uid` | **`user_id`** | `fp/py_guid_local` — **kept** → **refused** |

Each of the three now spells the convention the way the language spells it,
and the C and C++ blocks already spelled it that way (`user_path`).

**And the pack's own positives move with them.** The gate's sharded check
holds the pack to a contract: *every* positive fixture must have a source the
manifest supplies, or `strict` prunes the pack's own positive and the check
fails. MEASURED: the first run of the gate after the three narrowings failed
exactly there —

```
strict pruned declared positives: ['JAVA002/positive.java', 'MB002/positive.mbt', 'PY006/positive.py']
```

— and those three fixtures named their source `id`, `path` and `uid`, which
are the three names that were narrowed. So the fixtures were rewritten to name
their source the way the manifest now names it (`userId`, `user_path`,
`user_id`), and the generator — which owns every fixture — was the place to do
it. The **rules** did not move: `JAVA002` fires on the `+` in the argument and
`MB002` fires on the call, and neither predicate looks at a name, so the
golden detection numbers are unchanged (**84** rules, **100.0 %**, **0.0 %**)
and `rules_sha256` did not move either.

**What the narrowing costs.** A MoonBit program that keeps a user-controlled
path in a variable named `path` is no longer reported: the convention is now
`user_path`, the one the C and C++ blocks already used. That is the trade,
and it is the reason the three fixtures had to move with it — a convention the
pack's own positives cannot use is a convention that does not describe the
programs the pack is for.

**Missing, in five languages.** C and C++ had a `path` convention; Python,
JavaScript, TypeScript, TSX and Java did not, so `get_user_path()` was a
source in C and **invisible** everywhere else.

| the language | the convention | the probe | before | after |
| --- | --- | --- | --- | --- |
| Python | `user_path` | `source/py_userpath` | **refused** | **kept** |
| JavaScript | `userPath` | `source/js_userpath` | **refused** | **kept** |
| TypeScript | `userPath` | `source/ts_userpath` | **refused** | **kept** |
| TSX | `userPath` | `source/tsx_userpath` | **refused** | **kept** |
| Java | `userPath` | `source/java_userpath` | **refused** | **kept** |

The spelling follows the language: `user_path` in the snake_case languages,
`userPath` in the camelCase ones — which is what the pack's other user-input
conventions already do (`user_input` in Python, `userInput` in JavaScript).

**What this changes in the published artifact.** The manifest's exact bytes
travel **inside** the artifact (`rulepacks/official/embedded.mbt`), so
`taint_sha256` moved and the pack's bytes are not the bytes of the published
`0.4.6`. `rules_sha256` did **not** move — it is still
`31f1ae6dff6349b81c178e0a226f6a2ac5b9763b0d520047fe4c5646de7b290e` — because
not one rule changed. **The next release must bump the version**; this round
does not, because a release is its own commit with its own checklist.

MEASURED, `moon publish --dry-run` on this tree: the registry's own check —
it rebuilds the package **from source**, with the dependencies **as
published** — says **`Check passed`** (330 warnings, 0 errors), and the upload
is then refused with

```
Server status: 409 Conflict, detail: Version Error: The version you are
attempting to upload (0.4.6) is duplicated with an existing version (0.4.6).
```

which is the version bump's business and not this round's: the tree still says
`0.4.6`, the registry already has one, and `scripts/bump_version.py` is the
checklist for the release that moves it.

## 4. What the corpus says, and what it cannot say

| | before | after |
| --- | ---: | ---: |
| the trees | **43** | **43** |
| the findings (`--taint report`) | **50** | **50** |
| of which the analysis confirms | **49** | **48** |
| of which the analysis refuses | **1** | **2** |
| the findings (`--taint strict`) | **49** | **48** |

**Exactly one finding moved**, and it is the one §2.1 names:

```
moonbit_PlatformIO  MB001  deps/deps_test.mbt  37  10  high  ->  low
```

Nothing else on the corpus changed, and — the check that matters most —
**nothing that was confirmed became refused**, so the round took **no** false
negative with it. The two refusals are now **both** false positives:
`builder/builder_test.mbt:108` (the test's own build output) and
`deps/deps_test.mbt:37` (the name heuristic).

**What the corpus cannot say.** It holds **no Python and no JavaScript code**
beyond three fixture files, so the five new name conventions of §3.3 are
measured **on the probes only**. That is the same sentence the third round
wrote about §5.2, and the answer this round is: the probes are the
measurement, the corpus is the regression check, and the two together are
what the question needed.

## 5. What was measured on the probes

The probes are **45 directories** under `scripts/qa/taint/probes/`, each one a
file, and they are **generated** — `scripts/qa/gen_taint_probes.py` owns the
directory and deletes what it no longer produces. They drive the analysis with
the **real** manifest and the **real** rule pack, which is the half the unit
tests cannot reach: the unit tests in `libs/taint` use a hand-made spec, and
the hand-made spec is what hid the MoonBit sanitizer for three rounds.

Run against the **old** build (`bf0c8d4`) and the **new** one, **12 of the 45
changed** and **33 did not**:

| the probe | the shape | old | new |
| --- | --- | --- | --- |
| `copy/py_keyword_arg` | a labelled argument does not carry into a positional sibling | kept | **refused** |
| `fp/mb_path_local` | `let path = "/tmp/build/out"` — a path the program built | kept | **refused** |
| `fp/java_valid_local` | `String valid = "x"` — `valid` is not a user id | kept | **refused** |
| `fp/py_guid_local` | `guid = "x"` — `guid` is not a user id | kept | **refused** |
| `sanitize/mb_sanitized` | the sanitizer's own result reaches the sink | kept | **refused** |
| `sanitize/mb_sanitized_inline` | the sanitizer wraps the argument | kept | **refused** |
| `source/py_userpath` | a user path in Python | refused | **kept** |
| `source/py_userpath_getter` | a getter that spells the words | refused | **kept** |
| `source/js_userpath` | a user path in JavaScript | refused | **kept** |
| `source/ts_userpath` | a user path in TypeScript | refused | **kept** |
| `source/tsx_userpath` | a user path in TSX | refused | **kept** |
| `source/java_userpath` | a user path in Java | refused | **kept** |

The **33 that did not move** are the negative controls, and they are the point:
`fp/py_path_local` and `fp/js_path_local` are still refused (a path the
program built is still not a source), `source/c_plain` is still refused, and
`source/java_input_local` is still **kept** — Java's `input` convention is
deliberately broader than its `userId` one, and `inputData` is about input.

The expected table is tracked at `scripts/qa/taint/expected.tsv`, and
`python scripts/qa/run_taint_probes.py --expect scripts/qa/taint/expected.tsv`
is the check.

**And the probes are not in the gate.** `scripts/verify.sh` is **14 steps**,
and its contract is the order of those steps; adding a fifteenth is a
decision about the gate, not about the taint analysis, so this round did not
make it. The gate's protection of the taint engine is the unit suite, which
gained **5** cases this round (`libs/taint/taint_call_test.mbt`), and the
probes are the measurement the ledger cites.

## 6. What did not change: the default output, byte for byte

`--taint off` is the default, and the README claims its console output is
**byte-for-byte** what it always was. That claim is **checked** here, not
asserted: the scanner was built from the tree at `bf0c8d4` (the commit this
round starts from) and from the tree this round produces, and both were run
over all **43** trees with the default mode. The two console outputs were
compared **per tree, by SHA-256**:

| | the number |
| --- | ---: |
| the trees compared | **43** |
| **identical** | **43** |
| different | **0** |

The chain therefore holds: this round's output is the previous round's, and
the previous round's was the release's.

The reason it holds is that the default path never calls the taint analysis,
and the manifest's bytes — which did move, §3.3 — are only read when it does.

## 7. The gate on this tree

`bash scripts/verify.sh` — **14 steps, ALL CHECKS PASSED**:

| the gate | the number |
| --- | --- |
| `moon check` on the four backends | **330 / 330 / 11 / 10 warnings, 0 errors** — unchanged |
| the unit suite | **312 / 312** on `native` and `wasm`, **242 / 242** on `js`, **241 / 241** on `wasm-gc` |
| the cram suite | **37 / 37** |
| the golden rule pack | **84** rules, detection **100.0 %**, false-positive **0.0 %** |
| the coverage gate | `libs/**` aggregates **91.5 %** (2275/2486, floor 90 %), every file ≥ 75 % |
| the C IR regression | **22 / 22** |
| the WASM build and the resident daemon | both **PASSED** |

The unit suite is **+5** on every backend, and **+5** is exactly the number of
cases this round added to `libs/taint` (`taint_call_test.mbt`).

**And the gate caught one thing this round did not see coming.** The first run
failed at step **11**, and not on the taint analysis: the sharded check holds
the pack to the contract that *every* positive fixture must have a source the
manifest supplies, and narrowing three name conventions moved the sources of
three fixtures out from under it (§3.3). The fixtures were rewritten with the
generator that owns them, and the rules did not move — their predicates do not
look at a name.

## 8. Reproduce

```sh
# the scanner
moon build --target native apps/scan

# the corpus, one tree at a time, in the two modes
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects \
  --taint report --out .tmp-fp/corpus-report.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects \
  --taint strict --out .tmp-fp/corpus-strict.tsv

# the before/after: check the previous commit out, build it, keep the
# scanner, and sweep again -- the two strict sweeps differ by ONE row
git checkout bf0c8d4 && moon build --target native apps/scan
cp _build/native/debug/build/apps/scan/scan.exe .tmp-fp/scan-before.exe
git checkout master && moon build --target native apps/scan
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects \
  --taint strict --exe .tmp-fp/scan-before.exe --out .tmp-fp/corpus-strict-before.tsv
diff .tmp-fp/corpus-strict-before.tsv .tmp-fp/corpus-strict.tsv

# the probes, and the table they must match
python scripts/qa/gen_taint_probes.py
python scripts/qa/run_taint_probes.py --expect scripts/qa/taint/expected.tsv

# the default output, byte for byte: the same two scanners, the default
# mode, and the two console sweeps compared per tree by SHA-256
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects --taint off \
  --exe .tmp-fp/scan-before.exe --console-dir .tmp-fp/off-before
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects --taint off \
  --console-dir .tmp-fp/off-after

# the gate
bash scripts/verify.sh
```

# The Workbuddy corpus round, LunaShield side — 67 trees, a scanner inside the corpus, and two repairs

**Date:** 2026-12-06.
**Corpus:** `D:\src\Workbuddy` — **67** trees.
**Tool:** this tree, **0.4.6** plus the two repairs this document describes.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

The target named `D:/src/Workbuddy/Projects`. **That path does not exist.**
The trees sit directly under `D:\src\Workbuddy`, and the sweep measured
**67** of them — `scripts/qa/sweep_corpus.py` prints `trees=67` on stderr, and
a directory listing agrees.

The trees hold **32,445** files. The scanner **read 1,423** of them and
**skipped 1,362** with a named reason; the rest sit in the dependency caches
and the build outputs under `.mooncakes/`, `_build/` and `.repos/`, which it
does not descend into. The corpus's own code — everything outside those three
directories — is **1,467** source files: **1077** `.mbt`, **190** `.json`,
**49** `.js`, **45** `.py`, **27** `.c` and **3** `.h`, **20** `.java`,
**20** `.cpp`, **11** `.ts`, **10** `.tsx`, **9** `.cs`, **2** `.php`,
**2** `.go`, **2** `.rs` — in **13** languages.

That is the first difference from the three rounds above: the qoder corpus was
MoonBit and C, so the per-language name conventions the fourth round
tightened were **never measured on real code**. This corpus has Python,
JavaScript, TypeScript, TSX and Java in it, and they are measured now.

## 1. What was measured

| | the number |
| --- | ---: |
| the trees | **67** |
| the files the scanner **read** | **1,423** |
| the files it **skipped**, with a reason | **1,362** |
| the corpus's own source files | **1,467** |
| the findings, `--taint report` | **120** before → **115** after |
| the findings, `--taint strict` | **97** before → **96** after |
| the findings **removed**, strict | **1** |
| the findings **added**, strict | **0** |
| the findings **removed**, report | **6** |
| the findings **added**, report | **1** — and §5 says why that one is not a new finding |

## 2. The 97, by what they are

| the findings | n | what they are |
| --- | ---: | --- |
| `sast-mbt/tests/fixtures/<RULE_ID>/positive.*` | **73** | the embedded scanner's own **golden fixtures** — deliberately vulnerable code, one per rule |
| `benchmarks/owasp-subset/vulnerable/vuln-0*.js` | **4** | deliberately vulnerable **benchmarks** |
| `sast-mbt/tests/integration/fixtures/*.js` | **2** | deliberately vulnerable **integration fixtures** |
| `p0-spike/p0-e2e/fixture/danger.js`, `p0-spike/mcil/sample.c` | **2** | deliberately vulnerable **spike samples** |
| `sast-mbt/libs/**`, `sast-mbt/apps/rules-validate/main.mbt`, `sast-mbt/tests/integration/pipeline.mbt` | **6** | the embedded **older copy of this scanner** — findings on ITS code, not on this tree |
| eight other trees' own code | **10** | the only findings that are about a program this corpus was scanned for |

**So 81 of the 97 are true positives by construction**: the corpora's own
deliberately vulnerable samples, and the scanner found them. **Six** are
findings on a copy of this scanner that another tree carries — an older
version of it, with a `moon.work` workspace and `@fs.read_file` where this
tree has `@fs.read_text` — and they are that copy's problems, not this
tree's. **Ten** are about eight other trees' code, and §3 takes them one by
one.

### 2.1 Why the corpus carries a copy of the scanner

`moonbit_KuiwanCodeSecurity` carries `sast-mbt/` — a **workspace**
(`moon.work`, not a nested `moon.mod`) whose packages are `libs/core-model`,
`libs/rule`, `libs/parser`, `libs/query-engine`, `libs/taint`, … the same
names this module has. It is an **older copy of this very scanner**, and the
six findings on it are the interesting part. They are `MB002` on

```
sast-mbt/apps/rules-validate/main.mbt:61
sast-mbt/libs/cache/cache.mbt:209
sast-mbt/libs/orchestrator/scan.mbt:76
sast-mbt/libs/source-file/discover.mbt:196
sast-mbt/libs/source-file/read.mbt:30
sast-mbt/tests/integration/pipeline.mbt:29
```

and every one of them is `@fs.read_file(<a path the caller supplied>)`. This
tree reads the same files with `@fs.read_text`, so **none of the six fires
here** — and that is the whole point of §6: the rule is right that the path
is untrusted, and it cannot tell a path the program was told to read from a
path that escapes the directory it meant to stay in.

## 3. The ten that are about other trees' code

| the finding | what it is |
| --- | --- |
| `moonbit_EMET` `MB002` `cmd/emetctl/main.mbt:133` | `@fs.read_file(args[1])` — **a true positive**: the path is the user's own command line. The rule's premise holds. |
| `moonbit_TCPDump` `C006` `src/platform/platform.c:62` | `fopen((const char *)path, "rb")` — the path arrives from the MoonBit side. A review prompt, not a defect in the C alone. |
| `moonbit_WindowsSandbox` `MB001` `native/executor.mbt:32` | `@process.run(plan.program[:], plan.args[:], …)` — the program comes from a plan. The taint analysis confirms it because a **parameter** is a source. |
| `moonbit_TCPViewer` `C009` `src/native.c:1013` | **a false positive** — the allocation is checked on the next line, with `if (p)`. §4.1 repairs it. |
| `MB008` × **6** — AddressSanitizer, TCPDump, TCPViewer, ThreadSanitizer, WriteProcessMemory, winappdbg | "FFI boundary: external C linkage" — the rule marks where a file crosses into C. It is a **locator**, not a defect claim, and §6 is about how many of them one file reports. |

## 4. The two repairs, each one measured

### 4.1 `C009` did not read a truthiness guard

C's truthiness rule makes `if (p)` the same test as `if (p != NULL)`: a
pointer used as a condition is true exactly when it is not null, so the
comparison is **implicit** — there is no `BinOp` in the condition and no
`NULL` to match. `libs/lang-c/analyze.mbt` read `p == NULL`, `0 == p` and
`!p`, and did not read `p`.

MEASURED on riantr/moonbit_TCPViewer: `src/native.c` reads

```c
char *p = (char *)malloc((size_t)fsz + 1);
if (p) {
```

and C009 reported the allocation as unchecked. The golden fixture only
covered `if (p != 0)`, so the shape was never exercised.

The repair is `is_truthiness_guard`, in the **`If` branch** of
`has_null_guard` and nowhere else: a plain copy (`q = p`) is not a check,
and a rule that read it as one would cancel the finding on every allocation
that is copied around. The unit suite carries the case, and it carries the
two shapes that must NOT be cancelled — a truthiness test on **another**
pointer, and an allocation with no guard at all.

| | before | after |
| --- | ---: | ---: |
| `moonbit_TCPViewer` `C009` `src/native.c:1013`, strict | reported | **gone** |
| the strict set over 67 trees | **97** | **96** |
| findings **added**, strict | — | **0** |

### 4.2 `MB002` reported a path the program wrote itself

`MB002` is the MoonBit twin of `C006` and `CPP005` — the same CWE-22 path
traversal, on a file the program opens. `C006` and `CPP005` carry the
literal guard, and `CPP005`'s own negative fixture is `fopen("data.txt",
"r")`. `MB002` carried **no** argument predicate at all, so
`@fs.read_file("grammar/grammar.json")` was reported as a traversal of a
path the program wrote itself.

MEASURED on riantr/Workbuddy/moonbit_KuiwanCodeSecurity: **five** findings
sat on literal paths —

| the file | the line | the call |
| --- | ---: | --- |
| `p0-spike/moonbit-grammar/bin/main.mbt` | 5 | `@fs.read_file("grammar/grammar.json")` |
| `p0-spike/moonbit-grammar/rules_check/main.mbt` | 107 | `@fs.read_file("rules_moonbit.json")` |
| `p0-spike/moonbit-grammar/verify/main.mbt` | 11 | `@fs.read_file("corpus/cases.json")` |
| `sast-mbt/libs/taint/taint_test.mbt` | 242 | `@fs.read_file("../../rulepacks/official/rules.json")` |
| `sast-mbt/tests/integration/pipeline.mbt` | 14 | `@fs.read_file("../../rulepacks/official/rules.json")` |

— and **all five** were visible in the report. The repair is one predicate,
`cond("arg")`: the pack's own helper for "the capture is not a string
literal", which **25** other rules already use on a call argument.

The golden fixture carries the guard: `tests/fixtures/MB002/negative.mbt`
now reads a literal path as well, so the negative case fails without the
predicate.

**What it costs.** A path built by **concatenation** from a literal —
`@fs.read_file("dir/" + name)` — starts with a quote and is not reported
either. That is the pack's convention for every other sink-argument rule,
not a new policy, and it is the trade this repair makes.

## 5. What the report mode was hiding

The report diff is **6 removed and 1 added**, and the added row is not a new
finding:

```
moonbit_KuiwanCodeSecurity | MB002 | sast-mbt/tests/integration/pipeline.mbt | 29 | 14 | high
```

Before the repair that file's **`pipeline.mbt:14`** — the literal path — was
reported and **`:29`** was not, though both are the same rule on the same
file. MEASURED with the pre-change scanner on `sast-mbt/tests/integration`:

| | the findings |
| --- | --- |
| before | `JS001` `fixtures/danger.js:2`, `JS001` `fixtures/suppressed.js:3`, `MB002` `pipeline.mbt:14` (**low**) |
| after | `JS001` `fixtures/danger.js:2`, `JS001` `fixtures/suppressed.js:3`, `MB002` `pipeline.mbt:29` (**high**) |

**So the before-report understated one high-confidence finding**, and the
repair replaced a low-confidence one with the high-confidence one that was
always there. The strict set is unaffected either way: `strict` prunes the
weak verdict **before** the dedupe, so `:29` was already the survivor there.

## 6. The limitation the corpus exposed, measured and not repaired

### 6.1 One finding per file, when the rule's snippet is a constant

The fingerprint is `sha256(rule_id + "|" + snippet)` and the snippet is the
**primary capture**. A rule whose primary capture is a **constant** therefore
gives every one of its findings in a file the same fingerprint, and the
dedupe — which is per `(path, fingerprint)` — keeps the first.

The README already writes this down for the **IR** rules, which carry no
snippet at all. It is not written down for the **tree-sitter** rules, and the
corpus measures it. The counts are over the corpus's **own** code:
`.mooncakes/`, `_build/` and `.repos/` are skipped by the scanner and are not
counted, and the table counts only the files that hold **more than one**
match — a file with a single match loses nothing.

| the rule | the snippet | the matches | the files | the reported |
| --- | --- | ---: | ---: | ---: |
| `MB008` (`extern "C"`) | `"C"` | **126** | **6** | **6** |
| `MB002` (`@fs.read_file`) | `@fs` | **8** | **4** | **4** |
| `MB001` (`@process.run`) | `@process` | **3** | **1** | **1** |
| `JS001` (`eval`) | `eval` | **6** | **3** | **3** |

The `JS001` row counts the six `eval` calls that the inline `// sast-ignore`
directive does not already remove, and `MB008`'s **126** is the sum over
`winappdbg/ffi.mbt` (**52**), `TCPDump/src/platform/platform.mbt` (**25**),
`TCPViewer/src/ffi.mbt` (**23**), `AddressSanitizer/native/bridge.mbt`
(**17**), `ThreadSanitizer/native/bridge.mbt` (**6**) and
`WriteProcessMemory_DebugActiveProcess/src/ffi.native.mbt` (**3**).

The sharpest instance is the corpus's own: `winappdbg/ffi.mbt` declares
**52** `extern "C"` functions and the scanner reports **one**. And
`sast-mbt/tests/integration/fixtures/suppressed.js` says, in its own first
line, `// baseline: two eval calls` — and the scanner reports **one** of
them. (The third `eval` in that file is dropped by an inline
`// sast-ignore: JS001`, which is the directive working.)

The cost is a real false negative and not only a count.
`moonbit_EMET/cmd/emetctl/main.mbt` reads **two** user-supplied paths:

```moonbit
let config_text = @fs.read_file(args[1]).text()
...
let observations_text = @fs.read_file(args[2]).text()
```

and **only the first is ever reported**. MEASURED with both scanners, before
and after §4.2, on `cmd/emetctl`: one finding, `MB002` `main.mbt:133`, high.

**This round did not repair it, and the reason is worth naming.** The
dedupe's key is the fingerprint, and the **baseline** comparison depends on
that fingerprint: `--baseline` matches on it, so that a formatting-only edit
is not a new finding. Changing the dedupe key moves **every** count the
corpus has, and the question it opens — "is one finding per file a
**locator** the product wants, or a **suppression** it does not?" — is a
decision about the gate, not a repair. It is written down here and in the
README instead.

### 6.2 Two limits that are limits, not defects

The taint analysis is **intra-function**, and the corpus shows its reach
twice. `moonbit_QiAnXin/native/native.mbt:349` runs `@process.run(
template.program, …)` inside a **closure**, and the closure has no
parameters of its own, so the enclosing function's `template` is one hop out
of reach and the finding is **low** confidence. `moonbit_PlatformIO/src/
device/device.mbt:133` runs `@process.run(self.command, …)`, and the
receiver is not caller-supplied data, so the same is true there. Both are
the analysis's documented boundary and neither is repaired this round.

`MB008` is a **locator**: it says where a file crosses into C and it claims
nothing about whether that crossing is safe. Six findings across the corpus's
other trees is what that rule says about them.

## 7. The default output, tree by tree

`--taint` defaults to `off`, and `C009` and `MB002` are **host-side** rules,
so this round's repairs **do** move the default output — the C009 finding is
one the default printed. The claim to check is therefore not "byte-identical"
but "**only the trees the repairs name, and there only the rows the repairs
name**".

The two scanners — the one built from `391124d` and the one this round
produces — were both run over all **67** trees in the default mode, and the
two console outputs were compared **per tree, by SHA-256**:

| | the number |
| --- | ---: |
| the trees compared | **67** |
| **identical** | **65** |
| different | **2** |

The two that differ differ **only** by the rows the repairs name:

| the tree | the rows |
| --- | --- |
| `moonbit_TCPViewer` | **removed**: `src/native.c:1013:1 C009 [high] Unchecked malloc result` — the false positive of §4.1. The findings line goes **2 → 1**. |
| `moonbit_KuiwanCodeSecurity` | **removed**: the five literal-path `MB002` rows of §4.2 — `p0-spike/moonbit-grammar/bin/main.mbt:5`, `rules_check/main.mbt:107`, `verify/main.mbt:11`, `sast-mbt/libs/taint/taint_test.mbt:242`, `sast-mbt/tests/integration/pipeline.mbt:14`. **added**: `sast-mbt/tests/integration/pipeline.mbt:29:14 MB002 [high]` — the finding the dedupe had masked (§5). The findings line goes **107 → 103**. |

**No other tree's output moved by a byte.** The repairs are host-side rules,
so they are visible in the default output — that is the point of measuring it
rather than asserting it.

### 7.1 The 43-tree sweep, measured again

The README's claim that the qoder corpus's default output is byte-for-byte
stable is a **measured** claim, and this round changed the rule pack, so it
was measured again rather than assumed: the same two scanners over the same
**43** trees, in the default mode, compared per tree by SHA-256.

| | the number |
| --- | ---: |
| the trees compared | **43** |
| **identical** | **43** |
| different | **0** |

**Zero** of **43** moved. The reason is worth naming, because the rule pack
did change: the qoder corpus's two `MB002` findings are
`@fs.read_file(path)` and `@fs.read_file(full_path)` — paths the program
**computed**, not literal ones — so the new literal guard does not reach
them. And its six `C009` findings are unguarded allocations, three of them
inside a `return`, so the new truthiness guard does not reach them either.

The two corpora together make the point the README now makes: a repair that
**does** reach a finding moves the default output, and a repair that does
not, does not.

## 8. The gate on this tree

`bash scripts/verify.sh` — **14 steps, ALL CHECKS PASSED**:

| the gate | the number |
| --- | --- |
| `moon check` on the four backends | **330 / 330 / 11 / 10 warnings, 0 errors** — unchanged |
| the unit suite | **313 / 313** on `native` and `wasm`, **242 / 242** on `js`, **241 / 241** on `wasm-gc` |
| the cram suite | **37 / 37** |
| the golden rule pack | **84** rules, detection **100.0 %**, false-positive **0.0 %** |
| the coverage gate | `libs/**` aggregates **2277 / 2488 = 91.5 %** (floor 90 %), every file ≥ 75 % |
| the C IR regression | **23 / 23** |
| the WASM build and the resident daemon | both **PASSED** |

The unit suite is **+1** on `native` and `wasm`, and **+1** is exactly the
number of cases this round added to `libs/lang-c` (`analyze_test.mbt`). The
package is `+native+wasm` — it drives the vendored MCIL front end, whose
package imports `moonbitlang/core/async/process`, and a process exists on
those two backends alone. The C IR regression is **+1** for the same reason:
it is the same package's suite.

**And the README carried a stale number.** It said the cram step runs
**32 cases**; the gate measures **37** — `2 document(s) with 37 testcase(s):
37 succeeded, 0 failed and 0 skipped`. The number is now the measured one.

**And the publish dry run.** `moon publish --dry-run` builds the package from
source the way the registry will, and it reported **Check passed** — the
artifact builds against its published dependencies, which is the check that
matters and the one the vendored grammars exist for. It then stopped at the
registry with **409 Conflict**: *"The version you are attempting to upload
(0.4.6) is duplicated with an existing version (0.4.6)."*

That is the expected result — **0.4.6 is already published** — and it is the
second time this document has to say the same thing: **the next release must
bump the version**, because this round moved `rules.json` as well as the
manifest the fourth round moved.

**And the pack's bytes moved.** `rules_sha256` is
`f67f75b61b8253f7030d36b52a0eefd3f816561eb2b7d8cddfd2aa0f64bb8d94`, and it
**was** `31f1ae6dff6349b81c178e0a226f6a2ac5b9763b0d520047fe4c5646de7b290e`
— the value the fourth round recorded, because that round changed only the
taint manifest. `taint_sha256` did not move this round, and it is
`60f8dc57684df6b8b35a47dc4a53490a421231a2170fa5f20feb402e46eabb1d`. **The
next release must bump the version**: it now has to carry a changed
`rules.json` as well as a changed `taint.json`.

## 9. Reproduce

```sh
# the scanner
moon build --target native apps/scan

# the corpus, one tree at a time, in the two modes
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy \
  --taint report --out .tmp-fp/wb-report.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy \
  --taint strict --out .tmp-fp/wb-strict.tsv

# the before/after: check the previous commit out, build it, keep the
# scanner, and sweep again
git checkout 391124d && moon build --target native apps/scan
cp _build/native/debug/build/apps/scan/scan.exe .tmp-fp/scan-wb-before.exe
git checkout master && moon build --target native apps/scan
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint strict \
  --exe .tmp-fp/scan-wb-before.exe --out .tmp-fp/wb-strict-before.tsv
diff .tmp-fp/wb-strict-before.tsv .tmp-fp/wb-strict.tsv

# the masking the report mode hid, on the file it happened on
scan.exe D:/src/Workbuddy/moonbit_KuiwanCodeSecurity/sast-mbt/tests/integration \
  --taint report --format json

# the probes, and the table they must match
python scripts/qa/gen_taint_probes.py
python scripts/qa/run_taint_probes.py --expect scripts/qa/taint/expected.tsv

# the default output, per tree, by SHA-256: the same two scanners, the
# default mode, and the two console sweeps compared tree by tree
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint off \
  --exe .tmp-fp/scan-wb-before.exe --console-dir .tmp-fp/wb-off-before
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint off \
  --console-dir .tmp-fp/wb-off-after

# the gate
bash scripts/verify.sh
```


# The Workbuddy corpus round, second time — the two trees that arrived after, the `@fs` read family, and a C file the front end could not read

**Date:** 2026-12-08.
**Corpus:** `D:\src\Workbuddy` — **69** trees. The 12-06 section above measured
**67**.
**Tool:** this tree, **0.4.8** plus the two repairs this document describes.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

The 12-06 section is left exactly as it was measured — a dated measurement is a
measurement of that day. This one re-runs the same sweep over the corpus as it
stands, covers the two trees that arrived since, and records the two repairs
the corpus asked for.

## 1. What was measured

| | the number |
| --- | ---: |
| the trees | **69** |
| the files the scanner **read** | **1,473** |
| the files it **skipped**, with a reason | **1,411** |
| the corpus's own source files | **1,517** |
| the findings, `--taint strict` | **97** → **116** |
| the findings, `--taint report` | **116** → **140** |
| the findings **removed**, strict | **0** |
| the findings **added**, strict | **19** — all of them `MB002`, and §6 says what they are |
| the findings **added**, report | **24** — the same rule, with the weak verdicts `strict` prunes |
| the parse warnings over the corpus | **76** (was **77**) |

## 2. The 67 old trees reproduce, byte for byte

The claim to check is not "the same numbers" but "**the same rows**". The two
sweeps of 12-08 and the two of 12-06 were compared **row by row**:

| | the rows on 12-06 | the rows on 12-08 |
| --- | ---: | ---: |
| `--taint strict` | **96** | **96** — identical, row for row |
| `--taint report` | **115** | **115** — identical, row for row |

**And that holds although the corpus moved under the scanner.** Two of the 67
trees were edited after the 12-06 round: `moonbit_TCPViewer` (7 files, 12-07
22:38–22:46) and `moonbit_ProcMon` (1 file, 12-07 22:32). The sharpest
instance is the one the 12-06 section names — the false positive of §4.1 there,
`C009` on `moonbit_TCPViewer/src/native.c:1013` — and **the corpus's own file
has moved**: the `malloc` that the finding was about is now on line **1024**:

```c
1023:     if (fsz > 0 && fsz < 4 * 1024 * 1024) {
1024:       char *p = (char *)malloc((size_t)fsz + 1);
1025:       if (p) {
```

The **pre-repair** scanner follows the file to its new line and reports
`C009 src/native.c:1024:1`; the **current** one cancels it, because the guard
is on the next line. So the row does not move — the two builds agree, and they
agree for the reason the 12-06 round gave.

## 3. The drift, attributed

| | 12-06 | 12-08 | the difference |
| --- | ---: | ---: | --- |
| the files read | **1,423** | **1,473** | **+50** = the two new trees (28 + 22) |
| the files skipped | **1,362** | **1,411** | **+49** = the two new trees (22 + 26) **+1** |
| the corpus's own source files | **1,467** | **1,517** | **+50** = the two new trees |

The **+1** is `moonbit_TCPViewer/.workbuddy/memory/2026-12-07.md`, and it is
attributed, not inferred: the file was **created** 2026-12-07 22:46, and the
scanner's own report of that tree names it, with the reason
`unregistered-language`:

```
.workbuddy/memory/2026-12-07.md (unregistered-language)
```

## 4. The two new trees

Before this round's repairs (§6 adds one finding to one of them):

| the tree | created | read | skipped | findings | warnings |
| --- | --- | ---: | ---: | ---: | ---: |
| `moonbit_Acunetix` | 2026-12-06 22:46 | **28** | **22** | **0** | **0** |
| `moonbit_BurpSuiteProfessional` | 2026-12-08 20:42 | **22** | **26** | **1** | **0** |

**`moonbit_Acunetix`'s zero is a measured true negative, not a silent skip.**
The tree holds 25 `.mbt` files and its scanner read 28 of its 50 own files, so
the files were read. It has **no** `@process.run`, **no** `@fs.read_file` and
**no** `eval`/`exec` — the sinks the 84 rules name — and its three
`@fs.read_text` calls take a **variable** (`path[:]`, a path the program built
from a directory and a name it read out of that directory), which is not a
string literal, so the rule of §6 reports one of them: after the repair the
tree carries **1** finding, `MB002` on `scan/persist.mbt:259`.

## 5. The one new finding, and what it is

Before this round's repairs, the two new trees brought exactly **one** finding:

```
moonbit_BurpSuiteProfessional | CFG007 | config/burp.example.json | 24 | 9 | high
```

`CFG007` is "Wildcard host binding", CWE-942, and its own golden fixture
writes its contract down: a configuration pair whose key contains `host` and
whose value contains `*`. The corpus's line 24 is

```json
23:         "action": "Exclude",
24:         "host": "*",
25:         "path_prefix": "/static",
```

— so it **matches the rule's contract exactly**, and by the rule's own
fixture it is a **true positive**.

**But it is not what the rule's message says.** The message says *binding*,
and the thing the rule found is a **scope filter**: `moonbit_BurpSuiteProfessional`'s
own `scope/scope.mbt:80` says that a host of `*` means *all hosts* for a
scope rule, and the proxy's actual bind is the loopback address the config
carries (`"listen": "127.0.0.1:8080"`).

**This round did not repair it, and the reason is worth naming.** The rule's
two predicates are `contains(key, "host")` and `contains(val, "*")`, and the
host-side predicates are **ANDed** and carry no regex, so they cannot tell a
scope filter's wildcard from a bind's wildcard. Narrowing the rule would
change its contract for every user on the strength of **one** sample, and the
pack's path-traversal boundary is the **read** side in every language — there
is **no** write-side path rule in any of them. It is written down here and in
the README instead.

## 6. The `@fs` read family — a blind spot the corpus found on the scanner itself

`MB002` named **one** API: `text_equals(fn, ".read_file")`. The MoonBit stdlib
has **five** read APIs — `read_file`, `read_text`, `read_binary`,
`read_file_to_bytes`, `read_lines` — and the other four were invisible to the
rule. (The stdlib the corpus's trees build against; this tree's own vendored
`moonbitlang/async` 0.22.9 carries only `read_file`, and the corpus's trees
carry the newer `@fs.read_text`, `@fs.write_text` and `@fs.read_dir`.)

MEASURED on the 69-tree corpus, before the repair:

| the `@fs` call | the calls | in files | in trees |
| --- | ---: | ---: | ---: |
| `@fs.read_file` | **21** | — | — |
| `@fs.read_text` | **38** | **22** | **11** |
| `@fs.write_text` | **47** | — | — |
| `@fs.write_file` | **27** | — | — |

**32** of the 38 `@fs.read_text` calls take a path that is **not** a string
literal — the exact shape `MB002` already reports for `@fs.read_file`.

**And the scanner had the blind spot on itself.** MEASURED on this tree, seven
calls of its own were invisible to its own scanner:
`libs/cache/cache.mbt:209` and `:312`,
`libs/source-file/discover.mbt:196`, `libs/orchestrator/tree.mbt:51` and `:80`,
`src/command/backend.mbt:17` and `apps/rules-validate/main.mbt:61`.

**The repair** is two predicates: `text_equals(fn, ".read_file")` becomes
`contains(fn, "read_")` **and** `not_contains(fn, "read_dir")`. `contains` is
the pack's own way of naming a family (`CFG001` names every key that contains
`password`, `CFG006` every key that contains `token`), it needs no regex, and
the method name of `@fs.read_file` is `.read_file`, so `read_` matches the
read family and not `@fs.readdir`.

**A directory listing is not a file read, and the rule does not take it.** The
two spellings of the listing are `read_dir` (the current stdlib) and `readdir`
(the older one), and the **first** of them matches the prefix — so without the
second predicate the rule would mean two different things under two
spellings. MEASURED on the qoder corpus: `moonbit_Merico/source/scan.mbt:134`
is `@fs.read_dir(directory)`, and with the prefix alone the rule reported the
listing and dropped the file read at `:179` that it had reported before, in the
same file. With `not_contains` the listing is out of the rule's scope, the
file read stays, and the rule means the same thing under both spellings. The
pack's other path rules are content reads too (`JS010` `fs.readFile`, `C006`
and `CPP005` `fopen`).

**MEASURED on the qoder corpus** (`D:\src\qoder\Projects`, 43 trees) as well: the
same 43 trees in the default mode, tree by tree, by SHA-256, against the
**0.4.8** rule pack — **20** trees are identical and **23** differ, and the
difference is **61** new `MB002` findings and **0** removed. The qoder corpus
carries the same `@fs` read family, and the rule's findings grow the same way.

**Those are two measurements, and they are not the same number.** The SHA-256
compares the console output, and the message is part of it: **21** trees carry
the same findings and **22** carry new ones, and the twenty-third differing
tree is `moonbit_Merico`, whose two `MB002` findings are the **same** findings
with a **reworded message**. MEASURED over the finding identity
(`path:line:column` plus the rule) instead of the text: **61** added, **0**
removed, every added one `MB002`.

**The effect, on the corpus:**

| | before | after |
| --- | ---: | ---: |
| `--taint strict` | **97** | **116** (**+19**) |
| `--taint report` | **116** | **140** (**+24**) |
| findings removed | — | **0** |
| the new findings' rule | — | `MB002`, every one of them |

The **19** strict findings sit in **19** files across **13** trees. Two of them
are worth naming, because they show the family rule earning its keep:
`moonbit_CFFExplorer/cmd/main/main.mbt:102` is `@fs.read_file_to_bytes(path)` —
the third member of the family, not `read_text` — and
`moonbit_BurpSuiteProfessional/intruder/intruder.mbt:52` is
`@fs.read_lines(path)`, the fourth.

**What they are.** They are the same kind of finding the 12-06 round already
classified, and they fall into two classes:

- **the user's own command line** — `moonbit_WDAC/cmd/main/main.mbt:13` reads
  `args[1]`, and `moonbit_BurpSuiteProfessional/cmd/burp/main.mbt:231` reads the
  `--request` flag. The 12-06 round called the identical shape in
  `moonbit_EMET` "**a true positive**: the path is the user's own command
  line. The rule's premise holds."
- **a path the caller supplied** — `moonbit_CFFExplorer`'s `load_pe(path)`,
  `moonbit_BurpSuiteProfessional`'s `payloads_from_file(path)`,
  `moonbit_QiAnXin/persist/file.mbt:68`'s `read_text(path)`.

They are **review prompts**, which is what `MB002` has always been: the rule
cannot tell a path the program built from a path that came from outside, and
the taint analysis is the designed answer to that. All 19 carry
**high** confidence.

**One finding per file, and why the fixture cannot hold two.** The rule's
snippet is the constant `@fs`, so two findings of it in one file carry the
same fingerprint and the per-`(path, fingerprint)` dedupe keeps one — the
limitation the 12-06 section measures as "One finding per file, when the
rule's snippet is a constant", and one that is deliberately **not** repaired
(it is a decision about the gate). So the golden fixture **cannot** carry two
positive cases in one file: the second one would never be reported, and the
gate would be checking a case that cannot fire.

**So the gate grew a case instead.** `scripts/check_golden.py` now accepts
**more than one positive FILE** per rule, and `scripts/gen_rulepack.py` writes
the second one. `MB002` carries `positive.mbt` (`read_file`) and
`positive_read_text.mbt` (`read_text`), each with its own path, so both
findings survive and both are checked. The gate's verdict on the tree with
the repair: **84** rules, detection **100.0 %**, false-positive **0.0 %**.

## 7. The four C files that got no IR analysis

The corpus's **13** MCIL parse failures — **12** after the repair of §8 — are
**9** of the corpus's own deliberately broken fixtures (the embedded scanner
copy's `C001`–`C006` one-liners, which are a statement and not a function) and
**4** real files. The 4 are:

| the file | the front end's complaint | the class |
| --- | --- | --- |
| `moonbit_winappdbg/win32_shim.c` | `Unexpected token KwDeclspec at line 509` | **a missing parser branch** — §8 |
| `moonbit_WriteProcessMemory_DebugActiveProcess/src/win32_stub.c:86` | `Expected ';', got identifier 'VirtualAllocEx'` | the macro boundary |
| `moonbit_TCPDump/src/platform/platform.c:61` | `Expected ';', got '{'` | the macro boundary |
| `moonbit_ThreadSanitizer/native/mbstub.c:110` | `Expected ';', got '{'` | **both branches of a conditional** — see below |

The two macro ones are the shape the README already writes down — a macro
where a declaration specifier belongs is an unknown identifier there, so the
front end reads it as a type name and then wants a `;` — and `MOONBIT_FFI_EXPORT`
in front of a definition is the README's own example.
`MBW_WINAPI` is the same thing in the same file (`#define MBW_WINAPI __stdcall`),
and `MOONBIT_FFI_EXPORT` is not defined anywhere in its tree at all: it comes
from the MoonBit FFI header, which the scanner never sees.

**The third one is a shape the README does not name, and it is worth naming.**
`moonbit_ThreadSanitizer/native/mbstub.c` fails on

```c
#ifdef _WIN32
static DWORD WINAPI mb_tsan_racy_worker(LPVOID arg) {
#else
static void *mb_tsan_racy_worker(void *arg) {
#endif
```

MEASURED by bisection, on four probe files: the same function **without** the
`#ifdef` parses cleanly; with the `#ifdef`/`#else` around two definitions it
fails with "Expected ';', got '{'". The front end evaluates **no** condition,
so **both** branches of a conditional are parsed as live code — the second
definition is read as a statement inside the first function's body.

**This round did not repair it.** Choosing a branch would be a **guess** about
the target platform, and a guess here is worse than a warning: the scanner
would analyze the wrong code. Evaluating the condition is the same missing
**preprocessor** subsystem as macro expansion, and that is a whole subsystem
rather than a patch.

## 8. The repair: a `__declspec` in a block-scope declaration

`__declspec` was **already** known to the front end — the lexer has had the
token `KwDeclspec` since the beginning — and the parser already had **nine**
branches for it: the declaration's specifier list, the struct and union
members, the struct field, the enumerator, the attribute list, the pointer
declarator, the parenthesised declarator, and the two label forms.

**The statement parser was the one place that had none**, and the statement
parser is what reads a **local variable**. So
`__declspec(align(16)) CONTEXT ctx;` inside a function body stopped the
declaration's specifier list, and the whole file failed to parse.

MEASURED on `riantr/Workbuddy/moonbit_winappdbg`: `win32_shim.c` declares it
at line 509, the front end failed there, and **730** lines of C — including
the file's two `free` calls and eight `memcpy` calls — got **no** `C009`/`C010`
analysis at all.

**The repair** is one arm in `parse_statement`: a declaration whose specifier
list opens with an annotation is parsed by the ordinary path, and the
annotation is carried in the specifier list as an attribute, the way
`__attribute__` is. Its **meaning** (the alignment, the `dllexport`) is not
modelled, because the analysis needs the structure of the code and not its
layout.

**The effect, measured:**

| | before | after |
| --- | --- | --- |
| the tree's warnings | **21** | **20** |
| the MCIL parse failure | `Unexpected token KwDeclspec at line 509` | **gone** |
| the findings over the whole corpus | **97** | **97** — **identical, row for row** |
| the unit suite | **313** | **316** — the three new cases |

The twenty warnings that remain on that tree are the **tree-sitter** C
grammar's — a different component — reporting `syntax error` on the
`MOONBIT_FFI_EXPORT` macro lines. MEASURED on four probe files: the MCIL
front end and the tree-sitter grammar fail on **different** things, and the
tree-sitter one does not know `__declspec` either.

**And it is worth saying what the repair did NOT do: it found no bug.** The
file it recovered has no `malloc`, no `system()` and no format string, so the
IR rules had nothing to say about it. The repair buys **coverage**, not
findings.

## 9. Twenty fixtures that no scanner can read

The corpus's embedded copy of this scanner (`moonbit_KuiwanCodeSecurity/sast-mbt`)
still uses the **pre-0.1.1 fixture extension**, `.mb`. All **20** of its
MoonBit golden fixtures — `MB001` through `MB010`, positive and negative — are
therefore skipped:

```
sast-mbt/tests/fixtures/MB001/negative.mb (unregistered-language)
sast-mbt/tests/fixtures/MB002/negative.mb (unregistered-language)
...
```

The scanner names the reason, so nothing is silent; but **one rule's whole
fixture set is invisible** in that copy — including the ten pairs that are
deliberately vulnerable code. This tree's own extension is `.mbt`, the real
one, and its 84 fixture directories are read.

## 10. The gate on this tree

**The first run of the gate on this tree FAILED**, at step 11, and the failure
says more than the pass that followed it.

`scripts/check_sharded.py` pins a contract: every positive fixture the
official pack declares must survive `strict`. The reason is in the taint
manifest — `rulepacks/official/taint.json` declares `var_user_path` as a
moonbit **source** (a lowercase identifier containing `user_path`), and `MB002`
is a taint **sink** (`capture: arg`). So a positive fixture whose path
argument is `user_path` is still reported in `strict`, and one whose argument
is anything else is **pruned**. The new fixture — the second positive **file**
that the `MB002` repair needs — named its path `other_path`, which no source
matches, and the gate stopped with:

```
  strict pruned declared positives: ['MB002/positive_read_text.mbt']
```

**The repair is in the fixture, not in the manifest.** `taint.json` is
hand-maintained, and a source named after a fixture would be pollution. The
manifest already says what a user-supplied path looks like, so the fixture says
it too: the path argument is `user_path`.

**And the gate's own message was wrong.** `check_sharded.py` printed
`SHARDED CHECK PASSED` and exited **1** at the same time — the verdict and the
exit code contradicted each other, and the log's last line said PASSED while
the gate had stopped. It now prints `SHARDED CHECK FAILED` when it fails. A
message that contradicts the exit code is worse than no message: it is read as
the verdict.

**The second run: 14 steps, ALL CHECKS PASSED.**

| the gate | the number |
| --- | ---: |
| `moon check` on the four backends | **330 / 330 / 11 / 10 warnings, 0 errors** — unchanged |
| the unit suite | **316 / 316** on `native` and `wasm` — **+3**, the three new `__declspec` / `__attribute__` cases |
| the cram suite | **37 / 37** |
| the golden rule pack | **84** rules, detection **100.0 %**, false-positive **0.0 %** |
| the coverage gate | `libs/**` aggregates **2277 / 2488 = 91.5 %** (floor 90 %), every file ≥ 75 % |
| the C IR regression | **26 / 26** — **+3** |
| the WASM build and the resident daemon | both **PASSED** |

**And the pack's bytes moved.** `rules_sha256` is now
`7e6d41168dd4b08a1db6c5771ff4add072f15060aa250af73892d9a7b103f4d5` — it **was**
`f67f75b61b8253f7030d36b52a0eefd3f816561eb2b7d8cddfd2aa0f64bb8d94`, the value
the 12-06 round recorded. `taint_sha256` did **not** move: it is
`60f8dc57684df6b8b35a47dc4a53490a421231a2170fa5f20feb402e46eabb1d`, the same
value the 12-06 round recorded, because this round touched the rules and not
the taint manifest. **The next release must bump the version**: `rules.json`
moved.

**And the pack's interface file moved with it.** `rulepacks/official/
pkg.generated.mbti` carries `RULES_SHA256` as a constant, so it is a
**generated** file like the rest of the pack, and it is regenerated with
`moon info -p rulepacks/official` — `moon build` and `moon check` do **not**
write it. MEASURED: the file was stale after the pack changed, and `moon info`
put the new digest in it.

## 11. The tree's own digest, and what the published artifact says about it

The README's determinism claim names **three builds over one tree** and one
digest. This round moved the rule pack, so that claim has to be measured
again, and the answer is no longer "one digest".

MEASURED over the `tests/fixtures` tree of this tree:

| the build | the SHA-256 of `findings.json` | the findings |
| --- | --- | ---: |
| this tree's **native** build | `06E69E49743DEC9329BB1527C4CE215B5C90ACDC7556C8938940B1953513D8DB` | **86** |
| this tree's **wasm** build (`moon run --target wasm`) | the **same** `06E69E49…` | **86** |
| the **published 0.4.8** artifact (`moonx riantr/LunaShield@0.4.8`) | `720D61B25243B65C494D12FA339DAE1557F70B7066436FBEB9931E3EAEE4568B` | **85** |
| a local build of the **`v0.4.8`** tag | the **same** `720D61B2…` | **85** |

**Two builds of this tree agree, and the published 0.4.8 does not — and the
difference is exactly `MB002`.** Comparing the two reports finding by finding:
the current tree has **one** finding the 0.4.8 build does not —
`MB002` on `MB002/positive_read_text.mbt`, the read-family case — and the
**85** findings they share differ in **one** thing: the message, because the
0.4.8 pack words the rule `fs.read_file with untrusted path` and this one
words it `an fs read with an untrusted path`. The fingerprints are identical
(all **85**), because a fingerprint is `sha256(rule_id + "|" + snippet)` and
the snippet is `@fs` in both.

**So the rule pack is part of the digest, and a README that quotes a digest is
quoting a fact about a tree.** The old wording — that the native build, the
wasm build and the file the registry serves agree — was true when the rule
pack was the published one, and it stopped being true the moment this tree
moved the rules.

**Two older digests were re-measured here rather than carried over.** The
published 0.4.8 artifact over the tree it was published with hashes to
`5AFEAF992116C21E1B9429910E5605FBB85646F723CE3249063D82EF8EEBAB33`, and the
published 0.4.7 artifact over the 0.4.7 tree hashes to
`3FF533D1C8E158C65AE6C5F9C4D56537FBB6C5CE57D5E9E73DB12D0865C16502` — the two
files are **28,103 B** each and differ in **exactly one byte**, at offset 16:
`'8'` against `'7'`, the version string.

**And the third one names the tree, because the digest is a fact about a
tree.** The published 0.4.6 artifact over the **0.4.7** tree hashes to
`D15E7C081BD836EC17E7049ACA01EA56513E28FB5FDE0FB36BFD3899D10AB6BD` — the
value the README quotes — and over its **own** tree it hashes to
`FCEA9BBD75D097ED69114B7E26A1BAAE82D40C13BCF316C62B54E7787B99708A`, because
that tree's fixture set was smaller: **252** files and **16,670 B**, where the
0.4.7 tree holds **16,738 B** in the same **252** files. That is where the
README's stale **16,670 B** came from — a number measured two releases ago and
never moved when the fixtures grew.

**And the fixture tree's own size was stale in the README.** It said **16,670
B**. MEASURED over the tree at `v0.4.8` and at `HEAD` — the two are identical,
`git diff v0.4.8 HEAD -- tests/fixtures` is empty — the tree is **16,738 B** in
**252** files, and after this round's second positive file it is **16,940 B**
in **253**. The scan's own `bytes_scanned` says the same number, so the README
and the report agree on it now.

## 12. Reproduce

```sh
# the scanner
moon build --target native apps/scan

# the corpus, one tree at a time, in the two modes
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy \
  --taint strict --out .tmp-fp/wb-strict.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy \
  --taint report --out .tmp-fp/wb-report.tsv

# the same rows as the 12-06 round, which is what "reproduces" means here
diff .tmp-fp/wb-after-strict.tsv .tmp-fp/wb-strict.tsv
diff .tmp-fp/wb-after-report.tsv .tmp-fp/wb-report.tsv

# the __declspec repair, on the file it repairs
scan.exe D:/src/Workbuddy/moonbit_winappdbg --format console --fail-on never

# the __declspec repair, in isolation: four probe files
#   t1 a macro where a declaration specifier belongs
#   t2 a pointer-to-void return type
#   t3 two definitions in the two branches of an #ifdef
#   t4 a __declspec in a block-scope declaration
scan.exe .tmp-fp/mcil-probe --format console --fail-on never

# the @fs read family, and the rule pack's own contract
cat rulepacks/official/rules.json | grep -A6 '"MB002"'
cat tests/fixtures/MB002/expected.json

# the golden gate, which now checks a second positive FILE
python scripts/check_golden.py

# the gate step that failed the first time, and its contract
python scripts/check_sharded.py

# the three builds over one tree, and the digests they give
scan.exe tests/fixtures --format json --out .tmp-fp/selfcheck --fail-on never
moon run --target wasm apps/scan -- tests/fixtures --format json --out .tmp-fp/wasm --fail-on never
moonx riantr/LunaShield@0.4.8 tests/fixtures --format json --out .tmp-fp/moonx-048 --fail-on never
sha256sum .tmp-fp/selfcheck/findings.json .tmp-fp/wasm/findings.json .tmp-fp/moonx-048/findings.json

# the gate
bash scripts/verify.sh
```

# The 0.4.9 release round — the version that carries the two repairs, and what it moves

**Date:** 2026-12-09.
**Corpus:** `D:\src\Workbuddy` — **70** trees. The 12-08 section measured **69**;
one tree arrived since (`moonbit_Checkmarx`).
**Tool:** this tree, **0.4.9**.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

The 12-06 and 12-08 sections are left exactly as they were measured — a dated
measurement is a measurement of that day. This one records **the release** of
the two repairs the 12-08 round asked for, and what the version bump itself
moves.

**The reason this release exists is a missing report, not a new finding.**
Both repairs were measured on the 12-08 round and are already in the tree at
`4b26e7f`. The registry serves one artifact per version, and the version it
serves — 0.4.8 — was built from a tree **before** both repairs. So a user of
`riantr/LunaShield@0.4.8` gets a scanner that cannot see the `@fs` read
family, and cannot read a C file that declares `__declspec` in a block scope.
The rule pack's bytes moved, so the version had to move with them.

## 1. What was measured

| | the number |
| --- | ---: |
| the version | **0.4.9** |
| the sites the version lives in | **21** — `bump_version.py` reported `bumped 0.4.8 -> 0.4.9 in 21 site(s)`, **0** `STALE` |
| the rule pack's `rules_sha256` | **7e6d4116…** — **unchanged** from the 12-08 round |
| the rule pack's `taint_sha256` | **60f8dc57…** — **unchanged** from the 12-08 round |
| the trees the corpus holds now | **70** (was **69**) |
| the findings over the **69** old trees, strict | **116** — row for row identical to the 12-08 round |
| the findings over the **69** old trees, report | **140** — row for row identical to the 12-08 round |
| the findings the **70th** tree brings | **11** strict, **13** report |
| the findings **removed** anywhere | **0** |
| the qoder corpus, 43 trees, default output | **43 / 43** identical to the 0.4.8 build once the version banner is normalised |
| the published 0.4.8 artifact over the published module | **131** findings |
| this tree's 0.4.9 build over the same module | **138** findings — **+7**, all `MB002`, **0** removed |

**The version bump moves no rule.** `rules.json` and `taint.json` carry the
same two digests as the 12-08 round, so the pack's **content** did not move —
only its `version` and `analyzer_min_version` fields, which are the two keys
`manifest.json` carries beside the digests. That is why the 69 old trees come
back **row for row identical**.

## 2. The corpus grew, and the old trees did not drift

The 12-08 round's claim is about **rows**, not about counts, so it is checked
row by row. MEASURED over the corpus as it stands today, against the 12-08
round's own tables:

| mode | the 12-08 round | now, over the same 69 trees | added | removed |
| --- | ---: | ---: | ---: | ---: |
| `--taint strict` | **116** | **116** | **0** | **0** |
| `--taint report` | **140** | **140** | **0** | **0** |

**Zero added, zero removed, in both modes.** The corpus's 70th tree,
`moonbit_Checkmarx` (199 files), brings **11** strict and **13** report
findings of its own — `JS001`, `JS003`, `JS004`, `MB002` (five), `PY005` (two)
and `PY007` — and it is a tree the 12-08 round never measured.

## 3. What the version bump moves on the qoder corpus: nothing

MEASURED over the same 43 qoder trees, the 0.4.8 build's console output against
this tree's 0.4.9 build's, tree by tree, by SHA-256:

- **43 / 43** trees carry the **same findings** — the same
  `(path, line, column, rule)`, no addition and no removal.
- **0** trees are byte-identical, and **43 / 43** are identical once the
  version banner is normalised. The banner is the only byte that differs:
  `LunaShield 0.4.8` against `LunaShield 0.4.9`.

That is the honest form of the claim the README makes about the default
output: the **findings** are unchanged, and the **text** differs by exactly
the version string. A release that moved a rule would not look like this.

## 4. The read family, on a real tree: the scanner's own source

The 12-08 round measured the read family's blind spot **on the scanner
itself**: seven of its own `@fs` reads were invisible to its own rule. This
round measures what that looks like from the outside, on the tree the registry
serves.

MEASURED over the published module `riantr/LunaShield@0.4.8` (467 files
scanned, 115 skipped, 3,734,373 B):

| the build | the findings |
| --- | ---: |
| the **published 0.4.8** artifact (`moonx riantr/LunaShield@0.4.8`) | **131** |
| this tree's **0.4.9** build | **138** |

Comparing them finding by finding — same `(path, line, column, rule)`, not the
same text — the **7** added are all `MB002`, the **0** removed, and **130** of
the **131** shared carry the same message. The one that differs is the `MB002`
message itself: `an fs read with an untrusted path` against the 0.4.8 pack's
`fs.read_file with untrusted path`.

The seven, at that module's own line numbers:

| the file | the line | the call |
| --- | ---: | --- |
| `apps/rules-validate/main.mbt` | 61 | `@fs.read_text(path)` |
| `libs/cache/cache.mbt` | 209 | `@fs.read_text(cache_path(cache_dir, key))` |
| `libs/orchestrator/tree.mbt` | 51 | `@fs.read_text(path)` |
| `libs/source-file/discover.mbt` | 196 | `@fs.read_text(p)` |
| `libs/source-file/read.mbt` | 42 | `@fs.read_binary(path)` |
| `src/command/backend.mbt` | 17 | `@fs.read_text(path)` |
| `tests/integration/pipeline.mbt` | 29 | `@fs.read_text(path)` |

**There is one finding per FILE, and the reason is the dedupe, not the rule.**
The rule's snippet is the constant `@fs`, so two reads of it in one file carry
the same fingerprint and the per-`(path, fingerprint)` dedupe keeps one — the
limitation the 12-06 round measures as "One finding per file, when the rule's
snippet is a constant", and one that is deliberately **not** repaired. MEASURED
on this tree, `libs/cache/cache.mbt` holds **two** reads (`:209` and `:312`),
`libs/orchestrator/tree.mbt` holds **two** (`:51` and `:80`), and
`tests/integration/pipeline.mbt` holds **two** (`:14` and `:29`) — of which
`:14` is a literal path and is correctly not reported. So the seven findings
stand for **nine** read sites, and the two the dedupe dropped are exactly the
second read in their file.

**And the corpus round's list was call SITES, not findings.** The 12-08 round
named seven invisible calls: `cache.mbt:209` and `:312`, `discover.mbt:196`,
`tree.mbt:51` and `:80`, `backend.mbt:17` and `rules-validate/main.mbt:61`.
The seven findings above are **not** that list: they add `read.mbt:42` and
`pipeline.mbt:29` — two call sites the 12-08 round did not name — and drop the
second read in `cache.mbt` and in `tree.mbt`. MEASURED on this tree, the read
family's call sites that are **not** directory listings and **not** literal
paths are **nine** in **seven** files: `cache.mbt:209` and `:312`,
`discover.mbt:196`, `read.mbt:42`, `tree.mbt:51` and `:80`, `backend.mbt:17`,
`rules-validate/main.mbt:61`, `pipeline.mbt:29`. The seven findings are those
nine minus the two the dedupe dropped. `read.mbt:42` is `@fs.read_binary` and
`pipeline.mbt:29` is under `tests/` — the two call sites the 12-08 round's
list does not name. **So the two lists are about different things** — call
sites against findings — and this document does not claim they are the same
list.

## 5. The reports, the digest and the tree

MEASURED over the `tests/fixtures` tree with this tree's 0.4.9 build:

| | the value |
| --- | ---: |
| files scanned / skipped | **253 / 0** |
| bytes scanned | **16,940** |
| raw hits / findings | **86 / 86** (critical 0, high 62, medium 21, low 3) |
| `findings.json` | **28,441 B** |
| `findings.sarif` | **36,947 B** |
| `junit.xml` | **15,196 B** |
| `findings.md` | **22,290 B** |
| `findings.html` | **10,394 B** |
| the SHA-256 of `findings.json` | `108CD0843F9F9DD1B9C9D080899BED0B61D9E7DC762069A550EE861D92A11F28` |
| the SHA-256 over the **86** finding rows | `1468056359BA876E5231A90E04BA9E7A861C7696CC90EA964DC76A4B0D319E33` |
| the 86 rows' language coverage | **13** extensions, **84** distinct rules |

**The digest moved and the findings' digest did not.** `findings.json` carries
the analyzer version, so the file's SHA-256 moves with the release; the digest
over the finding rows — each reduced to
`rule_id|path|line|column|fingerprint` — does **not**, because a version
string is not part of a finding. That is the same shape the 12-08 round
measured, and it is the reason the README quotes two digests and not one.

**The wasm build agrees.** MEASURED: this tree's wasm build over the same tree
hashes to the **same** `108CD0843F…`, so two builds, one digest.

**And `findings.md` is the one size that follows the TARGET SPELLING, so the
target it was measured with is part of the number.** MEASURED over the same
tree, twice: the **relative** target `tests/fixtures` gives **22,290 B**, and
the **absolute** target `D:\…\tests\fixtures` gives **22,443 B** — the
Markdown prints the target in its title, in §1 and in §10. The other four
sizes are the same for both spellings. The table above and the README quote
the **relative** one, which is the target the README's example uses; the
absolute measurement is written down here so the number is not mistaken for a
property of the tree.

**And the published 0.4.8 artifact over this same tree still hashes to
`720D61B25243B65C494D12FA339DAE1557F70B7066436FBEB9931E3EAEE4568B` with
**85** findings** — the 0.4.8 pack names one API of the read family and this
one names five. A local build of the `v0.4.8` tag hashes to the **same**
`720D61B2…`, so the file the registry served for 0.4.8 and the tag agree.

**Three consecutive native runs** over the same tree give that digest three
times over: `108CD0843F…`, `108CD0843F…`, `108CD0843F…`.

**And after the publish, the published 0.4.9 artifact gives that same
`108CD0843F…`** — §9 has the measurement, and it is the one that makes the
README's "three builds, one digest" claim true for the artifact the registry
serves.

## 6. The cache table, re-measured

The cache table in the README is a **wall-time** claim, and the wall time
moves by tens of percent between runs, so it was re-measured on the 0.4.9
build with nothing else running on the machine, the **median of three runs**
per state:

| Run | Time | Cache |
| --- | ---: | --- |
| cold (empty cache) | **3,792 ms** | 0 hit / 253 miss |
| nothing changed | **230 ms** | 253 hit / 0 miss |
| one file changed | **698 ms** | 252 hit / 1 miss |
| restored | **224 ms** | 253 hit / 0 miss |

**The counters are exact and did not move**: the 12-08 round recorded the same
four pairs, because the tree and the pack's content did not change. Only the
times moved, and they moved **down** — the 12-08 round's numbers were
**4,578 / 298 / 814 / 286 ms**, measured on a machine with other work on it.
MEASURED over the published module in the same conditions: **10,606 ms** cold
and **147 ms** warm (`cache: 56 hit, 0 miss`), where the 12-08 round recorded
**12,774 ms** and **213 ms**.

**A measurement of a loaded machine is not a measurement of the scanner.** The
first two rounds of this section were taken while corpus sweeps ran in the
background and came out at **4,840 / 301 / 992 / 571 ms** and
**5,208 / 503 / 1,028 / 415 ms** — and one run, on the busiest machine state,
came out at **15,250 / 15,560 / 12,451 / 6,197 ms**, which is a fact about the
load and nothing else. The numbers published above are the ones taken with
nothing else running.

## 7. The host contract, and what the published artifact asks for

MEASURED on **this tree's** wasm build (`_build/wasm/debug/build/apps/scan/
scan.wasm`, **8,900,302 B**), by `scripts/qa/wasm_imports.mjs`, which reads the
artifact's own import section:

| Import module | Symbols |
|---|---:|
| `moonbitlang/async` | 94 |
| `__moonbit_fs_unstable` | 13 |
| `wasi_snapshot_preview1` | 2 |
| **TOTAL** | **109** |

The published **0.4.8** artifact asks for **105** in a different shape
(`moonbitlang/async` 96, `__moonbit_fs_unstable` 4,
`wasi_snapshot_preview1` 4, `moonbitlang/core` 1) and is **5,830,917 B** with
SHA-256 `02925E349E9E94C737A917FF2BE19B871CA0E396C8CAA03195440D1D879D5131`.

**The contract is a fact about the build that produced the artifact.** Between
the two publishes this tree's source changed by the version string, the
README and the two repairs — and the 0.4.8 artifact asks for a **different**
shape from this tree's build, which is the same fact the 0.4.8 round measured
between 0.4.7 and 0.4.8. §9 says what the published **0.4.9** artifact asks
for, and it is the same **105** in the same shape — so between 0.4.8 and 0.4.9
the source carried two repairs and the contract did **not** move.

**And a host that satisfies this tree's build cannot run the published 0.4.8
artifact.** MEASURED: the published 0.4.8 wasm run under a plain WASI host
fails at instantiation with `Import #1 "moonbitlang/async": module is not an
object or function`, because that host provides **no** `moonbitlang/async`
module at all. `moonx` provides it — the registry's own host — and the same
artifact runs under `moonx` and produces its report. This is why the README
measures the published artifact through `moonx` and not through a local wasm
host.

## 8. The gate on this tree

`bash scripts/verify.sh` — **14 steps**, the canonical order, on the tree this
release commits:

- warnings **330 / 330 / 11 / 10** and **0** errors on the four backends
  (`native` / `wasm` / `js` / `wasm-gc`) — **unchanged**, no new warning
- unit suites **316 / 316** (`native`), **242 / 242** (`js`), **316 / 316**
  (`wasm`), **241 / 241** (`wasm-gc`)
- C IR regression **26 / 26**
- cram end-to-end **37 / 37** (2 documents)
- golden rule pack: **84** rules, detection **100.0 %**, false-positive
  **0.0 %**, over `{"bytes_scanned": 16940, "files_scanned": 253,
  "files_skipped": 0, "raw_hits": 86}`
- coverage: `libs/**` aggregate **91.5 %** (floor 90 %), every file ≥ 75 %
- shard equivalence: the merged shard report is byte-identical to a single run
- daemon: PASSED

**The publish itself runs in CI.** The registry publishes from the **tag**,
through `.github/workflows/release.yml`, which re-runs this same gate on the
tagged commit before it publishes anything. A local `moon publish` is not part
of the procedure; the local check is `moon publish --dry-run`, which reads
`Check passed` — and, for a version that does not exist yet, answers
`Server status: 202 Accepted` and **creates no release**. §9 says what the
registry served after the CI publish.

## 9. The publish, and what the registry actually serves

**The publish runs in GitHub's CI**, not on this machine. The `v0.4.9` tag
triggers `.github/workflows/release.yml`, which checks out the tag, verifies
the tag's version against the root `moon.mod`, installs the pinned toolchain,
re-runs `scripts/verify.sh` **on the tagged commit**, checks the rule pack is
in sync with its generator, publishes, and creates the GitHub Release.

| the run | the result |
| --- | --- |
| the release workflow | run **48345518082**, **success**, 3m3s |
| the CI check on `master` | run **48345434463**, **success**, 3m26s |
| the local dry run | `moon publish --dry-run` ⇒ **`Check passed`**, `Server status: 202 Accepted` |

**The dry run is a check, not a release.** `moon publish --help` says it:
*with `--dry-run`, validate the publication without creating a release*. After
the dry run, the registry's index still held **16** versions — 0.1.0 through
0.4.8 — and **no** 0.4.9. It appeared only after the CI workflow published it.

**What the registry serves now.** MEASURED on the published artifact, read out
of the local registry cache after the publish:

| | the value |
| --- | ---: |
| the registry's own `checksum` for 0.4.9 | `de9c3859d78cc7c55e7ba242b7e61de50118cb4e6d76f089696193769ec50c95` |
| the published file's SHA-256 | `1e4a0e09dc372e4a987170a81c089c7a845ad5fb416276cc51c15a2fa8c7a5f8` |
| the published file's size | **5,831,181 B** (the 0.4.8 one: 5,830,917 B) |
| its import section | **105** symbols — `moonbitlang/async` 96, `__moonbit_fs_unstable` 4, `wasi_snapshot_preview1` 4, `moonbitlang/core` 1 |

**And the published artifact behaves like this tree's build.** MEASURED:

| the run | the digest |
| --- | --- |
| the **published 0.4.9** artifact over `tests/fixtures` | `108CD0843F9F9DD1B9C9D080899BED0B61D9E7DC762069A550EE861D92A11F28` (28,441 B) |
| this tree's **native** build over the same tree | the **same** |
| this tree's **wasm** build over the same tree | the **same** |
| the **published 0.4.9** artifact over the published 0.4.8 module | `CBE21130C725D16905D4827D5AF74A52AC7D69D50F62A4960883BC1DD4E307BD` (54,274 B) |
| this tree's **native** build over the same module | the **same** |

**Three builds over one tree, one digest** — the claim the README makes, and it
holds for the published artifact this time, because the rule pack it carries is
the one this tree carries.

**And the published artifact sees the read family.** MEASURED over the
published 0.4.8 module, the published **0.4.9** artifact reports **138**
findings (critical 0, high 113, medium 22, low 3) — the **7** `MB002`
read-family findings the 0.4.8 artifact could not see, and the same **138**
this tree's build reports.

**And the self-check — the published artifact over the published module.**
MEASURED with `moonx riantr/LunaShield@0.4.9 riantr/LunaShield@0.4.9`:
**468** files scanned, **115** skipped, **144** raw hits, **139** findings
(critical 0, high 114, medium 22, low 3). The published **0.4.8** module gave
**467** files and **138** findings, so the difference is exactly **one** file
and **one** finding — the `MB002` on the **second** positive fixture the
read-family repair added, `tests/fixtures/MB002/positive_read_text.mbt`. The
published 0.4.9 module holds **583** files where the published 0.4.8 one held
**582**.

**The host contract did not move with the source.** The published 0.4.8 and
0.4.9 artifacts ask for **105** symbols in the **same** shape, while this
tree's own build asks for **109** (`moonbitlang/async` 94,
`__moonbit_fs_unstable` 13, `wasi_snapshot_preview1` 2) — and the source
between those two publishes changed by more than a version string: it carried
the two repairs. So the difference is **not** in the source, and this round's
measurement says so where the 0.4.8 round could only say that the source
changed by the version string and the README.

**And a plain WASI host cannot run the published artifact.** MEASURED: the
published 0.4.8 wasm run under a plain WASI host fails at instantiation with
`Import #1 "moonbitlang/async": module is not an object or function`, because
that host provides **no** `moonbitlang/async` module at all. `moonx` provides
it — the registry's own host — and the same artifact runs under `moonx` and
produces its report. This is why every published-artifact measurement above
goes through `moonx`, and why the README measures the published artifact that
way and not through a local wasm host.

## 10. Two defects an independent check found, and what they were

This release was checked by a **separate reviewer** against the claims above,
reading the tree and running the scanner itself. It reproduced six of the
eight claim groups and found **two** defects. Both were in the DOCUMENTATION,
both were found after the tag was pushed, and both are fixed on `master` here
— the tag `v0.4.9` keeps the text that was published, and the corrected text
ships in the next release.

### 10.1 A number that was measured with a different target than the one it was attributed to

`README.md` measured the five report files "from the **module root**
(`scan tests/fixtures --format … --out out`)" and then said *"The size above
is the one for the relative target of the example."* MEASURED, the **relative**
target gives `findings.md` = **22,290 B**, and the **absolute** target gives
**22,443 B** — the number the README quoted. The other four sizes
(28,441 / 36,947 / 15,196 / 10,394) are the **same** for both spellings, so
only the Markdown carried the wrong attribution, and only because it is the
one format that prints the target in its title, in §1 and in §10.

**The cause is a measurement, not a sentence.** The self-check that produced
these numbers scanned the **absolute** path
(`scan.exe D:\…\tests\fixtures`), and the Markdown's byte count followed it.
The scanner behaves exactly as the README documents; the number was attributed
to the wrong spelling.

MEASURED, both spellings, same tree, same build:

| the target | `findings.md` | the other four |
| --- | ---: | --- |
| `tests/fixtures` (relative) | **22,290 B** | unchanged |
| `D:\…\tests\fixtures` (absolute) | **22,443 B** | unchanged |

The README and this document now quote the **relative** measurement, and both
name the absolute one so the difference is not mistaken for a property of the
tree.

### 10.2 The bump checklist no longer validated the tree it shipped with

`scripts/bump_version.py` pairs the README's `LunaShield 0.4.8` with
`LunaShield 0.4.9` and expects **six** occurrences of each. The release
commit left the tree with **one** occurrence of the old string — a legitimate
historical mention of the previous release — and the script's "already
bumped" branch fires only when the old pattern is **gone**. So the checklist
would have printed
`STALE: README.md: expected 6 occurrence(s) of 'LunaShield 0.4.8', found 1`
and exited **1** on the very tree it ships with, which contradicts the
release message's claim that the checklist stays the authority.

**The fix is in the README, not in the checklist.** The mention is still there
— it is a fact about what the two builds printed — but it is spelled "the
version banner itself, `0.4.8` against `0.4.9`", so the string the checklist
looks for is the banner and not a historical sentence. MEASURED after the
fix: `python scripts/bump_version.py` reports
`bumped 0.4.8 -> 0.4.9 in 0 site(s); 21 already at 0.4.9` and exits **0**,
and a simulation of all **21** sites reports **0** that would print `STALE`.

**The general rule this defect states.** A version checklist is a contract
with the tree, and a **historical mention** of the old version is a legitimate
part of that tree — so the checklist's patterns must not match history, or the
checklist measures the wrong thing. Every site the checklist edits is
anchored to its context for exactly this reason; the README's six
`LunaShield 0.4.8` anchors were six **banner** occurrences, and a sentence
about a banner is not one.

### 10.3 What the reviewer reproduced

The reviewer's own measurements, for the record: the version sites and the
retargeted script; the two rule-pack digests over the raw bytes
(`7E6D4116…F4D5`, `60F8DC57…BB1D`); `gen_rulepack.py --check`; both
`.mbti` files; the git topology and the annotated tag; the registry's index
and the published artifact's size and digest; the `findings.json` digest
across three native runs **and** the published wasm artifact; the 86-row
digest; the unit suites it ran itself (**316 / 316** native, **316 / 316**
wasm, **242 / 242** js, **241 / 241** wasm-gc); the cram count (**37**); the
wasm artifact's size; the fixture tree's 253 files / 16,940 B / 86 findings /
13 languages / 84 rules; the self-check (**468 / 139**) and the published
package's **583** files; the cache counters; and the ledger's byte-level
discipline — the two earlier dated rounds are **byte-identical** to what they
were at the release commit, and only the 0.4.9 section differs.

**And it is the one that did not pass.** Its two findings are the two above.

## 11. Reproduce

```sh
# the version, and the 21 sites it lives in
python scripts/bump_version.py

# the rule pack, and the two digests that did not move
python scripts/gen_rulepack.py --check
cat rulepacks/official/manifest.json

# the corpus, one tree at a time, in the two modes
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy \
  --taint strict --out .tmp-fp/wb-049-strict.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy \
  --taint report --out .tmp-fp/wb-049-report.tsv

# the same rows as the 12-08 round, over the trees that round measured
diff .tmp-fp/wb-final3-strict.tsv .tmp-fp/wb-049-strict.tsv   # only the new tree differs

# the qoder corpus, default output, the 0.4.8 build against this one
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects \
  --taint off --console-dir .tmp-fp/qoder-post-049
python .tmp-fp/compare-console.py .tmp-fp/qoder-post-v2 .tmp-fp/qoder-post-049

# the read family on a real tree: the published 0.4.8 artifact against this build
moonx riantr/LunaShield@0.4.8 '.repos/riantr/LunaShield/0.4.8' \
  --format json --out .tmp-fp/measure-049/moonx-048-module --fail-on never
scan.exe .repos/riantr/LunaShield/0.4.8 \
  --format json --out .tmp-fp/measure-049/self-049-module --fail-on never

# the tree's own digest, and the report sizes
scan.exe tests/fixtures --format json,sarif,junit,html,markdown \
  --out .tmp-fp/selfcheck-049 --fail-on never
python .tmp-fp/selfcheck.py .tmp-fp/selfcheck-049

# the cache table, on an idle machine
powershell -File .tmp-fp/cache-bench.ps1

# the gate
bash scripts/verify.sh

# what the registry serves, after the CI publish
moon update
grep 0.4.9 ~/.moon/registry/index/user/riantr/LunaShield.index
moonx riantr/LunaShield@0.4.9 tests/fixtures --format json \
  --out .tmp-fp/moonx-049-fixtures --fail-on never
node scripts/qa/wasm_imports.mjs \
  ~/.moon/registry/cache/assets/riantr/LunaShield/0.4.9/LunaShield.wasm
```

# The 12-10 round — the representative a file reports, and the one the analysis confirmed

**Date:** 2026-12-10.
**Corpus:** `D:\src\Workbuddy` — **70** trees. The 70th tree is **live**: it changed at
00:08 today, **after** the 12-09 round's sweep, so the numbers that section gives for
it are a measurement of that moment and not of the tree as it stands now.
**Tool:** this tree, **0.4.9** plus the repair in §3. The repair is **not** in the
published 0.4.9 — the registry serves one artifact per version, and that one was
built from `fe806a6`.
**Scanner:** two native builds of this tree, from the same commit: the **before** one
with the repair reverted and the **after** one with it.

The 12-06, 12-08 and 12-09 sections are left exactly as they were measured — a dated
measurement is a measurement of that day.

**The reason this round exists is a representative, not a finding.** A file that
holds several matches of one rule reports **one** of them — the dedupe is per
`(path, fingerprint)` — and the one it reported was the **first** in the file. So
when the taint analysis confirmed the *second* match and could not confirm the
first, the report showed the weaker claim and **dropped the confirmed one**.

## 1. What was measured

| | the number |
| --- | ---: |
| the trees the corpus holds | **70** |
| the trees that changed under the measurement | **0** — the newest mtime and the file count per tree are the same before and after the A/B |
| the report-mode rows, before | **156** |
| the report-mode rows, after | **156** |
| the report-mode rows that moved | **2 removed, 2 added** — the same two files, one row each |
| the strict-mode rows, before / after | **130 / 130** — identical row for row |
| the default-mode console output, Workbuddy | **70 / 70** byte-identical |
| the default-mode console output, qoder | **43 / 43** byte-identical |
| the rule pack's `rules_sha256` | **7e6d4116…** — unchanged |
| the rule pack's `taint_sha256` | **60f8dc57…** — unchanged |
| the tree's own digest over `tests/fixtures` | **108CD084…** — unchanged from the 12-09 round |
| the release checklist against this tree | `21 already at 0.4.9`, **0** `STALE`, exit 0 |
| the same checklist against the **next** release | **1** site `STALE` before the correction of §5, **0** after |
| the unit tests, native | **320 / 320** — the 12-09 round had **316** |

**The repair changes WHICH row a file reports, not HOW MANY.** The row count is
**156** before and **156** after, and the strict tables are identical row for row.

**Every number in this table was measured with the build of the FINAL tree** — the
one the gate ran on — against a second build of the same tree with the repair
reverted. The two builds differ only by the repair, and the report-mode table of the
final build is **row for row the table above**: **2** removed and **2** added against
the reverted build, and **0** differences against a build that differs only in its
formatting.

## 2. The shape the corpus found

`moonbit_Checkmarx/store.mbt` holds **two** reads, and the taint analysis does not
treat them alike:

| the site | the call | the verdict |
| --- | --- | --- |
| `store.mbt:57` | `@fs.read_text(task_index_path())` — the path is built by a function that takes **no argument**, so nothing reaches it from outside | **LOW** — no source |
| `store.mbt:97` | `@fs.read_text(path)` where `path = report_path(id)` and `id` is a **parameter** | **HIGH** — confirmed, because a parameter is a source |

MEASURED on that tree, **before** the repair:

| the mode | the finding it names for `store.mbt` |
| --- | --- |
| `--taint report` | `MB002` `store.mbt:57:14` **low** |
| `--taint strict` | `MB002` `store.mbt:97:16` **high** |

**The two modes named different sites of the same file.** The report mode — the mode
whose whole job is to tell the reader which claims the analysis confirmed — reported
the claim the analysis could **not** confirm and dropped the one it had confirmed.

`moonbit_ProcMon/cmd/main/main.mbt` is the second instance, and it is the mirror
image: `main.mbt:218` is `@fs.read_text(path)` where `path` is bound by a **match
arm**, which the analysis could not confirm (**low**), and `main.mbt:559` is
`@fs.read_text(p_jsonl)` where `p_jsonl` is built from the **parameter** `root`
(**high**). Before the repair the file reported `:218`; after it, `:559`.

## 3. The repair

The dedupe's representative is now the **strongest claim** in the group instead of
the first one in the file. `libs/scoring/scoring.mbt`:

- `confidence_rank` and `stronger_confidence` compare two findings' confidences:
  `High` > `Medium` > `Low`.
- `finalize_findings` keeps, for every `(path, fingerprint)` group, the finding
  with the strongest confidence, and **ties keep the first** in the canonical order.
- The canonical order is restored after the groups are resolved, because a
  replacement can move a finding down the file.

**Why the rule pack cannot fix this.** Both reads in `store.mbt` are genuine
matches of `MB002` — the rule fires on a path that is not a string literal, and
**both** paths are computed. The 12-06 round reached the same shape the other way
round: there the masked finding was a **literal** path, so the pack stopped matching
it and the confirmed one survived. Here the pack has nothing to say about the
verdict — only the analysis does — so the representative is where the repair belongs.
The number of findings per file is **not** changed: that is the separate decision the
12-06 round wrote down and did not take.

**Four unit tests** carry it, in `libs/scoring/scoring_test.mbt`: the group keeps its
strongest claim; equal claims keep the first; the canonical order survives a
representative that moves; and the default output does not move.

## 4. What it does not move

- **The default output.** `--taint off` is the default, and every verdict is then the
  same, so the representative is the first match as before. MEASURED: the console
  output is **byte-for-byte identical** over the **70**-tree Workbuddy corpus
  (**70 / 70**) and the **43**-tree qoder corpus (**43 / 43**), tree by
  tree, by SHA-256 — and it is the build of the **final** tree that was
  measured, not an earlier build of it; and the tree's own digest over
  `tests/fixtures` is **108CD084…**, the value the 12-09 round recorded.
- **The strict mode.** It prunes the weak verdict **before** the dedupe, so the
  group it sees is already pruned. MEASURED: **130** rows before, **130** rows
  after, identical row for row.
- **The rule pack.** `rules.json` and `taint.json` are untouched, and their two
  digests are the ones the 12-09 round recorded.
- **The fingerprint.** It is `sha256(rule_id + "|" + snippet)` and it does not move,
  so `--baseline` matches on exactly what it matched on before.
- **The count per file.** One finding per file stays one finding per file; the
  repair chooses **which** one, not **how many**.

## 5. The checklist's count had drifted by one

`scripts/bump_version.py` is the release checklist: it rewrites the version in
**21** sites and fails when a site does not hold what it expects. The README's
bare banner site expects **6** occurrences of `LunaShield 0.4.9` — and the
README holds **7**.

MEASURED: the checklist passes against this tree (`bumped 0.4.8 -> 0.4.9 in 0
site(s); 21 already at 0.4.9`, exit 0), because its "already bumped" branch
fires when the new pattern is there **at least** as often as it expects. But the
next release swaps the patterns, and then the old pattern's count is **7** where
the checklist expects **6** ⇒ **STALE**. Simulated against the tree:
`sites that would report STALE in the next release: 1` before the correction and
**0** after it.

**Where the seventh came from.** MEASURED commit by commit, on the README:

| the commit | `LunaShield 0.4.9` | `LunaShield 0.4.8` |
| --- | ---: | ---: |
| `4b26e7f` (before the release) | **0** | **6** |
| `fe806a6` (the release commit) | **7** | **1** |
| `0c72c66` (the docs after it) | **8** | **1** |
| `f337bff` (the D2 repair) | **7** | **0** |

**The release commit is where the drift entered.** It bumped the **six** banners that
were in the tree, and the **same commit's** new documentation quoted the banner
**comparatively** — "the only byte that differs is `LunaShield 0.4.8` against
`LunaShield 0.4.9`" — which is the D2 defect: a historical mention the pattern
matched. The docs commit after it added one more legitimate current banner (**8**),
and the D2 repair rewrote the comparative sentence without the `LunaShield ` prefix
(**7** current banners, **0** historical).

So the tree carries **seven** legitimate current banners — every one of them the
scanner's own output banner in an example block — where the checklist expected
**six**. And the drift entered **in the commit that did the bump**: the checklist ran
on the tree as it was *before* that commit's documentation was written, so it
validated a state the commit itself no longer had. **A checklist run before the
documentation of the same commit is a checklist that validates a tree that does not
exist.** That is the sharpest form of the lesson, and it is why the count is
corrected here and not left to the next release.

**What makes this a finding and not a nit.** The checklist is a contract with the
tree, and the contract had drifted in the one direction that is invisible today:
the tree is still valid for 0.4.9, and the next release would have failed on a
site that was perfectly correct. Two simulations are the guard now — one against
this tree (`sites that would report STALE: 0`) and one against the next release
(`sites that would report STALE in the next release: 0`).

## 6. The gate on this tree

`bash scripts/verify.sh` on the tree with the repair: **ALL CHECKS PASSED**, exit 0.

| | the number |
| --- | ---: |
| warnings, native / wasm / js / wasm-gc | **330 / 330 / 11 / 10**, **0** errors — the baseline does not move |
| the unit tests, native / js / wasm / wasm-gc | **320 / 246 / 320 / 245** — four more each than the 12-09 round's **316 / 242 / 316 / 241** |
| the C IR regression | **26 / 26** |
| the cram end-to-end | **37 / 37** (2 documents) |
| the golden rule pack | **84** rules, **100.0%** detection, **0.0%** false positives |
| the coverage gate | **2288 / 2500 = 91.5%** aggregate over `libs/**` |
| the sharded scan | the merged report is byte-identical to a single run |
| the resident daemon | cache reuse, determinism, gate, baseline and shutdown all pass |

## 7. Reproduce

```sh
# the two builds: the tree with the repair, and the same tree with it reverted
moon build --target native apps/scan
cp _build/native/debug/build/apps/scan/scan.exe .tmp-fp/scan-after.exe
git checkout -- libs/scoring/scoring.mbt
moon build --target native apps/scan
cp _build/native/debug/build/apps/scan/scan.exe .tmp-fp/scan-before.exe
git checkout -- libs/scoring/scoring.mbt   # and restore the patched file

# the corpus, one tree at a time, in the three modes, both builds
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint off \
  --exe .tmp-fp/scan-before.exe --console-dir .tmp-fp/ab-off-before
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint off \
  --exe .tmp-fp/scan-after.exe --console-dir .tmp-fp/ab-off-after
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint report \
  --exe .tmp-fp/scan-before.exe --out .tmp-fp/ab2-rep-before.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint report \
  --exe .tmp-fp/scan-after.exe --out .tmp-fp/ab2-rep-after.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint strict \
  --exe .tmp-fp/scan-before.exe --out .tmp-fp/ab2-str-before.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint strict \
  --exe .tmp-fp/scan-after.exe --out .tmp-fp/ab2-str-after.tsv

# the two tables, and the console bytes
python .tmp-fp/ab-report.py rows .tmp-fp/ab2-rep-before.tsv .tmp-fp/ab2-rep-after.tsv
python .tmp-fp/ab-report.py rows .tmp-fp/ab2-str-before.tsv .tmp-fp/ab2-str-after.tsv
python .tmp-fp/ab-report.py bytes .tmp-fp/ab-off-before .tmp-fp/ab-off-after

# the tree's own digest, which is the default output
moon build --target native apps/scan
_build/native/debug/build/apps/scan/scan.exe tests/fixtures \
  --format json,sarif,junit,html,markdown --out .tmp-fp/selfcheck-1210 --fail-on never
python .tmp-fp/selfcheck.py .tmp-fp/selfcheck-1210

# the rule pack, which the repair does not touch
python scripts/gen_rulepack.py --check
cat rulepacks/official/manifest.json

# the release checklist, against this tree and against the next release
python scripts/bump_version.py
python .tmp-fp/simulate-bump.py          # this tree: 0 STALE
python .tmp-fp/simulate-next-bump.py     # the next release: 0 STALE

# the gate
bash scripts/verify.sh
```

## 8. The corpus is not a fixed corpus

The 70th tree changed at **00:08 on 2026-12-10**, after the 12-09 round had swept
it, and the same build that measured **11** strict and **13** report findings over it
then measures **14** and **16** now. So a corpus row is a measurement of a **moment**,
and "the corpus has N findings" is true only for a named moment.

Two things follow, and both are about the measurement rather than the scanner:

- **A tree that moved under a sweep is re-measured, not compared.** The A/B here
  snapshots the newest mtime and the file count of every tree before and after, and
  the two snapshots are equal — **no** tree moved while the two builds were being
  compared, which is what makes the two tables comparable at all.
- **A new tree's counts are not a reproduction.** The 12-09 section's numbers for
  `moonbit_Checkmarx` are a measurement of the tree as it stood at that sweep, and
  they are left exactly as they were measured.

# The 12-11 round — the corpus moved again, and the repair had a second instance

**Date:** 2026-12-11.
**Corpus:** `D:\src\Workbuddy` — **70** trees. The target named
`D:/src/Workbuddy/Projects` **does not exist**; the corpus is the tree above it. The
70th tree moved again:
`moonbit_Checkmarx` changed at **07:55 on 2026-12-10**, after the 12-10 round's
sweep — **56** files became **75** — and it brought a new `flow` capability with four
example files and, the useful part, **the peer scanner's own report on them**.
**Tool:** this tree, **0.4.9** plus the repair of the 12-10 round.
**Scanner:** the tree's own native build, and a second build of the same tree with the
repair reverted.

The 12-06, 12-08, 12-09 and 12-10 sections are left exactly as they were measured — a
dated measurement is a measurement of that day.

**The reason this round exists is a re-check, and the re-check found two things.** The
corpus grew a file that exercises the repair, and the corpus carries a **referee**.

## 1. What was measured

| | the number |
| --- | ---: |
| the trees the corpus holds | **70** |
| the trees that moved since the 12-10 round | **1** — `moonbit_Checkmarx`, **56 → 75** files, at **07:55 on 2026-12-10** |
| the trees that moved **during** this round's measurement | **0** — the newest mtime and the file count of every tree are the same before and after |
| the report-mode rows, before / after | **159 / 159** |
| the report-mode rows that moved | **3 removed, 3 added** — each a **low** row replaced by the **high** one in the same file |
| the strict-mode rows, before / after | **131 / 131** — identical row for row |
| the default-mode console output, Workbuddy | **70 / 70** byte-identical |
| the tree's own digest over `tests/fixtures` | **108CD084…** — unchanged |
| the release checklist against this tree | `21 already at 0.4.9`, **0** `STALE`, exit 0 |

**The corpus's own counts moved because the corpus moved.** The 12-10 round measured
**156** rows in the default and report modes and **130** in strict; the same build over
the corpus as it stands now measures **159**, **159** and **131**. Every difference is
in the tree that changed, and nothing was removed anywhere.

## 2. The referee the corpus now carries

`moonbit_Checkmarx/.checkmarx/reports/` holds **11** of the **peer scanner's own
reports** — its own scans of its own example trees, kept in the tree. **Seven** of
them are rooted at `examples/flow` (**4** files each) and their finding counts are
**9, 9, 9, 9, 11, 10, 10**: the peer's own engine was being edited during that
sequence, so the counts differ from run to run. The union of distinct
`(file, line, rule)` over those seven is **11**.

**The stable part of the referee's verdict** — and it is the part that decides the
repair's instance — holds in **every one** of the seven: `examples/flow/types.js:9`
(`CMB002` and `CMB010`) and `examples/flow/types.py:8` (`CMB010`) are present, and
**no** report in the directory carries a finding at `types.js:3` or `types.py:2`.

| on `examples/flow` | the peer scanner, its latest flow scan | LunaShield |
| --- | ---: | ---: |
| findings | **10** | **2** in report mode, **1** in strict mode |
| the SQL case in `types.js` | `:9` — the raw `req.query.name` | `:9` after the repair, `:3` before it |
| the SQL case in `types.py` | `:8` — the raw `req.param("name")` | **not reported** |

LunaShield's **4** raw hits over those 4 files become **2** findings, because the
dedupe keeps one per `(path, fingerprint)` group and `JS005`'s primary capture is the
constant `db` while `PY006`'s is `cursor`.

## 3. The repair's second instance, with the referee as the judge

MEASURED on `examples/flow`, the build with the repair against the build without it:

| the mode | the build **without** the repair | the build **with** it | the peer says |
| --- | --- | --- | --- |
| `--taint report` | `types.js:3` — the `parseInt` case | **`types.js:9`** — the raw case | **`:9`** |
| `--taint strict` | `types.js:9` | `types.js:9` | **`:9`** |
| `--taint off` (default) | `types.js:3` | `types.js:3` | — no opinion, and the default does not move |

**The build without the repair reported a FALSE POSITIVE and hid a TRUE POSITIVE.**
And the **published 0.4.9 artifact** — not only a local build with the patch reverted —
does the same: MEASURED with `moonx riantr/LunaShield@0.4.9` over the same four
files, it reports `types.js:3` (**low**) and `types.py:2` (**low**) in report mode and
`types.js:9` in strict mode.

And the reason is not that the taint engine was wrong — it was right about both sites.
The manifest says `parseInt` is the sanitizer `strict_int` and `req.query` is the source
`http_query`:

| the site | the call | the manifest | the verdict |
| --- | --- | --- | --- |
| `types.js:3` | `db.query("…" + id)`, `id = parseInt(req.query.id)` | `strict_int` sanitizes it | **low** — sanitized |
| `types.js:9` | `db.query("…" + name)`, `name = req.query.name` | `http_query` is a source | **high** — confirmed |

So the engine knew that `:9` is a real flow and that `:3` is not. The dedupe kept the
**first** site in the file and dropped the second, so the report showed the claim the
engine had **refuted** and hid the one it had **confirmed**. The repair — the group
keeps its **strongest** claim — puts `:9` back, and the peer's own report says `:9` is
the site to report.

**This is the same defect the 12-10 round found, with a referee.** There the argument
was about the *strength* of the claim; here it is about *which site is a defect at all*.

## 4. What the corpus still does not see, and why

Three gaps, each attributed rather than asserted:

1. **The bare `exec(...)` shape.** `JS004`'s query binds a **member expression** as the
   callee, so `cp.exec("cat " + x)` is reported and a bare `exec("cat " + x)` is not.
   MEASURED on a probe of three shapes: `cp.exec("cat " + req.query.file)` fires
   `JS004`; `exec("cat " + req.query.file)` and the renamed import
   `run("cat " + req.query.file)` do **not**. That is why `examples/flow/branch.js:8`
   — a concatenation of a source into a command — is not reported, while the peer's
   `CMB003` reports it. The rule's own message says "Command injection via exec()",
   which is wider than the shape it matches.
2. **`req.param(...)` is not a Python source in the manifest.** The manifest models
   `request.args`, `request.form`, `request.GET`, `request.POST`, `sys.argv`, `input(`,
   and three name conventions — `req.param(...)` is the **peer's own API**, so
   `types.py:8` is "no source", `types.py:2` is "no source" too, and strict mode
   reports neither.
3. **Branch-local validation.** The peer treats `if (allowlist(cmd)) { … }` as a
   sanitizer that protects the block and not the code after it. In its **latest** flow
   scan its findings on the two `branch` files are `branch.js:6`, `branch.js:8`,
   `branch.js:13`, `branch.py:4`, `branch.py:6` and `branch.py:8` — and **not**
   `branch.js:4` or `branch.py:3`, the two calls that sit inside an `allowlist` block.
   Its verdicts on that file moved during the sequence: `branch.py:3` is in one of the
   seven flow scans and in none of the other six, and `branch.js:13` is in three.
   LunaShield's model is different by design — a sanitizer is a call that **returns the
   cleaned value**, and `allowlist(cmd)` returns a boolean — so the whole file is out of
   reach of the rules as they stand.

**None of the three is repaired in this round, and the reasons differ.** (1) is a
rule-scope decision: widening `JS004` to a bare callee moves **every** corpus count,
changes the rule pack's bytes, and so needs a version and a new fixture — a release, not
a repair. (2) is the peer's own API, not a framework the manifest claims to cover. (3)
is a scope model of the taint engine, the same class as the 12-06 round's `C009` work,
and the engine's limit is written down in the README.

## 5. The gate on this tree

`bash scripts/verify.sh`: **ALL CHECKS PASSED**, exit 0.

| | the number |
| --- | ---: |
| warnings, native / wasm / js / wasm-gc | **330 / 330 / 11 / 10**, **0** errors — the baseline does not move |
| the unit tests, native / js / wasm / wasm-gc | **320 / 246 / 320 / 245** — the same as the 12-10 round |
| the C IR regression | **26 / 26** |
| the cram end-to-end | **37 / 37** (2 documents) |
| the golden rule pack | **84** rules, **100.0%** detection, **0.0%** false positives |
| the coverage gate | **2288 / 2500 = 91.5%** aggregate over `libs/**` |
| the sharded scan | the merged report is byte-identical to a single run |
| the resident daemon | cache reuse, determinism, gate, baseline and shutdown all pass |
| the README and report **diagram** check | **ran** — the README's **7** mermaid blocks and the report's **3** blocks parse with the **official** parser |

**A check that every earlier round skipped now runs.** The mermaid parser is not
vendored, and the gate skips the diagram check whenever it is absent — which is what
every previous round's gate log says, locally and in CI. MEASURED:
`npm install --prefix _build/qa/mermaid @mermaid-js/parser` puts the parser at
`_build/qa/mermaid/node_modules/@mermaid-js/parser/dist/`, while the gate looked for
it at `_build/qa/mermaid/pkg/package/dist/` — the layout of an **extracted tarball**,
not the layout the documented command produces, so the documented command did not
satisfy the gate. The gate now looks in **both** layouts, and with the parser
installed the check **ran**: the README's **7** mermaid blocks and the report's **3**
blocks parse, and the report's blocks are the ones the product's own Markdown writer
produced.

**CI still skips it**: the workflow does not install the parser, so both runners keep
saying so in their logs. Making CI parse the diagrams is one line in
`.github/workflows/ci.yml` — `npm install --prefix _build/qa/mermaid
@mermaid-js/parser` — and it is left to the next round rather than slipped into a
round whose subject is the corpus.

**The gate needed three runs before it passed, and the first two are worth writing down
because neither was a defect in the tree.**

**The first failure was a damaged log, and it does not show a failing step.** MEASURED:
that run reported **exit 127**, and its log holds **nine** lines of text — ending inside
step **2**, after **7** of the **12** `[PATCH]` lines the script prints — followed by
**416,765** NUL bytes, and it starts with a byte-order mark. **What that shows:** the
run did not get past step **2**, and the log is not a record the gate wrote — neither the
mark nor the NUL padding is what this gate's output looks like. **What it does not
show:** which step failed, because a run that did not finish does not say. The step it
stops inside is `patch_grammars.py`, which step **3** runs to completion and which
passes, and the re-run of the same script printed all **12** `[PATCH]` lines and step
**3** reported **OK: 0 grammar(s) compatible (fixed=12, pending=0)**.

**The 127 is left unexplained on purpose**: the log was damaged, the run did not
complete, and a damaged log is not evidence about the step. The gate's own log is now
written by the shell it runs in and redirected to a file, so what it says is what it
did — and that log is the one this section quotes.

**The second failure was a stale build directory, and it looked like a compiler bug.**
With the log captured byte for byte, the gate reached **step 5** and died there:
`moonc` aborted with `Error: File "moonc.ml", line 112296, characters 7-13:
Assertion failed` while linking the **wasm** blackbox test artifacts, for both
`riantr/LunaShield` and `riantr/LunaShield/apps/scan`. The step before it had already
passed: `moon check --target wasm` compiles the same sources and reports **0** errors,
so **the sources were not the cause**.

The cause was `_build/wasm`, left in an inconsistent state by the interrupted run, and
`moonc` does not recover from it — it asserts. MEASURED: with `_build/wasm` cleared,
`moon test --target wasm` on its own gives **320 / 320** passed, **0** failed, exit 0,
and the full gate then runs to **ALL CHECKS PASSED**.

**A gate that fails on a stale artifact directory is not a gate failure**, and the
distinction is cheap to make: the same tree, the same sources, and the same command —
the difference was the directory the compiler was reading.

## 6. Reproduce

```sh
# the corpus, one tree at a time, in the three modes, both builds
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint off \
  --exe .tmp-fp/scan-1211.exe --console-dir .tmp-fp/c1211-off-final
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint report \
  --exe .tmp-fp/scan-1211.exe --out .tmp-fp/c1211-rep-final.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint strict \
  --exe .tmp-fp/scan-1211.exe --out .tmp-fp/c1211-str-final.tsv

# the two tables and the console bytes
python .tmp-fp/ab-report.py rows .tmp-fp/c1211-rep-before.tsv .tmp-fp/c1211-rep-final.tsv
python .tmp-fp/ab-report.py rows .tmp-fp/c1211-str-before.tsv .tmp-fp/c1211-str-final.tsv
python .tmp-fp/ab-report.py bytes .tmp-fp/c1211-off-before .tmp-fp/c1211-off-final

# the referee's eleven reports and the seven that are rooted at examples/flow
cat D:/src/Workbuddy/moonbit_Checkmarx/.checkmarx/reports/scan-*.json

# the two builds on the four files, in the three modes
scan.exe D:/src/Workbuddy/moonbit_Checkmarx/examples/flow --format console --taint report
scan.exe D:/src/Workbuddy/moonbit_Checkmarx/examples/flow --format console --taint strict
scan.exe D:/src/Workbuddy/moonbit_Checkmarx/examples/flow --format console

# the published artifact over the same four files, in the two modes
moonx riantr/LunaShield@0.4.9 D:/src/Workbuddy/moonbit_Checkmarx/examples/flow --taint report
moonx riantr/LunaShield@0.4.9 D:/src/Workbuddy/moonbit_Checkmarx/examples/flow --taint strict

# the JS004 callee shape, on a probe of three shapes
scan.exe .tmp-fp/probe-exec-shape --format console --taint report

# the corpus snapshot, before and after the A/B
python .tmp-fp/snapshot-mtimes.py D:/src/Workbuddy

# the gate, from a clean build directory
rm -rf _build/wasm
bash scripts/verify.sh
```

## 7. The corpus is not a fixed corpus

The 70th tree changed again — at **07:55 on 2026-12-10**, after the 12-10 round's
sweep — and it is the tree that now carries the referee. So the 12-10 section's
numbers for `moonbit_Checkmarx` (**14** strict and **16** report) are a measurement of
the tree as it stood at that sweep, and they are left exactly as they were measured;
the same build measures **15** and **19** over the tree as it stands now.

**A new tree's counts are not a reproduction**, and a tree that moves **under** a
sweep is re-measured, not compared. The A/B here snapshots the newest mtime and the
file count of every tree before and after, and the two snapshots are equal — **no**
tree moved while the two builds were being compared, which is what makes the two
tables comparable at all.

**And it had not moved again when the round closed.** RE-CHECKED at **00:59 on
2026-12-12**, about ninety minutes after the A/B: the corpus is still the same **70**
trees, with the **same** newest mtime and the **same** file count in every one of
them, so the numbers this section gives still describe the corpus as it stands.
A snapshot that is taken after the round and compared with the one taken during it is
what turns "the corpus was still" into a checkable sentence.

# The 12-12 round — the last verification was interrupted, so every quoted number was re-derived

**Date:** 2026-12-12.
**Corpus:** `D:\src\Workbuddy` — **70** trees; and `D:\src\qoder\Projects` — **43** trees.
**Tool:** this tree, **0.4.9** plus the repair of the 12-10 round.
**Scanner:** the tree's own native build — the one the gate built on this tree — and a
second build of the same tree with the repair reverted.

The 12-06, 12-08, 12-09, 12-10 and 12-11 sections are left exactly as they were
measured — a dated measurement is a measurement of that day.

**This round has no new finding, and that is the point of it.** The verification of the
12-11 round was interrupted before it reached a verdict, so the work was re-checked
against the objective from the **evidence**, and every number the last two sections
quote was **re-derived from the raw records** instead of being carried over.

## 1. Every quoted number, re-derived

| the claim | re-derived from | the value |
| --- | --- | --- |
| the corpus holds 70 trees | the directory listing of `D:\src\Workbuddy` | **70** |
| every tree was scanned | one console capture per tree, matched against that listing | **70 / 70**, one to one: no tree on disk without a capture, and no capture without a tree |
| the default output does not move | the two builds' console bytes, tree by tree | **70 / 70** byte-identical |
| the report table | the two row tables | **159 → 159**; **3** removed and **3** added, each a **low** row replaced by the **high** one in the same file |
| the strict table | the two row tables | **131 → 131**; **0** removed, **0** added |
| the tree's own digest | the five reports over `tests/fixtures` | `108CD084…`; json **28,441** / sarif **36,947** / junit **15,196** / md **22,443** / html **10,394** |
| the referee's verdict | the eleven peer reports the corpus carries | **7** rooted at `examples/flow`, counts **9, 9, 9, 9, 11, 10, 10**, union **11**; all seven name `types.js:9` and `types.py:8`, and none names `types.js:3` or `types.py:2` |

**The corpus did not move.** RE-CHECKED at **07:20 on 2026-12-12**, eight hours after
the 12-11 A/B: the same **70** trees, with the **same** newest mtime and the **same**
file count in every one of them. So the numbers above still describe the corpus as it
stands — and so do the 12-11 section's.

## 2. The qoder corpus, re-measured with this tree's build

The README's sentence about the default output being byte-identical over **43 / 43**
qoder trees was measured in the 12-10 round, and the sentence around it was rewritten
in the 12-11 round. MEASURED here with **this tree's** build against the same tree
with the repair reverted, over `D:\src\qoder\Projects`:

| | the number |
| --- | ---: |
| the qoder corpus holds | **43** trees |
| the console output, the two builds | **43 / 43** byte-identical |
| the rows, the two builds | **111 → 111**; **0** removed, **0** added |
| the trees that moved during the measurement | **0** — the snapshot before and after is equal |

So the claim the README makes is now backed by a measurement taken with the tree's
**own** build, and not only by the 12-10 round's.

## 3. The registry: what a release would need

`moon publish --dry-run` on this tree: the **local build check passed** —
`Check passed`, **85** tasks, **330 warnings / 0 errors** — and the **registry refused
the version**: `Server status: 409 Conflict, detail: Version Error: The version you
are attempting to upload (0.4.9) is duplicated with an existing version (0.4.9).`

**That is the version guard, not a defect in the tree**: 0.4.9 is already published, so
this tree cannot be published under that number. MEASURED on the 0.4.9 release itself,
the same command on a tree whose version was not yet taken returned `202 Accepted`, and
the registry's index held no new version afterwards.

So the tree is ready, and the next release is **0.4.10** — and it carries the 12-10
round's repair, which the **published** 0.4.9 artifact does not have: that artifact
still reports the first match of a file instead of the strongest one, which the 12-11
round's referee showed to be the wrong one.

**This round does not cut it.** A release publishes a permanent artifact to a public
registry, and the standing instruction is that a release is cut by CI on a tagged
commit. The version bump, the tag and the publish are therefore the user's call, and
not a by-product of a round whose subject is the corpus.

## 4. The gate on this tree

`bash scripts/verify.sh`: **ALL CHECKS PASSED**, exit 0.

| | the number |
| --- | ---: |
| warnings, native / wasm / js / wasm-gc | **330 / 330 / 11 / 10**, **0** errors — the baseline does not move |
| the unit tests, native / js / wasm / wasm-gc | **320 / 246 / 320 / 245** |
| the C IR regression | **26 / 26** |
| the cram end-to-end | **37 / 37** (2 documents) |
| the golden rule pack | **84** rules, **100.0%** detection, **0.0%** false positives |
| the coverage gate | **2288 / 2500 = 91.5%** aggregate over `libs/**` |
| the sharded scan | the merged report is byte-identical to a single run |
| the resident daemon | cache reuse, determinism, gate, baseline and shutdown all pass |
| the README and report **diagram** check | **ran** — the README's **7** mermaid blocks and the report's **3** blocks parse with the **official** parser |

## 5. Reproduce

```sh
# the corpus snapshot, and the one that says the corpus did not move
python .tmp-fp/snapshot-mtimes.py D:/src/Workbuddy
python .tmp-fp/snapshot-mtimes.py D:/src/Workbuddy > .tmp-fp/c1212b-mtimes.txt
diff .tmp-fp/c1211-mtimes-end.txt .tmp-fp/c1212b-mtimes.txt

# every number of the 12-11 section, re-derived from the raw records
python .tmp-fp/ab-report.py rows .tmp-fp/c1211-rep-before.tsv .tmp-fp/c1211-rep-final.tsv
python .tmp-fp/ab-report.py rows .tmp-fp/c1211-str-before.tsv .tmp-fp/c1211-str-final.tsv
python .tmp-fp/ab-report.py bytes .tmp-fp/c1211-off-before .tmp-fp/c1211-off-final
python .tmp-fp/selfcheck.py .tmp-fp/selfcheck-1211
python .tmp-fp/verify-peer3.py

# one capture per tree, matched against the directory listing
python .tmp-fp/verify-coverage.py

# the qoder corpus, this tree's build against the tree with the repair reverted
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects --taint off \
  --exe _build/native/debug/build/apps/scan/scan.exe --console-dir .tmp-fp/c1212-q-off-current
python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects --taint off \
  --exe .tmp-fp/scan-before.exe --console-dir .tmp-fp/c1212-q-off-reverted
python .tmp-fp/ab-report.py bytes .tmp-fp/c1212-q-off-current .tmp-fp/c1212-q-off-reverted

# what the registry would say about this tree
moon publish --dry-run

# the gate
bash scripts/verify.sh
```

# The 0.4.10 release round — the version that carries the representative repair, and what the bump moves

**Date:** 2026-12-12.
**Corpus:** `D:\src\Workbuddy` — **70** trees.
**Tool:** this tree, **0.4.10**.
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native), and the same
tree's **wasm** build for the digest.

The 12-06, 12-08, 12-09, 12-10, 12-11 and 12-12 sections are left exactly as they
were measured — a dated measurement is a measurement of that day. This one records
**the release** of the repair the 12-10 round measured and the 12-11 round's referee
confirmed, and what the version bump itself moves.

**The reason this release exists is a wrong report, not a missing one.** The dedupe's
representative was the **first** match of a file, so a file whose first match the
taint analysis could not confirm reported that one and **dropped** the confirmed
one. The 12-10 round measured it on the Workbuddy corpus and repaired it; the 12-11
round found the same shape a second time and this time the corpus carried a
**referee** — the peer scanner's own reports — whose verdict agrees with the repair.
The published **0.4.9** artifact is built from a tree **before** the repair, so a
user of `riantr/LunaShield@0.4.9` still gets the old representative. The rule
pack's bytes did not move, so the version had to move for the **scanner**, not for
the pack.

## 1. What was measured

| | the number |
| --- | ---: |
| the version | **0.4.10** |
| the sites the version lives in | **21** — `bump_version.py` reported `bumped 0.4.9 -> 0.4.10 in 21 site(s)`, **0** `STALE` |
| the rule pack's `rules_sha256` | **7e6d4116…** — **unchanged** from the 12-08 round |
| the rule pack's `taint_sha256` | **60f8dc57…** — **unchanged** from the 12-08 round |
| the trees the corpus holds | **70** — unchanged since the 12-11 round's A/B |
| the corpus rows, report | **159 → 159** — **0** added, **0** removed, row for row identical to the 12-11 table |
| the corpus rows, strict | **131 → 131** — **0** added, **0** removed, row for row identical to the 12-11 table |
| the default-mode console output, Workbuddy | **70 / 70** byte-identical once the version banner is normalised — the banner is the **only** difference |
| the fixtures tree | **253** scanned, **0** skipped, **86** raw hits, **86** findings |
| this tree's `findings.json` digest | **7B2993CD…** — **eight** builds, one digest: six **native** runs and two **wasm** runs |
| the digest over the **86** finding rows | **1468056359…** — **unchanged** from the 0.4.9 release |
| the published 0.4.9 artifact over the same tree | **108CD084…** — the **same 86** findings, the version string apart |

**The version bump moves no rule.** The pack's **content** digests are the ones the
12-08 round measured, so only `manifest.json`'s `version` and `analyzer_min_version`
moved, beside the digests that prove the content did not. And the digest over the
finding rows is **unchanged**: the report carries the version, the rows do not.

**And the default output moves in exactly one line.** MEASURED over the corpus, the
0.4.10 build's console output against the 12-11 round's capture, tree by tree: with
the version banner normalised, **70 / 70** are byte-identical. The banner is the
only thing that moved — which is what a version bump is supposed to do, and what the
12-10 round's round for 43 qoder trees measured for its own bump.

**The digest over the report moves, and it is the version string that moved it.**
MEASURED over the same `tests/fixtures` tree: this tree's builds hash to
**7B2993CDA144964E35978C96DF52873DFCD26055DE911626A7FF4C64FD46CD74** and the
published 0.4.9 artifact hashes to
**108CD0843F9F9DD1B9C9D080899BED0B61D9E7DC762069A550EE861D92A11F28** — the same
**86** findings and the same row digest, and one string of the report apart.

**And that is a checked claim, not a reading.** The two reports were compared
**field by field**: `stats`, `warnings` (9 each), `skipped_files` and the **86**
`findings` are **equal**, and the only top-level key that differs is `version`.
The digest over the finding rows is the same
`1468056359BA876E5231A90E04BA9E7A861C7696CC90EA964DC76A4B0D319E33` on both sides
— computed over `rule_id|path|line|column|fingerprint` per finding, the lines
joined with `\n`, UTF-8 — and it is the same for **all eight** of this tree's
builds, the published 0.4.9 artifact included.

## 2. The report sizes at this version

| the report | the bytes |
| --- | ---: |
| `findings.json` | **28,442** |
| `findings.sarif` | **36,948** |
| `junit.xml` | **15,196** |
| `findings.md`, relative target | **22,291** |
| `findings.md`, absolute target | **22,444** |
| `findings.html` | **10,394** |

Four of the five are a property of the **tree**; `findings.md` prints the target in
its title, in §1 and in §10, so its byte count follows the length of the path it was
given. Both numbers are **measured**, one per target spelling.

## 3. The local wasm artifact

MEASURED on this tree's own `wasm` build, `_build/wasm/debug/build/apps/scan/scan.wasm`
— **8,900,910 B** — with `scripts/qa/wasm_imports.mjs`, which reads the artifact's own
import section and does not infer it from the source:

| Import module | Symbols |
|---|---:|
| `moonbitlang/async` | 94 |
| `__moonbit_fs_unstable` | 13 |
| `wasi_snapshot_preview1` | 2 |

**109** symbols in total, the same shape the 12-10 round measured. The published
artifact's own contract is a fact about the build that produced it, and the published
0.4.9 artifact asks for **105** in a different shape — the README says so, and the
post-publish commit of this round will carry the published 0.4.10 numbers.

## 4. The gate on this tree

`bash scripts/verify.sh`: **ALL CHECKS PASSED**, exit 0. MEASURED on this
tree, on the day of the release.

| | the number |
| --- | ---: |
| warnings, native / wasm / js / wasm-gc | **330 / 330 / 11 / 10**, **0** errors — the baseline does not move |
| the unit tests, native / js / wasm / wasm-gc | **320 / 246 / 320 / 245** |
| the C IR regression | **26 / 26** |
| the cram end-to-end | **37 / 37** (2 documents) |
| the golden rule pack | **84** rules, **100.0%** detection, **0.0%** false positives |
| the coverage gate | **2288 / 2500 = 91.5%** aggregate over `libs/**` |
| the sharded scan | byte-identical to a single run, in **4** shapes (py-off, py-report, py-strict, sh), **85** findings each |
| the resident daemon | cache reuse, determinism, gate, baseline and shutdown all pass |
| the README and report **diagram** check | **ran** — the README's **7** mermaid blocks and the report's **3** blocks parse with the **official** parser |
| the rules-validate acceptance | the official pack exits **0**, a broken pack exits **2** with line and column, and the three taint cases each exit **2** with their own diagnostic |

**The diagram check ran; it was not skipped.** The gate prints
`7/7 mermaid block(s) parsed` for the README and the three report blocks each
report `OK`. The parser is installed under `_build/qa/mermaid/`, so the step
that the 12-11 round repaired — it had been looking only in the npm layout while
the documentation named the tarball layout — did its work here.

## 5. The publish runs in CI, not here

The `v0.4.10` tag points at this release commit, and
`.github/workflows/release.yml` does the publishing: it checks the tag against
`moon.mod`, installs the pinned toolchain, re-runs the **14-step gate on the tagged
commit**, runs `moon publish` with the registry credentials, and creates the GitHub
Release. Nothing on this machine publishes.

MEASURED before the tag: `moon publish --dry-run` on this tree passes the **local**
build check — `Check passed`, **85** tasks, **330 warnings / 0 errors** — and the
registry answers `Server status: 202 Accepted`, which is the registry accepting
**0.4.10** for a build check. MEASURED on the same machine afterwards: the
local registry index still holds **17** versions and **no** 0.4.10 among them,
so the dry run did **not** create a release — the release comes from the tag's
CI run and from nowhere else.

(The **0.4.9** tree measured the opposite answer on this same command, and the
difference is the version guard and not a defect in either tree: 0.4.9 was
already published, so the registry refused that number with
`409 Conflict, 0.4.9 is duplicated with an existing version`. 0.4.10 is not
published, so it is accepted.)

## 6. Reproduce

```sh
# the bump, the generator and the interfaces
python scripts/bump_version.py
python scripts/gen_rulepack.py
moon info -p libs/report
moon info -p rulepacks/official

# the digest, five builds, one digest
_build/native/debug/build/apps/scan/scan.exe tests/fixtures --format json \
  --out .tmp-fp/det-0410-a --fail-on never
moon run --target wasm apps/scan -- tests/fixtures --format json \
  --out .tmp-fp/wasm-0410 --fail-on never
sha256sum .tmp-fp/det-0410-a/findings.json .tmp-fp/wasm-0410/findings.json

# the report sizes, one per target spelling
_build/native/debug/build/apps/scan/scan.exe tests/fixtures \
  --format json,sarif,junit,html,markdown --out .tmp-fp/selfcheck-0410-rel --fail-on never
python .tmp-fp/selfcheck.py .tmp-fp/selfcheck-0410-rel

# the local wasm artifact's import section
node scripts/qa/wasm_imports.mjs _build/wasm/debug/build/apps/scan/scan.wasm

# the corpus, in the three modes, and the two tables against the 12-11 round's
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint report \
  --exe _build/native/debug/build/apps/scan/scan.exe --out .tmp-fp/c0410-rep.tsv
python scripts/qa/sweep_corpus.py --corpus D:/src/Workbuddy --taint strict \
  --exe _build/native/debug/build/apps/scan/scan.exe --out .tmp-fp/c0410-str.tsv
python .tmp-fp/ab-report.py rows .tmp-fp/c1211-rep-final.tsv .tmp-fp/c0410-rep.tsv
python .tmp-fp/ab-report.py rows .tmp-fp/c1211-str-final.tsv .tmp-fp/c0410-str.tsv

# the gate
bash scripts/verify.sh
```

# The 0.4.10 publication — what the registry serves after the tag

**Date:** 2026-12-12.
**Tag:** `v0.4.10` → commit `33faa7f`.
**Runs:** the publish workflow **48908942035**, success, **2m53s**; the CI check
on master **48908912953**, success.

The section before this one records what was measured **before** the tag. This
one records what the registry **serves** after it, because those are facts
about a build that only exists once CI has run it — and the only honest way to
state them is to measure the artifact the registry hands out.

## 1. The publish ran in CI, and the gate ran there too

`v0.4.10` points at commit `33faa7f` — the release commit — and
`.github/workflows/release.yml` did the publishing: it checked the tag against
`moon.mod`, installed the pinned toolchain (`moon 0.1.20261117`,
`moonc 0.10.21+06da1ed44`), re-ran the **14-step gate on the tagged commit**,
checked the rule pack against its generator, ran `moon publish`, and created
the GitHub Release. MEASURED in the run's own step list: the acceptance gate
step **succeeded** (2m13s), the rule-pack sync **succeeded**, the publish
**succeeded**, the release creation **succeeded**.

**Nothing on this machine published.** The local `moon publish --dry-run` of
the section before it answered `202 Accepted` and created nothing; the version
appeared in the registry index only after the workflow ran.

| | the value |
| --- | ---: |
| the release workflow | **48908942035**, success, **2m53s** |
| the CI check on master | **48908912953**, success |
| the GitHub Release | `LunaShield 0.4.10`, published **2026-12-12T00:55:32Z** |
| the tag | annotated — the tag object is `36a7c41a…`, the commit it carries is `33faa7f…` |
| both remotes | `git ls-remote` shows the **same** two hashes on gitee and on GitHub |

## 2. What the registry serves for 0.4.10

MEASURED from the local registry index after `moon update`:

| | the value |
| --- | ---: |
| the versions in the index | **18** — 0.1.0 … 0.4.10 |
| the registry's own `checksum` for 0.4.10 | `28a91a27c16c2ef555c261f2a7f5dfe4f2638a0f0f5ca36596a6df6eae499fef` |
| `created_at` | `2026-12-12T00:55:29Z` |
| `preferred-target` / `supported-targets` | `wasm` / `+native+wasm+js+wasm-gc` |
| `license` | MIT |
| `yanked` | false |
| the published wasm artifact | **5,831,348 B** — where the published 0.4.9 one was **5,831,181 B** |
| its SHA-256 | `f8d75fce45d73841f8512f1bc97028d6992cef2e27c9fa4aac0b6b7069da3707` |
| the published module's own size | **583** files, where the published 0.4.8 one held **582** |

## 3. The published artifact's host contract — 105 symbols, the same shape

MEASURED with `scripts/qa/wasm_imports.mjs` on the file the registry put in the
local cache, `~/.moon/registry/cache/assets/riantr/LunaShield/0.4.10/LunaShield.wasm`:

| Import module | Symbols |
|---|---:|
| `moonbitlang/async` | 96 |
| `wasi_snapshot_preview1` | 4 |
| `__moonbit_fs_unstable` | 4 |
| `moonbitlang/core` | 1 |

**105** symbols, the **same shape** the published 0.4.8 and 0.4.9 artifacts ask
for, where this tree's own build asks for **109** (`moonbitlang/async` 94,
`__moonbit_fs_unstable` 13, `wasi_snapshot_preview1` 2). So the shape did not
move with the source: between the 0.4.9 and the 0.4.10 publishes this tree
carried a real repair, and the published artifact's contract is still the one
the **registry's** build states.

## 4. The published artifact agrees with this tree's build

MEASURED, not assumed:

| | the published 0.4.10 artifact | this tree's build |
| --- | --- | --- |
| over `tests/fixtures` | `7B2993CD…`, **28,442 B**, **86** findings | `7B2993CD…`, **28,442 B**, **86** findings |
| the digest over the **86** finding rows | `1468056359…` | `1468056359…` |
| over the published 0.4.8 module | `70510F77…`, **54,275 B**, **138** findings | `70510F77…`, **54,275 B**, **138** findings |

**The two reports are byte-identical on both trees.** Over `tests/fixtures` the
published artifact's `findings.json` hashes to
`7B2993CDA144964E35978C96DF52873DFCD26055DE911626A7FF4C64FD46CD74` — the same
digest as this tree's **six** native runs and **two** wasm runs — and over the
published 0.4.8 module both hash to
`70510F77AE36AC9EE07B2891B8024068A55E499C55FE851656FA78CA69A96A8A`.

**And the self-check the README quotes.** MEASURED with
`moonx riantr/LunaShield@0.4.10 riantr/LunaShield@0.4.10`: **468** scanned,
**115** skipped, **144** raw hits, **139** findings (critical 0, high 114,
medium 22, low 3, info 0) — the same numbers the 0.4.9 round measured over the
0.4.9 module, because the module's own file count did not move.

**And the repair this release carries is measurable in the published
artifact.** MEASURED over the published 0.4.8 module: the published 0.4.10
artifact reports **138** findings where the published 0.4.8 artifact over that
same module reports **131** — the **7** it adds are the `MB002` read-family
findings, and the **0** it removes are none. The two row digests are
`DC8779D4E4DE893483E38E3A82B0EEAFB93018A44AE3F06E928B201882A98702` (0.4.10)
and `53B398364A445009F8F32BBF97642BDD3A56A6CEFF4B24937CA5DE985D9DA2AA` (0.4.8),
and the reports are **51,908 B** and **54,275 B**.

## 5. What this round did NOT carry

The three gaps the 12-10 and 12-12 rounds attributed and left open are still
open, because closing any of them moves the rule pack's **bytes**, and a
published version's pack cannot be edited after the fact:

- the `JS004` bare-callee shape;
- the peer's `req.param` not being a manifest source;
- the branch-local sanitisation boundary.

They are release decisions, not defects that a 0.4.10 could carry.

## 6. Reproduce

```sh
# what the registry serves
moon update
grep -o '"version":"[^"]*"' ~/.moon/registry/index/user/riantr/LunaShield.index | tail -3

# the published artifact over this tree's fixtures
moonx riantr/LunaShield@0.4.10 tests/fixtures --format json \
  --out .tmp-fp/pub-0410 --fail-on never
sha256sum .tmp-fp/pub-0410/findings.json

# the published artifact's own host contract
node scripts/qa/wasm_imports.mjs \
  ~/.moon/registry/cache/assets/riantr/LunaShield/0.4.10/LunaShield.wasm

# the self-check
moonx riantr/LunaShield@0.4.10 riantr/LunaShield@0.4.10 --format console --fail-on never
```

# The 0.4.10 publication, corrected — the ninth build, and one stale phrase

**Date:** 2026-12-12.
**Tag:** `v0.4.10` → commit `33faa7f`.

The section before this one recorded the publication. Two numbers in it and in
the section before **that** one were measured over a set of builds that the
publish then made one larger, and one phrase in a reproduce block was left
saying **five**. This section states the corrected numbers. The earlier
sections stay byte for byte as they were measured — they are the record of
what was known when they were written, and the **tag** carries them.

## 1. The build count moved from eight to nine, and then to nine in the README

MEASURED over the `tests/fixtures` tree, every build that this round produced
and every artifact the registry serves, one SHA-256:

| the build | the SHA-256 of `findings.json` |
| --- | --- |
| the native build, run **six** times | `7B2993CD…` |
| the wasm build, run **twice** | `7B2993CD…` |
| the **published 0.4.10 artifact**, through `moonx` | `7B2993CD…` |

**Nine scans, one digest** — and the ninth one is the file a user of
`riantr/LunaShield@0.4.10` actually runs. The README says so now. The count
of `LunaShield 0.4.10` in the README is **still exactly seven**, so the next
release's checklist still passes; the sentence adds no such string.

The digest over the **86** finding rows — `rule_id|path|line|column|fingerprint`
per finding, the lines joined with `\n`, UTF-8 — is
`1468056359BA876E5231A90E04BA9E7A861C7696CC90EA964DC76A4B0D319E33` on **all
nine**, the published 0.4.9 artifact included.

## 2. A stale phrase in the release section's reproduce block

The **0.4.10 release round** section (§6, "Reproduce") carries the comment
`# the digest, five builds, one digest`. MEASURED, the number was **eight**
when that section was written — six native runs and two wasm runs — and it is
**nine** now that the published artifact is one of them. The phrase was a
comment on a shell block, and it was written when the set was five; the table
in that section's §1 was already correct at eight when the section was
committed.

**Why it is corrected here and not in the section it belongs to.** The section
is in the **tag**: `v0.4.10` points at `33faa7f`, and that commit carries the
phrase. The rule this ledger has followed since the 12-09 round is that a
dated measurement stays as it was measured, and that a correction is a **new**
dated section. So the phrase stays where it is, and this section says what it
should say.

## 3. What this did NOT change

- The **published** 0.4.10 artifact, the tag's README, and the registry's
  checksum are unaffected: the artifact is a build, and a build does not
  change because a later commit counted it.
- The **rule pack** is unaffected: `rules_sha256` `7e6d4116…` and
  `taint_sha256` `60f8dc57…` are the same digests the 12-08 round measured.
- The **gate** is unaffected: the last run on this tree is
  `ALL CHECKS PASSED`, exit 0, and the numbers in the release section's §4
  are the ones that run produced.

## 4. Reproduce

```sh
# the nine scans over one tree
for i in a b c d; do
  _build/native/debug/build/apps/scan/scan.exe tests/fixtures --format json \
    --out .tmp-fp/det-0410-$i --fail-on never
done
moon run --target wasm apps/scan -- tests/fixtures --format json \
  --out .tmp-fp/wasm-0410-b --fail-on never
moonx riantr/LunaShield@0.4.10 tests/fixtures --format json \
  --out .tmp-fp/pub-0410 --fail-on never
sha256sum .tmp-fp/det-0410-*/findings.json .tmp-fp/wasm-0410-b/findings.json \
  .tmp-fp/pub-0410/findings.json
```

# The 12-12 round, second — the QA flywheel: the trust anchor, and the 26 false positives it prunes

**Date:** 2026-12-12.
**Version:** `0.4.11` (prepared here; the publish runs in CI — see §8).

This round ran the scanner over a corpus it does not own, judged every
finding by reading the source behind it, fed the judged findings through
MAKED's loop as experience, and turned what the loop exposed into a change
in the scanner. The change is a **trust model**: the analysis now says whose
value a finding is about, and it is measured on the corpus, on the peer
scanner's own labelled truth set, and on a probe of what it costs.

## 1. The round, as five roles

| the role | what it was here |
| --- | --- |
| **Model** | this scanner, `riantr/LunaShield` |
| **Data** | the **70** trees under `D:/src/WorkBuddy` |
| **Attack** | the **published 0.4.10** artifact, run through `moonx` |
| **Experience** | **165** documents: the **159** findings and **6** measurement records |
| **Knowledge** | the analysis of those findings, which became the trust anchor |

The Attack was the **published** artifact on purpose: the question this round
answers is "what does the scanner as its users have it say?", and a local
build would have answered a different question.

**The raw records are committed**, in
[`docs/qa/flywheel-2026-12-12/`](../flywheel-2026-12-12/): both sweeps in
three modes, the judge's verdicts, the corpus snapshot and the **165**
experience documents. Every number in this section can be checked against a
file there rather than taken on trust.

## 2. The Attack: the published 0.4.10 over 70 trees

MEASURED, `moonx riantr/LunaShield@0.4.10` over every tree in
`D:/src/WorkBuddy`:

| the mode | the findings |
| --- | ---: |
| `--taint report` | **159** |
| `--taint strict` | **131** |
| `--taint off` | **159** |

**The corpus did not move.** The snapshot — every tree's newest mtime and its
file count — was taken before the first scan and after the last, and the two
files are byte for byte the same, SHA-256
`6FFCF101E20FD8764F78AA1B42D4218EA3BB32898E1312B821BD8E9DF6BCB8AD` over all
**70** lines. Every number in this section is therefore a measurement of the
**same input**, and the A/B in §6 is a measurement of the **same input** by two
scanners.

## 3. The judging: 159 sites, all of them read

All **159** sites are accounted for, and the two halves are told apart rather
than averaged: **81** were **read** — two independent readers over 56 sites,
then the peer tree's own bench and example subset, 25 more — and the other
**78** sit in the rule pack's own **fixture** directories, where a finding is
the rule working and there was nothing to judge. The classes are:

| the class | the sites |
| --- | ---: |
| **true positive** | **4** |
| **false positive** | **57** |
| **intentional** — a deliberately vulnerable sample | **20** |
| **unjudged** — the fixture directories the corpus carries | **78** |

**The 4 true positives are the peer's own labelled VULNERABLE samples**:
`moonbit_KuiwanCodeSecurity/benchmarks/owasp-subset/vulnerable/vuln-01..04.js`.
They are true positives because the peer says so in the directory's own name.

**So the corpus side's bill is 0.** Every finding that landed on a scanned
project's own code was a false positive or a deliberate sample; the four true
positives are deliberate samples in one project. That is worth stating
plainly, because a table that says "4 true positives" reads like a bill of
4 defects, and it is not: the numbers **4 / 57 / 20 / 78** are a count of
*findings*, and the count of *defects in the corpus* is **zero**. No corpus
tree was changed, and the round says so rather than inventing work.

## 4. The Experience: MAKED's loop over the findings

The **165** documents — one per finding, carrying the finding, the verdict
and the slot, plus **6** measurement records — were driven through MAKED's
`POST /api/research/drive`. MEASURED: **165** documents driven, **165**
`session_steps` recorded, and the machine's own ring walked:

```
M/Standing --act--> Freedom
D/Encounter --hold--> (same)
E/Honor --hold--> Habit
A/Evil --unveil--> Shame
K/Cultivation --act--> (same)
M/Freedom
```

**4** steps advanced and **162** had no path or were undetermined. The ring
**did not close**: it stopped at `M/Freedom` with an **Open** outcome — the
machine refuses to pick the target itself, and the caller has to answer with
`POST /api/loop/step/:slot`. No such call was made, so the round ends there.
This is a walk that reached the machine's own stopping point, not a closed
loop, and it is recorded that way.

## 5. The Knowledge: the root cause, and the repair

**The root cause** is one sentence in `libs/taint/analyze.mbt`'s
`parameter_source`, and it is a definition rather than a bug: *a value that
enters a function from outside is untrusted by definition*. MEASURED on the
corpus: of the **41** `MB002` findings, **24** were Confirmed purely
from a parameter source and **8** from a source the manifest names
(`argv`/`env`, matched by name); and **24** of the **41** sat in files that
show **no** attacker input of their own. The analysis could not say "that
value was the operator's own command line", because it had no vocabulary for
who a value belonged to.

**The family, counted.** MEASURED over the Attack's own report sweep, the path
family — `MB002`, `JS010`, `C006`, `CPP005` — fired **45** times: **42**
judged false positives, and **3** sites in the peer's own fixture directories,
where the rule firing is the rule working. The **41** of `MB002` alone are
**all** of the false positives among them; the fourth is a `C006` in a C
project, and the **3** are one fixture each for `JS010`, `C006` and `CPP005`.
So the claim "every one of them was wrong" holds for the **41** that were
read, and the **3** that were not read are the rule pack's own examples of
itself.

**The repair** is a trust model, and it is three parts:

1. a **source** declares who controls it — `untrusted` or `operator`;
2. a **sink** declares what a source has to be for it to be confirmed —
   `any` or `untrusted`;
3. a **parameter's** trust is the **file's trust anchor**: a file that shows
   an attacker input of its own has a way for an attacker's value to arrive,
   so what enters its functions is the attacker's; a file that shows none has
   only the operator's command line to pass on, so what enters its functions
   is the operator's.

All of it is **data**: `rulepacks/official/taint.json`. The classes are
additive — a manifest that does not mention them reads exactly as it did —
and a trust word the analysis does not know is a **hard error**, not a
silent default, because a typo in it would silently mean the looser thing.
The **AST** rules are untouched: `rules_sha256` is the same digest
`7e6d41168dd4b08a1db6c5771ff4add072f15060aa250af73892d9a7b103f4d5` before
and after.

**The four path sinks** (`JS010`, `MB002`, `C006`, `CPP005`) demand an
attacker's value. The **code-execution** sinks keep taking any source's word
for it, because a value that is **executed** is executed whoever wrote it —
and the peer's labelled corpus requires that: `eval(process.argv[1])` is one
of its four VULNERABLE files.

## 6. What the repair measures

### 6.1 The corpus: 26 false positives gone, 0 true positives lost

MEASURED, the published 0.4.10 against this tree's build, over the **same**
**70** trees (the corpus snapshot is byte-identical across both sweeps):

| the mode | 0.4.10 | this build | the difference |
| --- | ---: | ---: | --- |
| `--taint off` | **159** | **159** | **0** added, **0** removed, **0** moved |
| `--taint report` | **159** | **159** | **24** sites `high` → `low`; **2** files change their representative line |
| `--taint strict` | **131** | **105** | **26** removed, **0** added, **0** moved |

**Every one of the 26 pruned sites was judged a false positive.** They are
cross-checked against §3's table, site by site: **26 false positives, 0 true
positives, 0 intentional, 0 unjudged**. The **4** true positives survive, all
of them `high`.

The default output does not move: `--taint off` is **159 → 159** with **0**
rows added, **0** removed and **0** moved, tree by tree.

The **2** files whose representative line moves in `report` mode are
`moonbit_Checkmarx/store.mbt` (line **97** → line **57**) and
`moonbit_ProcMon/cmd/main/main.mbt` (line **559** → line **218**). This is
the documented "strongest claim" behaviour, not a new mechanism: the line
that used to represent the file was the **confirmed** one, and it no longer
is, so the tie keeps the first in the canonical order. The **rule** and the
**file** are the same before and after.

### 6.2 The peer's labelled corpus: no regression

The peer tree carries its own truth set — `benchmarks/owasp-subset`, **10**
files labelled SAFE and **4** labelled VULNERABLE — and its own gate. MEASURED
with that gate's arithmetic, against both scanners:

| the scanner | P1 (`--taint off`) | P2 (`--taint strict`) | the detection |
| --- | --- | --- | --- |
| the published **0.4.10** | **10** FP (rate **1.0000**) | **0** FP (rate **0.0000**) | **4 → 4** |
| this build | **10** FP (rate **1.0000**) | **0** FP (rate **0.0000**) | **4 → 4** |

The peer's condition — P2's rate at most **0.10** and strictly below P1's —
holds for both, and the trust anchor **changed nothing here**: the **10** SAFE
files were already pruned by the existing mechanism, because the values those
files reach their sinks with are the ones the program built.

### 6.3 The recall the anchor costs, named

The anchor is a file-level approximation, and there is one shape it cannot
tell apart. A helper that receives an attacker's value **from another file**
and shows no attacker input of its own looks exactly like a helper that
receives the operator's own path.

MEASURED on a two-file probe — `a-caller.js` reads `req.query` and hands it
to `b-helper.js`, which calls `fs.readFile`:

| the scanner | the finding |
| --- | --- |
| the published **0.4.10** | **1** — `JS010` at `b-helper.js:14`, `high` |
| this build | **0** |

**This is a true positive that this build loses**, and it is the price of the
**26** false positives it removes. The project takes leaks over false
positives, so the trade is the right way round — but it is a trade, and it is
written here rather than left to be found.

### 6.4 Why the call-site alternative was dropped

The other way to close §6.3 is to resolve the **call site**: decide a
parameter's trust by looking at what the caller passed. It was **not** built,
and the reason is recorded so that the next round does not re-derive it:

- the analysis is **intra-function** by design and reads **one file at a
  time**; a call site is often in **another file**, so this means a
  cross-file and cross-module dependency the design does not have;
- the corpus's false positives do **not** need it — the anchor alone removes
  **26** of them, every one judged false;
- the peer's labelled set stays at **4 / 4** detection with the anchor alone.

### 6.5 What did not change

- The **rule pack's** `rules.json` is byte-identical: `rules_sha256`
  `7e6d4116…f4d5` before and after.
- The **AST** rules, the queries and the reports are untouched.
- The **default** output over the corpus is byte-identical.
- The **published 0.4.10** artifact is unaffected: a build does not change
  because a later commit changed the scanner.

## 7. The gate on this tree

`bash scripts/verify.sh` — the **14** steps, in their order — on this tree:
`ALL CHECKS PASSED`, exit **0**.

| the gate's own measure | the number |
| --- | --- |
| `moon check`, the four backends | **330 / 330 / 11 / 10 warnings, 0 errors** |
| `moon test`, the four backends | **329 / 329 / 255 / 254**, **0** failed |
| the coverage gate | `libs/**` aggregates **91.6 %** (floor **90 %**), every file ≥ **75 %** |
| the golden rule pack | **84 / 84** detected, **0 %** false positives |
| the cram suite | **37** cases |
| the shard equivalence | the merged report is byte-identical to a single run |

The warning counts are **exactly** the baseline this repository has carried
since 0.4.3: **330 / 330 / 11 / 10**. A change that added a warning would
have failed the rule, and this change added none.

**And the unit count this README used to quote was stale.** MEASURED by
checking the **0.4.10** tree out and running the suite there — not by
counting the declarations, which is a different number — the tree at the
tag reports **320 / 320** on `native` and `wasm`, **246 / 246** on `js` and
**245 / 245** on `wasm-gc`, while the README said **316 / 316**, **242 / 242**
and **241 / 241**. The **4** it was short by were added before the 0.4.10
release and the number was never re-measured. This round adds **9** tests of
its own, and **329 − 320 = 9** on every backend — which is the check that the
two numbers are talking about the same thing. The README now says the
measured number.

## 8. Reproduce

```sh
# the Attack: the PUBLISHED artifact over the corpus, three modes
for m in report strict off; do
  python scripts/qa/sweep_corpus.py --corpus 'D:/src/WorkBuddy' --taint $m \
    --exe .tmp-fp/pub-0410.cmd --out .tmp-fp/before-$m.tsv
done

# the corpus snapshot -- BEFORE anything is measured, and again after
python scripts/qa/flywheel/snapshot_corpus.py --corpus 'D:/src/WorkBuddy' \
  --out .tmp-fp/corpus-before.txt
python scripts/qa/flywheel/snapshot_corpus.py --corpus 'D:/src/WorkBuddy' \
  --out .tmp-fp/corpus-after.txt --compare .tmp-fp/corpus-before.txt

# the Model side: this tree's build, the same corpus, the same three modes
moon build --target native apps/scan
for m in report strict off; do
  python scripts/qa/sweep_corpus.py --corpus 'D:/src/WorkBuddy' --taint $m \
    --exe _build/native/debug/build/apps/scan/scan.exe --out .tmp-fp/after-$m.tsv
done

# the A/B, row by row -- a count is not a comparison
python scripts/qa/flywheel/ab_diff.py .tmp-fp/before-strict.tsv .tmp-fp/after-strict.tsv
python scripts/qa/flywheel/check_pruned.py .tmp-fp/before-strict.tsv \
  .tmp-fp/after-strict.tsv \
  --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv

# the peer's labelled corpus, with its own gate
python scripts/qa/flywheel/peer_benchmark.py --label flywheel \
  --scanner .tmp-fp/pub-0410.cmd _build/native/debug/build/apps/scan/scan.exe

# the recall the anchor costs, on the two-file probe
moonx riantr/LunaShield@0.4.10 scripts/qa/flywheel/probe-crossfile \
  --taint strict --format json --out .tmp-fp/probe-old --fail-on never
_build/native/debug/build/apps/scan/scan.exe scripts/qa/flywheel/probe-crossfile \
  --taint strict --format json --out .tmp-fp/probe-new --fail-on never

# the 165 documents the round drove, regenerated from the committed evidence
python scripts/qa/flywheel/classify_sites.py \
  --findings docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
  --out .tmp-fp/classes.txt
python scripts/qa/flywheel/write_experience.py --out .tmp-fp/exp-docs \
  --findings docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
  --classes .tmp-fp/classes.txt \
  --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv

# the rule pack, the bump and the interfaces
python scripts/bump_version.py
python scripts/gen_rulepack.py
moon info -p libs/taint
moon info -p libs/report
moon info -p rulepacks/official

# the gate
bash scripts/verify.sh
```

**The MAKED half** is configured in the MAKED tree — `research/qa-flywheel.yaml`
is the mapping table and `research/qa-flywheel-corpus.yaml` points at
`docs/qa/flywheel-2026-12-12/experience/`, which is where the **165**
documents this round drove are committed. MEASURED: a MAKED instance
configured that way loads exactly **165** documents from that path.

# The 0.4.11 publication — what the registry serves after the tag

**Date:** 2026-12-12.
**Tag:** `v0.4.11` → commit `fed81bb`. The tag object is
`7df3976acd618b96e9a1bbd5e47a27c87a896cdd`, and it is an **annotated** tag,
like every tag this repository has shipped.

## 1. The publish ran in CI, and the gate ran there too

`.github/workflows/release.yml`, run **#19**, every step `success`:

| the step | what it was |
| --- | --- |
| Resolve release version | the tag's version must equal `moon.mod`'s, and it did: **0.4.11** |
| Install the pinned MoonBit toolchain | `0.10.21+06da1ed44` |
| **Run the acceptance gate** | `bash scripts/verify.sh` — the **14** steps, on the **tagged** commit, not on a commit CI happened to see earlier |
| Check the rule pack is in sync with its generator | `gen_rulepack.py --check` and `check_rules_validate.sh` |
| **Publish to Mooncakes** | `moon publish` on the module root |
| Create GitHub Release | `LunaShield 0.4.11`, not a draft and not a prerelease |

MEASURED, the GitHub Release: title `LunaShield 0.4.11`, tag `v0.4.11`,
published `2026-12-12T05:47:51Z`, `https://github.com/riantr/LunaShield/releases/tag/v0.4.11`.

The local part of the release was the version, the tag and the push. The
publish itself was CI's, on the tagged commit, after the gate had run there.

## 2. What the registry serves for 0.4.11

MEASURED, the local registry index after `moon update`:

| the field | the value |
| --- | --- |
| versions in the index | **19** — the 0.4.10 round left **18**, and this is the 19th |
| `version` | **0.4.11** |
| `checksum` | `a1b98128e38861795115f92707f58c5e68376f3c7631816529e57057e7372854` |
| `preferred-target` | **wasm** |
| `supported-targets` | **+native+wasm+js+wasm-gc** |
| `license` | **MIT** |
| `created_at` | `2026-12-12T05:47:48.589690+00:00` |
| `yanked` | `False` |

The artifact the registry cached is `LunaShield.wasm`: **5,834,313** bytes,
SHA-256 `C5942053B270E5AA2F9A74001F390B48D3F3E7B92B92ECA6E5426BC073D804A5`.
MEASURED against the **0.4.10** artifact in the same cache: 5,831,348 bytes,
so this release is **+2,965** bytes — the analysis code the trust anchor
added.

**The size is not a byte-for-byte match with this tree's local build, and it
must not be.** The registry publishes an **optimized** build; the local
`_build/wasm/debug/` artifact here is a **debug** build, 8,910,022 bytes.
The invariant is the **behaviour**, and it is measured in §3.
MEASURED, both artifacts' import sections: **TOTAL 105** — `96`
`moonbitlang/async`, `4` `wasi_snapshot_preview1`, `4` `__moonbit_fs_unstable`,
`1` `moonbitlang/core`. That is the same **105** the 0.4.10 round measured, so
the host contract's shape did not move.

## 3. The published artifact agrees with this tree's build

MEASURED, `moonx riantr/LunaShield@0.4.11 tests/fixtures --format json`, the
same tree this repository's own gate scans:

| the measure | the published 0.4.11 artifact | this tree's build |
| --- | --- | --- |
| `findings.json` SHA-256 | `0F07428C13B0F4E3DBFBEC893F52B017EC679F17DE9C6B9472E8601DCA099335` | **the same** |
| finding rows | **86** | **86** |
| the row digest | `1468056359BA876E5231A90E04BA9E7A861C7696CC90EA964DC76A4B0D319E33` | **the same** |
| `version` in the report | **0.4.11** | — |
| `stats` | 253 files scanned, **86** raw hits, 0 skipped | **the same** |

**And that row digest is the same 86-row digest every round since 12-08 has
measured** (`1468056359BA876E…`). The trust anchor does not move the fixture
corpus, which is the check that it only prunes what it can name: every
positive fixture reaches its sink with `user_path` / `userInput`, which is
still an attacker's source.

## 4. What this round did NOT carry

- The **default** output is unchanged. `--taint off` is byte-identical to
  0.4.10's over the corpus, measured tree by tree in the round's §6.1.
- No **AST** rule moved: `rules_sha256` is `7e6d41168dd4b08a1db6c5771ff4add072f15060aa250af73892d9a7b103f4d5`
  on both sides. The **rule pack's** `taint_sha256` moved from `60f8dc57…` to
  `b4b7a5624422e63734718144c9c3cbcc2ba824e754f701205141226cfb64df6f`,
  which is why the version had to move.
- The **recall the anchor costs** is unchanged from §6.3 and still real: a
  helper receiving an attacker's value from another file is read as the
  operator's.

## 5. Reproduce

```sh
# the tag, and what it points at
git cat-file -t v0.4.11          # tag   (annotated, like every tag here)
git cat-file -p v0.4.11 | head -3

# what the registry serves
moon update
python .tmp-fp/verify-pub-0411.py .tmp-fp/pub-0411

# the published artifact over the same tree this gate scans
moonx riantr/LunaShield@0.4.11 tests/fixtures --format json \
  --out .tmp-fp/pub-0411 --fail-on never
sha256sum .tmp-fp/pub-0411/findings.json

# this tree's own build over the same tree, for the comparison
_build/native/debug/build/apps/scan/scan.exe tests/fixtures --format json \
  --out .tmp-fp/det-0411-native --fail-on never
sha256sum .tmp-fp/det-0411-native/findings.json

# the two served artifacts side by side
ls -l ~/.moon/registry/cache/assets/riantr/LunaShield/0.4.10/LunaShield.wasm \
      ~/.moon/registry/cache/assets/riantr/LunaShield/0.4.11/LunaShield.wasm

# the wasm import section, read from the registry's own copy
node scripts/qa/wasm_imports.mjs \
  ~/.moon/registry/cache/assets/riantr/LunaShield/0.4.11/LunaShield.wasm
```

# The 12-12 round's MAKED half, read from the records — and two numbers corrected

**Date:** 2026-12-12.
**Reads the:** "# The 12-12 round, second — the QA flywheel..." section, §4.

An independent check of the round read the MAKED side and could not confirm
it: the MAKED tree it opened had **no `research/` directory** and a database
with no session steps. That was a **wrong tree** — there are two MAKED trees
on this machine, and the flywheel's configuration is in the other one. The
records there are complete, and this section reads them.

## 1. What the records say

The tree is `D:\src\MiniMax\Projects\MAKED_moonbit`, and the configuration is
committed there: `research/qa-flywheel.yaml` (the mapping table) and
`research/qa-flywheel-corpus.yaml` (the corpus pointer) are both in commit
`9f8c79c`, and the pointer names
`…/moonbit_LunaShield/docs/qa/flywheel-2026-12-12/experience` with
`max_results: 165`.

MEASURED, the local database `maked.db`, table `session_steps`:

| the record | the value |
| --- | ---: |
| the steps | **165** |
| the session | id **1**, name "First exploration", mode `structured`, head step **165** |
| the model | `MAKED (pyroduct)` |
| the session's span | `2026-12-12T04:01:53Z` → `2026-12-12T04:02:07Z` |

**165 steps for 165 documents** — the corpus pointer's `max_results: 165` and
the committed corpus directory's **165** documents. The claim that the round's
documents were DRIVEN is confirmed against a record.

## 2. The ring, as the records draw it

The first ten steps, with the machine's own `position_before` →
`position_after`:

| the step | the domain / slot | the outcome | the positions |
| --- | --- | --- | --- |
| 1 | M / `act` | **Moved** | Standing → Freedom |
| 2 | D / `occasion` | No-way | Encounter → Encounter |
| 3 | D / `hold` | **Converge** | Encounter → Encounter |
| 4–7 | E / `unveil`, `feedback`, `act`, `cobeing` | No-way | Honor → Honor |
| 8 | E / `hold` | **Moved** | Honor → Habit |
| 9 | A / `unveil` | **Moved** | Evil → Shame |
| 10 | K / `act` | **Converge** | Cultivation → Cultivation |

And then **steps 11 to 165** are all at **M / Freedom**, all `No-way`, and all
with **`undecided = 1`** — that is **155** steps carrying the flag, and the
first ten do not.

The machine's domain codes are the flywheel's own five domains, by the
machine's own titles: **M** = Model, **D** = Data, **E** = Experience, **A** =
Attack, **K** = Knowledge. The ring the machine walked is the flywheel's five
domains in order, and it came back to the Model.

So the ring did walk the five domains and come back to M, and the machine
**declined to decide** there: `undecided = 1`, with `available` naming the
slot it would take if the caller chose — the last step records
`available = occasion`, `blocked = orientation,antecedent,act,feedback,hold,cobeing,unveil`,
and a detail of `No road from Freedom through Holding`. MAKED's own vocabulary
for this is **"Undecided"** — the API's `Open(candidates)` outcome and the loop
status's `undecided` flag. **No `POST /api/loop/step/:slot` was made**, so the
round ends at that point.

## 3. The two numbers this corrects

The 12-12 section's §4 says:

> **4** steps advanced and **162** had no path or were undetermined. The ring
> **did not close**: it stopped at `M/Freedom` with an **Open** outcome.

MEASURED, the outcome tally over the **165** steps is:

| the outcome | the kind | the count |
| --- | --- | ---: |
| `No-way` | `block` | **160** |
| `Moved` | `moved` | **3** |
| `Converge` | `same` | **2** |

So the corrected numbers are **3** steps advanced, **2** converged without
moving, and **160** had no road — not "4 advanced and 162". And the state at
`M/Freedom` is recorded as a **No-way** row carrying **`undecided = 1`**, which
is the machine declining to decide; "Open" is the API's name for that state,
not the outcome string the database holds.

**The old pair did not even add up.** 4 + 162 = **166**, and there are **165**
steps. The corrected tally adds up: 3 + 2 + 160 = **165**. A number that
exceeds the population it is a partition of was never a measurement of it.

**What did not change.** The substance the section was making is right, and
the records confirm it:

- the five-domain ring **was** walked, and the drawing in §4 matches the
  records step for step;
- the ring **did not close**, and the machine **did** stop at `M/Freedom`
  refusing to choose;
- the caller **did not** answer, so the round ends there;
- the **165** documents **were** driven, and the **165** steps are the record.

**Why this is a new section and not an edit.** The 12-12 section is in the
**tag**: `v0.4.11` points at `fed81bb`, and that commit carries it. The rule
this ledger has followed since the 12-09 round is that a dated measurement
stays as it was measured, and that a correction is a **new** dated section. So
the section stays where it is, and this one says what it should say.

**And the point of reading the records.** The section's numbers were carried
over from the earlier session's analysis of the walk rather than taken from
the table that holds the walk. A number that a record contradicts, and that
nobody read the record to check, is exactly the kind of number a ledger
exists to catch. MEASURED, the two lines that were wrong are now right, and
nothing else in the section moves.

## 4. Reproduce

```sh
# the configuration is committed in the MAKED tree
cd /d/src/MiniMax/Projects/MAKED_moonbit
git log --oneline -1 -- research/qa-flywheel.yaml research/qa-flywheel-corpus.yaml
cat research/qa-flywheel-corpus.yaml

# the records: the session, the ring, the outcome tally, the stopping point
python scripts/qa/flywheel/maked_record.py \
  --db 'D:/src/MiniMax/Projects/MAKED_moonbit/maked.db'

# the claims of this section, asserted from BOTH sides: the record has to
# produce the number, and the ledger has to still say it
python scripts/qa/flywheel/check_maked_ledger.py \
  --db 'D:/src/MiniMax/Projects/MAKED_moonbit/maked.db' \
  --ledger docs/qa/LUNASHIELD_REPORT.md
```

# The 78 the round left unjudged — judged, and the tally they change

**Date:** 2026-12-12.
**Reads the:** "# The 12-12 round, second — the QA flywheel..." section, §3.

The round judged **81** of the corpus's **159** findings and left **78**
unjudged, classified by a path rule: they live in a fixture directory. A
path rule says where a file sits; it does not say whether the finding is
right. This section closes that gap, and the tally it produces is the one
the round should have carried.

## 1. Where the 78 are

All **78** are in **one** corpus tree — `moonbit_KuiwanCodeSecurity` — and
the path shape is the same for all of them:

```
sast-mbt/tests/fixtures/<RULE>/positive.<ext>
```

## 2. `sast-mbt/` is a working tree of an earlier version of this project

MEASURED, the directory is not a vendored subset of a rule pack. It is a
**working tree of this project**, at an earlier state:

| the fact | the corpus copy | this repository |
| --- | --- | --- |
| the directory | `sast-mbt/` | the module root |
| the workspace file | `moon.work` | **none** |
| the root `moon.mod` | **absent** | present, `riantr/LunaShield` **0.4.12** |
| the tree carries | `libs/`, `apps/`, `grammars/`, `rulepacks/`, `scripts/`, `tests/`, `_build/`, `.mooncakes/` | the same packages |
| the rule pack | **84** rule ids | **86** — the copy's **84** are all still here (`MB011` and `PY011` were added since) |
| `rules_sha256` | `687d3ecc12afdb80…` | `126fbe0a5693ecf9…` |
| `taint_sha256` | `d77c63373ff3843b…` | `b4b7a5624422e637…` — unchanged |
| `pack.mbt`'s `PACK_VERSION` | `1.0.0`, and **no** `MANIFEST_VERSION` | `0.4.12`, and `MANIFEST_VERSION` `0.4.12` |
| the fixture directories | **84**, all with a `positive.*` | **86** — the copy's **84** are all still here |
| the toolchain pin | `0.10.21+06da1ed44` | `0.10.21+06da1ed44` — the same pin |

The three structural differences are the ones that date it: it has a
`moon.work` and **no** root `moon.mod`, where this repository has one
module and no workspace; its pack's `PACK_VERSION` is the static `1.0.0`
where this repository's tracks the product version; and its MoonBit
fixtures are named `.mb`, the extension this project carried until
**v0.1.1**.

## 3. The verdict does not need a reading

Each of those fixture directories carries the pack's own `expected.json`:

```json
{ "rule_id": "C001", "positive_findings": 1, "negative_findings": 0,
  "positive_lines": [ 1 ] }
```

MEASURED, the scanner that swept the corpus fired on **74 of 74** of them,
each at **exactly** the rule and **exactly** the line the file declares.
The corpus tree says, in its own file, what each fixture is FOR, and the
scanner agrees with it — rule for rule and line for line. So the pack's
expectations hold **in situ**: in another tree, against an older pack, on
a copy of the fixtures the repository's own golden gate checks against the
current pack's copies.

**Two** of the **74** fixture files differ from this repository's copies:
`JAVA002/positive.java` and `PY006/positive.py`, and only in the variable
names inside the SQL concatenation (`WHERE id=` against `WHERE user_id=`).
Both still trigger their rule at the declared line. The other **72** are
byte-identical.

## 4. The four that are not the pack's own case

Four of the **78** fire a rule that is **not** the one their fixture
declares. Those are cross-firings, and each one was read:

| the site | the line | the reading |
| --- | --- | --- |
| `CPP001` at `sast-mbt/tests/fixtures/CPP010/positive.cpp:1` | `system(getenv("CMD"));` | the pack's **CPP010** positive case — and the same line satisfies **CPP001** too: the callee *is* `system()` and the argument is not a literal |
| `JS001` at `p0-spike/p0-e2e/fixture/danger.js:2` | `eval(userInput);` | the peer's own end-to-end fixture for the eval path: a value reaches `eval()` directly |
| `JS001` at `sast-mbt/tests/integration/fixtures/danger.js:2` | `eval(userInput);` | the integration fixture for the eval path, same shape |
| `JS001` at `sast-mbt/tests/integration/fixtures/suppressed.js:3` | `eval(userInput);` | the file's **first** eval; the file's own `// sast-ignore: JS001` holds the **second** one down — and it did: the scanner reported line **3** and not line **8** |

A cross-firing is not excused by sitting in a fixture directory, so the
checker verifies each one against the rule's own predicates and against
the line's own text, and fails if either does not hold.

## 5. Where the 78 come from, exactly

The copy carries the pack's **84** fixture directories, and the **78**
break down as:

- **74** — the pack's own fixtures, each producing exactly one finding on
  its own positive case;
- **4** — the cross-firings of §4: **one** inside the pack's own fixture
  tree (`CPP010`'s fixture firing `CPP001`) and **three** outside it (the
  peer's end-to-end and integration fixtures).

And the **ten** that are missing from the 78: the copy's **ten MoonBit**
fixtures are named `positive.mb` where this repository's are named
`positive.mbt` — the **made-up extension** this project carried until
**v0.1.1**, which `AGENTS.md` names: registering an extension a language
does not really have routes every file to `unregistered-language` and
silently disables that language's rules. **Nine** of the ten are the same
bytes under the old name; the **tenth** (`MB002`) differs only in the
variable inside the read — `path` against `user_path`.

MEASURED, the sweep reports **zero** findings on any `.mb` path, and the
**74** own-fixture sites cover **74** distinct rule ids with **no** `MB`
rule among them. So the copy's ten MoonBit fixtures produced nothing, and
the round's **78** are the copy's **84** rules' fixtures less those ten,
plus the **four** cross-firings.

## 6. The version gap, and what it proves

The copy's pack carries the **pre-fix** `PY009` and `PY010`: its `PY009`
has no `usedforsecurity=False` exclusion and does not bind to
`hashlib.md5`; its `PY010` matches **every** `assert_statement` — the
zero-discrimination behaviour the ledger's own §3 records for the published
**0.4.2** artifact.

MEASURED, the scanner that measured the corpus — the published **0.4.10** —
fired on the copy's own `PY009` and `PY010` positive cases anyway, at the
declared lines: `hashlib.md5(data)` and `assert user.is_admin`. The
rewrite that gave those two rules their discrimination did not lose the
pack's own cases, and the copy's expectations are stable across the gap.

## 7. The tally this changes

| the bucket | as the round carried it | after this section |
| --- | ---: | ---: |
| true positive | **4** | **4** |
| false positive | **57** | **57** |
| intentional (a deliberately vulnerable sample) | **20** | **98** |
| unjudged | **78** | **0** |
| the total | 159 | **159** |

Both columns add up to **159**. The **78** were never a separate kind of
site; they were the rule pack's own examples of itself, which the round
had classified but not judged.

**What did not change.** The **81** rows the round judged are kept
**exactly** as it wrote them: `verdicts.tsv` is byte-identical to the bytes
the round committed (**12,360**), and the complete table is a **new** file,
`verdicts-full.tsv`, whose every row this section's checker reproduces.
The false-positive count — the number the repair was measured against — is
untouched at **57**.

**And the documents the machine read.** **78** of the round's **165**
experience documents carry `VERDICT: not judged`, because that was the
state when MAKED drove them; their own text already says the site is "a
fixture of the rule pack itself … the rule firing here is the rule
working". The verdict now exists, but the documents are **kept as they
were driven** — they are what the machine read, the corpus pointer names
that directory, and regenerating them against `verdicts-full.tsv` would
change the set the machine read. The evidence README says so too.

## 8. Reproduce

```sh
# judge the 78, and reproduce the whole table
python scripts/qa/flywheel/judge_fixtures.py \
  --corpus 'D:/src/WorkBuddy' \
  --sweep docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
  --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv \
  --out .tmp-fp/verdicts-full.tsv

# and check the committed copy against it, byte for byte
python scripts/qa/flywheel/judge_fixtures.py \
  --corpus 'D:/src/WorkBuddy' \
  --sweep docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \
  --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv \
  --check docs/qa/flywheel-2026-12-12/verdicts-full.tsv

# and this section's claims, asserted from BOTH sides: the corpus tree has to
# produce the number, and the ledger has to still say it
python scripts/qa/flywheel/check_unjudged_ledger.py \
  --corpus 'D:/src/WorkBuddy' \
  --ledger docs/qa/LUNASHIELD_REPORT.md
```

# The 0.4.13 release: the documentation of what 0.4.12 shipped

0.4.12 changed a user-visible behaviour and shipped without documenting it. The Markdown
report no longer lands in the tree that was scanned — since `a2b794e` it goes to the
system's TEMP directory when the current directory IS that tree — and the README still said
"with no `--out` it lands in the current directory". The registry serves the README as the
module's documentation page, so a corrected page needs a version of its own. This is that
version, and nothing else: the rule pack's content did not move.

## What the page said, and what the tree measures

Three claims were false against the tree as it stood, and each one was re-measured rather
than carried forward.

| Claim | Was | Measures |
|---|---|---|
| unit suite, native and wasm | 329 / 329 | **393 / 393** |
| unit suite, `js` | 255 / 255 | **317 / 317** |
| unit suite, `wasm-gc` | 254 / 254 | **316 / 316** |
| coverage, `libs/**` | 91.6 % | **92.4 %** (2782/3012) |
| fixture tree | 253 files, 86 findings | **259 files, 88 findings** |
| `findings.json` over the fixtures | 28,442 B | **29,329 B** |
| `findings.sarif` / `findings.md` / `junit.xml` / `findings.html` | 36,948 / 22,291 / 15,196 / 10,394 B | **37,829 / 22,953 / 15,825 / 10,637 B** |
| `findings.md` under an absolute target | 22,444 B | **23,106 B** |
| incremental cache, cold / warm | 3,792 ms / 230 ms | **5,016 ms / 364 ms** |

The 64 tests the 0.4.12 round added are named and counted, because "the number moved" is not
a measurement: **20** macro tests and **35** branch tests in `libs/c-preproc`, **7**
report-destination tests in `src/command/destination_test.mbt`, and **2** in
`libs/lang-c/analyze_test.mbt` sum to **64**, which is exactly `393 − 329`. The two
`lang-c` tests are not in the `js` and `wasm-gc` suites, which is the 62 those two moved by
(`255 + 62 = 317`, `254 + 62 = 316`).

Two paragraphs were not stale but WRONG, and the difference matters:

- The self-check paragraph said the published 0.4.10 artifact's `findings.json` is
  **byte-identical** to "this build's". That was true in the 0.4.10 round, when both sides
  were the same version. MEASURED over the published 0.4.8 module: the 0.4.12 build and
  this one write **54,275 B** each and differ in **exactly one byte**, at offset 17, inside
  `"version"` — `DE7304FC…` against
  `FD6013F7DBB31A98B390BC4619C93E9AA6F66DD1290A4EFE39D2DB976857F828` — with the same
  **138** findings and the same row digest `DC8779D4…`. A digest quoted without the version
  that wrote it is a digest nobody can check.
- The cache paragraph said the cache is "keyed on `(size, mtime)`". `libs/cache/cache.mbt`
  keys the strict path on `sha256(path | content_hash | rules_digest | analyzer_version)`;
  `(path, size, mtime)` is the PROBE index that `--fast-cache` reads. MEASURED: touching a
  fixture's mtime and rescanning gives `259 hit, 0 miss`; changing its bytes gives
  `258 hit, 1 miss`. The page says which is which now.

## The report destination, measured both ways

A one-file tree, the same command run from the tree's parent and from inside it:

```text
$ scan tree          # cwd outside the tree
report: ./findings.md

$ scan .             # cwd IS the tree
report: C:\Users\<you>\AppData\Local\Temp/lunashield/tree/findings.md
note: the report was not written into the scanned tree; pass --out <dir> to choose the place
```

The scanned directory held the source file and **nothing else** after both runs. `--out`
is obeyed as given, without the tree test; when no temporary directory exists the report
goes to stdout with a note rather than into the tree.

## The release

| Item | Value |
|---|---|
| version sites | **21**, rewritten by `scripts/bump_version.py` (retargeted with `set-bump-target.py`) |
| rule pack | regenerated, **262 files**, **86 rules**; `gen_rulepack.py --check` clean |
| `rules_sha256` / `taint_sha256` | `6dd3d723…` / `b4b7a562…` — the two digests 0.4.12 published, unchanged |
| gate, on the released tree | `ALL CHECKS PASSED`, 14 steps; warnings **330/330/11/10**; tests **393/317/393/316** plus the IR suite's **28**; cram **37**; golden **86 rules, 100.0 % / 0.0 %** over 259 files and 88 raw hits; coverage **2782/3012 = 92.4 %**; Mermaid **7/7** blocks parsed |
| commit | `b8fc753` |
| tag | `v0.4.13`, annotated, object `27f748d2ec73a8eec3aab5e652ddb40a9ed9eacf`, the same on **both** remotes |
| CI | publish run **49122392855**, every step success (gate → rule-pack sync → `moon publish` → release) |
| registry | **21** versions; 0.4.13 checksum `b3da67e40f89af24ee73f51aafe09cb9cc48412b3fd911cdbaad65d416e7648b`, `build_status success`, `yanked false` |
| published wasm | **5,850,713 B**, SHA-256 `6C47FB052CF0E5F33D5F3BE49B5BAB84C0DB1D0CFB493BEEF8777152B9D17FB4`, imports **105** (96 async / 4 wasi / 4 fs_unstable / 1 core) |
| published artifact over `tests/fixtures` | `259 scanned, 88 findings (64/21/3)`, `findings.json` **29,329 B**, digest `9ADB6C26…` — byte-identical to the local build's |

A version that moves only a string still moves the artifact: the published wasm is the same
**5,850,713 B** as 0.4.12's, and its digest differs, which is the check that the file the
registry serves is this commit's and not the last one.

## Reproducing it

```sh
# the version sites, the rule pack, and the two digests that did not move
python scripts/bump_version.py
python scripts/gen_rulepack.py --check
python -c "import json;d=json.load(open('rulepacks/official/manifest.json'));print(d['rules_sha256'],d['taint_sha256'])"

# the gate, on the released tree
bash scripts/verify.sh

# the published artifact, imported into the local cache and measured
moonx riantr/LunaShield@0.4.13 tests/fixtures --format console,json --out /tmp/pub-0413
node scripts/qa/wasm_imports.mjs ~/.moon/registry/cache/assets/riantr/LunaShield/0.4.13/LunaShield.wasm

# the registry's own answer
curl -s https://mooncakes.io/api/v0/modules/riantr/LunaShield | head -c 400
```

## Addendum: the page the registry serves IS this repository's page

The release exists so that the documentation users read is corrected, so that is what was
measured. The 0.4.13 package the registry serves, fetched into
`.repos/riantr/LunaShield/0.4.13`, carries a `README.md` whose SHA-256 is
`A8F26F31ECC684DDBCB1D07B373B5E9112C0491193D9F4606FADD7F7C3878DCD` — **the same digest as
this repository's README.md**. Byte for byte, the correction reached the page.

The same fetch is a self-check over the published module, with this build: **493** files
scanned, **293** skipped, **3,909,538** bytes, **147** raw hits and **142** findings.

```sh
# the served package, and the digest of the page it carries
scan riantr/LunaShield@0.4.13 --format json --out /tmp/pubmod-0413
sha256sum .repos/riantr/LunaShield/0.4.13/README.md README.md
```

# Corrections to the 0.4.13 section, and the tag's own checker

Two things the release left wrong or open, both measured on 2026-12-14.

**The MAKED database is not gone; the project moved.** The release commit said
`D:/src/MiniMax/Projects/MAKED_moonbit/maked.db` was no longer on this machine. It is —
at `D:/src/MiniMax/Projects/MoonBit/MAKED/maked.db`: `MAKED` now sits under `MoonBit/`,
and there is no `MAKED_moonbit` directory left under `Projects/`. MEASURED with that path,
`check_maked_ledger.py` reports **ALL CLAIMS HOLD**. The checker's `DEFAULT_DB` still
pointed at the old path, so the default now points at the new one; a database that really
is missing is still reported as a missing **input**, never as a pass.

**The tag carries the pre-fix checker, and it is red there.** `v0.4.13` was cut before
`check_unjudged_ledger.py` stopped asserting `MANIFEST_VERSION` with a literal, so on the
tagged tree that script fails. MEASURED by running the tag's own blob against the tagged
tree (`git show v0.4.13:scripts/qa/flywheel/check_unjudged_ledger.py`, then `--root` at this
repository): exit **1**, exactly **one** failing claim, `this repo's MANIFEST_VERSION`. The
script is a QA helper and not a gate step, which is why the release's gate was green; the
fix is one commit after the tag and the tag cannot carry it.

**And the README's example report carried the PREVIOUS run's numbers in two diagrams.**
The page drew `raw hits 8 -> findings 2` and a severity pie of `high: 2`, where the report
the same page quotes writes `raw hits 9 -> findings 3` and `high : 3`. Fixed, and the third
diagram is now marked as the first of the three rows the run draws (`JS003` at
`build_pdf.js:392:36`; the other two are `MB002` at `src/mdcli/io_native.mbt:65:13` and
`MB001` at `:134:13`). The rest of that example was already right and was re-measured:
**56** scanned, **17** skipped, **9** raw hits, **3** findings, and the SARIF excerpt's
`JS003`/`392`/`36`/`18052` and `primaryLocationLineHash 1907bee0b…`.

The Mermaid check itself was also repaired in passing: `scripts/qa/check_mermaid.mjs`
defaulted to the tarball layout only, so the install `AGENTS.md` documents —
`npm install --prefix _build/qa/mermaid @mermaid-js/parser` — left the bare invocation
failing with `ERR_MODULE_NOT_FOUND` while `verify.sh` (which knows both layouts and passes
`--parser`) worked. The script now looks in both places, in that order.

## Reproducing it

```sh
# the MAKED records, at the path the project moved to
python scripts/qa/flywheel/check_maked_ledger.py --ledger docs/qa/LUNASHIELD_REPORT.md

# the tag's checker, against the tagged tree: exit 1, one claim
git show v0.4.13:scripts/qa/flywheel/check_unjudged_ledger.py > /tmp/old_checker.py
python /tmp/old_checker.py --root . --corpus 'D:/src/WorkBuddy' \
  --ledger docs/qa/LUNASHIELD_REPORT.md

# the two diagrams, against the report the page quotes
scan riantr/moonbit_markdown@0.1.4 --format markdown --out /tmp/md-0413 --fail-on never
grep -E 'raw hits|"high"|discovered' /tmp/md-0413/findings.md

# the diagrams still parse with the official parser
node scripts/qa/check_mermaid.mjs README.md
```

# 0.4.14: the release that carries the corrected page, and nothing else

`v0.4.13`'s registry page was serving the PREVIOUS run's numbers in two of its diagrams
(`raw hits 8 -> findings 2`, severity pie `high: 2`) while the report on the same page said
`raw hits 9 -> findings 3` and `high : 3`. That was corrected on `master` in `fd9cfec`, but the
served page is built from the PUBLISHED artifact, so no reader saw the fix until a release
carried it. `0.4.14` is that release: the version moves and nothing else.

MEASURED, on the tagged commit `e69c36b`: the bump touched **21** sites (`scripts/bump_version.py`,
whose own pair is now `0.4.13 -> 0.4.14`), the generator rewrote **262** files across **86**
rules, and `moon info` refreshed the two `.mbti` files, for **17** changed files and a symmetric
**+66/−66**.

The example report was re-measured on THIS build rather than assumed, because bumping the
version moves every banner the page quotes. `scan riantr/moonbit_markdown@0.1.4` prints
`LunaShield 0.4.14`, **56** scanned, **17** skipped, **9** raw hits and **3** findings
(0 critical / 3 high / 0 medium / 0 low / 0 info); the Markdown funnel is
`discovered 73 -> scanned 56 -> raw hits 9 -> findings 3`, the severity pie `"high" : 3`, the
first row of the finding diagram `JS003` at `build_pdf.js:392:36`, and the SARIF excerpt is
`JS003` / `392` / `36` / `byteOffset 18052` / `primaryLocationLineHash 1907bee0b0b5…` with
driver version `0.4.14`. Every one of those is what the page as published now reads.

**Gate on the final tree: `ALL CHECKS PASSED`, 14/14** — warnings **330/330/11/10**
(native/wasm/js/wasm-gc, the baseline), tests **393/317/393/316** plus the 28 C IR tests,
cram **37/37**, golden **86** rules at **100.0 %** detection and **0.0 %** false positives over
259 files, coverage **2782/3012 = 92.4 %**, sharded and daemon checks green, README
**7/7** mermaid blocks parsed. Both two-sided checkers still reported `ALL CLAIMS HOLD` before
the release commit: the version is the one field a release is allowed to move, and the pack
digests they assert stand still.

**Published and verified from the registry**, not from the local build:

- the module index serves **22** versions with `latest_version = 0.4.14` and
  `build_status = success`
- the published package's `README.md` hashes to
  `e35f9942c3d50330ef99e55f79fd7e48c741e69349cd1da5002851cc2e5d71c8`, **byte-identical** to
  this repository's README, and its `raw hits 9` / `"high" : 3` / `JS003` / `18052` lines are
  the corrected ones — this is the page a reader gets
- the published package's own `moon.mod` says `version = "0.4.14"`
- running the SERVED artifact (`moonx riantr/LunaShield@0.4.14`) over `tests/fixtures` gives
  **259** scanned / 0 skipped / 17,841 bytes / **88** raw hits and **88** findings, written to a
  `findings.json` of **29,329 B**, sha256
  `68f0418787b9864c2a5c24ff14ab8d67393b4c294e50197d47f786c075c8a3cb` — **byte-identical** to the
  same scan run by the local build. The digest differs from 0.4.13's `9ADB6C26…` because the
  report carries `"version":"0.4.14"`; the trees and the counts did not move.

**Topology.** Annotated tag `v0.4.14` (tag object `91b14fef6fd339c089ac834ef15bdb6fe478ecbb`)
on commit `e69c36bd40c98e22e30b0775e3366bb91de4271a`; both remotes serve `master` at `e69c36b`
and the same tag object. CI: `check master` run `49306210843` (both `ubuntu-latest` and
`windows-latest` success, `headSha e69c36b`) and `publish` run `49306229946` success. The local
`moon publish --dry-run` printed `Check passed` / `Server status: 202 Accepted`, and as before
it did **not** create a release — the published version came from CI.

**The tag's own checker passes here, unlike 0.4.13's.** `v0.4.13` was cut before
`check_unjudged_ledger.py` stopped asserting `MANIFEST_VERSION` as a literal, so its own blob
exits **1** on its own tree. Measured on this tag: `git show
v0.4.14:scripts/qa/flywheel/check_unjudged_ledger.py` run with `--root .` reports
**ALL CLAIMS HOLD**, exit **0**. The correction that section recorded is therefore closed by a
tag, not only by a commit on `master`.

## Reproducing it

```sh
# the served page, byte for byte
moon update            # the local index cache does not know a new version by itself
scan riantr/LunaShield@0.4.14 --format json --out /tmp/pubmod-0414 --fail-on never
sha256sum .repos/riantr/LunaShield/0.4.14/README.md README.md

# the served artifact against the fixtures, and the same scan by the local build
moonx riantr/LunaShield@0.4.14 tests/fixtures --format json --out /tmp/pub-fx --fail-on never
_build/native/debug/build/apps/scan/scan.exe tests/fixtures --format json --out /tmp/local-fx \
  --fail-on never
sha256sum /tmp/pub-fx/findings.json /tmp/local-fx/findings.json

# the example the page quotes, on this build
scan riantr/moonbit_markdown@0.1.4 --fail-on never

# this tag's own checker, against this tag's tree
git show v0.4.14:scripts/qa/flywheel/check_unjudged_ledger.py > /tmp/checker.py
python /tmp/checker.py --root . --corpus 'D:/src/WorkBuddy' --ledger docs/qa/LUNASHIELD_REPORT.md
```

# The moonbit_causalnex round, LunaShield side — seven QA items, what was measured, what changed

**Date:** 2026-12-15.
**Corpus:** `riantr/moonbit_causalnex` — a local checkout at
`D:\src\MiniMax\Projects\MoonBit\moonbit_causalnex`.
**Tool:** this tree, version string still **0.4.14** (the fixes are on `master`,
after the 0.4.14 tag; no bump, tag or publish was made in this round).
**Scanner:** `_build/native/debug/build/apps/scan/scan.exe` (native).

The report named **seven** things. All seven were reproduced on this build, and
all seven are changed here. The table is the summary; the sections below say
what the change is and how it was measured.

| # | the report | the change | the measurement |
| ---: | --- | --- | --- |
| 1 | `--taint off` shows `Confidence: high` on the same rows `--taint strict` prunes as `low` | the Markdown report states under the findings table whether the column is a taint verdict or the rule pack's static baseline; the method table says the same | `markdown_test.mbt` covers both branches; a cram case pins the `off` and `report` wording |
| 2 | `--taint strict` still keeps `cmd_infer`'s `option_or(...)` path (a CLI argument the operator chose) | a source rule no longer matches a **declaration's own name** (`function_identifier`, `function_declarator`, the `name` field of a declaration kind); the check is NOT applied to every node with a `name` field | causalnex: default **3**, `--taint report` **3 (all `confidence: low`)**, `--taint strict` **0** |
| 3 | `--out <dir>` prints nothing about where the reports went | every written report file prints `report: <path>` on the console | cram case: two `report: ...` lines for two formats |
| 4 | `.mbt.md` (MoonBit literate) is skipped as `unregistered-language` | `.mbt.md` is a MoonBit extension; only code inside a compiled fence (`mbt check` / `moonbit check`) is analysed, the rest of the text is blanked to equal-length spaces so line, column and byte offsets are the file's own | causalnex: **121** scanned (was **120**; `README.mbt.md` is now read), **0** parse warnings; 5 extractor tests, 1 registry test, 1 orchestrator test |
| 5 | `MB002` snippet is the constant `@fs`, so two reads in one file collapse to one finding | a rule may name a `snippet_capture`: the snippet (and fingerprint) is that capture's text while the primary location stays the lowest-index capture; `MB002` names `"call"` | two `@fs.read_*` calls in one file now yield two findings with distinct snippets/fingerprints; `rules_sha256` `126fbe0a…`; fixtures row digest `879C7FB3…` |
| 6 | README:73 says `high 60 / medium 21 / low 3` (= 84) while README:868 says `high 62 / medium 21 / low 3` | README:73 corrected to **62/21/3**; `scripts/gen_rulepack.py --check` now compares every README severity-mix claim against the generated `RULES` table | checker tested in both directions (a wrong line fails with `stale: README.md:<line>: claims ...`, exit 1) |
| 7 | exit 1 and exit 2 are indistinguishable in a CI log | the console says why it is exiting: `gate: N finding(s) >= <threshold> (--fail-on <threshold>) -> exit 1` when the gate fires; `error: ... -> exit 2` on a usage or load error (suppressed on a pure-JSON stdout) | cram cases pin both lines |

**MEASURED on the final tree: `ALL CHECKS PASSED`, 14/14** — warnings
**330/330/11/10** (native/wasm/js/wasm-gc), unit tests **407/407** on native and
wasm, **330/330** on js, **329/329** on wasm-gc, cram **41** docs / **41** cases,
golden **86** rules at **100.0 %** detection and **0.0 %** false positives over
**259** files / **88** raw hits, coverage **2917/3162 = 92.3 %**, sharded check
byte-identical on all four cases and keeps all **86** declared positives under
`--taint strict`, daemon check green, README **7/7** mermaid blocks parsed.

**The gate caught the first version of item 2.** With the `name` field read on
every parent node, `tests/fixtures/PY005/positive.py`
(`subprocess.run(cmd, shell=True)`) lost its `shell_flag` source — Python's
`keyword_argument` carries a `name` field — and step 11 failed with
`strict pruned declared positives: ['PY005/positive.py']`. The fix narrows the
`name`-field branch to declaration node kinds (and excludes `method_invocation`,
whose `name` is the callee), which also keeps `MB002/positive_read_text.mbt`
and the MoonBit declaration tests green.

# 0.4.15: the moonbit_causalnex QA round shipped, and the pack's digest moved

`0.4.15` is the release that carries the seven QA fixes committed in `f811329`
(see the section above). It is the first release since 0.4.12 whose **rule
pack content** differs from its predecessor: `MB002` carries
`"snippet_capture": "call"`, so `rules_sha256` moved from `6dd3d723…` to
`126fbe0a…` (`taint_sha256` `b4b7a562…` is unchanged). The two-sided ledger
checker's pin and this ledger's "this repository" column advance with the pack;
the corpus copy's column is untouched. Both checkers report `ALL CLAIMS HOLD`
after the move.

Every version site moved together: **21** sites through
`scripts/bump_version.py` (the module, `ANALYZER_VERSION`, `PACK_VERSION`,
`MANIFEST_VERSION`, the orchestrator fallback, cram snapshots, report/markdown
unit tests, both READMEs, `AGENTS.md`, the generator's manifest version), the
bump script's own pair is now `0.4.14 -> 0.4.15`, `scan.md`'s banner count
moved `11 -> 12` because the QA round added a cram case that prints the banner,
and the generator rewrote **262** files over **86** rules. Local
`moon publish --dry-run`: `Check passed` / `Server status: 202 Accepted`.

**Gate on the bumped tree: `ALL CHECKS PASSED`, 14/14** — warnings
**330/330/11/10** (native/wasm/js/wasm-gc, unchanged), unit tests **407/407**
native and wasm, **330/330** js, **329/329** wasm-gc, cram **41**, golden **86**
rules at **100.0 %** detection and **0.0 %** false positives over **259**
files / **88** raw hits, coverage **2917/3162 = 92.3 %**, sharded check
byte-identical and keeping all **86** declared positives, daemon check green,
README **7/7** mermaid blocks parsed.

**Topology.** Annotated tag `v0.4.15` (tag object
`f53477f175bbefb3d932c6bd6b4c3bfa2825960c`) on commit
`dfda77971c5730540247cb4a4b63852181c17553` (the QA fixes are `f811329`); both
remotes (`origin` gitee, `github` github) serve `master` at `dfda779` and the
same tag object. CI: `check master` run `49809176358` success and `publish
LunaShield v0.4.15` run `49809194044` success; GitHub Release
`https://github.com/riantr/LunaShield/releases/tag/v0.4.15` published
`2026-12-16T13:38:22Z`.

**Published and verified from the registry**, not from the local build:

- the module index serves **23** versions with `latest_version = 0.4.15` and
  `build_status = success`
- the published package's `README.md` hashes to
  `cb627b6953f55d18ddb9819ae31ad157832bcb62bbe39f239031f045b42f0159`, **byte-identical**
  to this repository's README (the page a reader gets is the page measured on
  0.4.15)
- running the SERVED artifact (`moonx riantr/LunaShield@0.4.15`) over
  `tests/fixtures` gives **88** findings, a `findings.json` of **29,371 B**,
  sha256 `610DE9F47FE1F7FE16EAA2634EFCECACBDBCE9A51EFECBC2E181A9F0F14C82DA` —
  **byte-identical** to the local build's scan of the same tree — with the same
  row digest `879C7FB3EF52EEE0A62677640DE7AEA4745237BDE0916F0BDB1867372B5EF3DE`.
  The digest differs from 0.4.14's `E8837829…` because the report carries
  `"version":"0.4.15"`; the rows are the QA round's.
