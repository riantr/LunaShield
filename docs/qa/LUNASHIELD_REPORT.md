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
