# AGENTS.md

LunaShield — a multi-language static application security testing (SAST) scanner written in
MoonBit: tree-sitter parsing, a data-driven rule pack, taint analysis, console/JSON/JUnit/SARIF/HTML
reporting, plus a resident daemon and a sharded scan mode.

## Module shape

- **ONE module**, `riantr/LunaShield`, and its version is `0.4.18`, and its license is **MIT** (the
  `LICENSE` file, and `license = "MIT"` in `moon.mod` — the registry shows that field next to the
  package, so the two have to agree). The registry requires the
  namespace to equal the authenticated username, so the historical `sast/*` coordinates could never
  be published; and the registry serves **one artifact per version**, so what it serves is the
  scanner itself, with the rule pack **embedded** in it.
- The **README is English** (it is the registry's documentation page, and it is read by people who
  did not ask for this repository); `AGENTS.md` and the code comments stay as they are.
- `moon.mod` carries `preferred_target = "wasm"` — `moonx --target` accepts no other value, and a
  module whose preferred target is native fails with "Prebuilt wasm asset does not exist".
- `supported_targets = "+native+wasm+js+wasm-gc"`: **all four backends compile and pass tests.**
- The rule pack is **not** a module of its own. `rulepacks/official/` is a package of this module.
- There is no `moon.work` and no nested `moon.mod`. Every package is addressed by its path inside
  the module (`riantr/LunaShield/libs/core-model`).

## Setup commands

- Fetch deps: `moon check --target native` (populates `.mooncakes/`; best-effort, may fail on a cold cache)
- Grammar compatibility: `python scripts/patch_grammars.py` — idempotent. The community grammars are
  **vendored** (`grammars/ts/`) and committed already patched, so this only VERIFIES that every
  committed binding carries the patch. Upstream writes `e.to_string()` on a `CompactError` that has
  only a `Show` impl, and moonc 0.10 does not promote a trait method into a method call.
- Re-vendor the grammars: `moon fetch moonbit-community/<grammar>@<version>` (one per grammar) then
  `python scripts/vendor_grammars.py` — trims the upstream package to the files the scanner uses,
  applies the patch and writes the provenance README. `scripts/vendor_grammars.py --check` verifies
  what is committed.
- Build: `moon build --target native apps/scan` (also `apps/scan-daemon`, `apps/rules-validate`)
- Full gate: `bash scripts/verify.sh` — 14 steps; that script is the canonical order, do not reorder it
- Rule pack generation: `python scripts/gen_rulepack.py` — **also** regenerates the embedded
  constants, the manifest and every fixture. It is the source of truth for `rules.json`.
- **Publish dry run**: `moon publish --dry-run` — the registry verifies a published package by
  BUILDING it from source with the dependencies as published, and that build has no patch step.
  This is why the grammars are vendored: MEASURED 2026-12-01, before vendoring, the dry run failed
  with 10 errors, one per grammar.

## Backends

Four backends, and the split between them is **upstream**: `moonbitlang/core/async/fs` and
`.../process` exist on `native` and `wasm` only (the toolchain declares every file of those
packages as `["native", "wasm"]`).

| Backend | What it gets | Entry point |
|---|---|---|
| `native` | everything | `async fn main` → `src/command/run.mbt` |
| `wasm` | everything | `async fn main` → `src/command/run.mbt` |
| `js` | `--source` inline sources only | `async fn main` → `src/command/run.mbt` |
| `wasm-gc` | `--source` inline sources only | `fn main` → `src/command/run_sync.mbt` |

`wasm-gc` gets a **synchronous** entry point because `moonbitlang/core/async` has no
`run_async_main` there. `async fn main` is the only way to reach the async runtime, and a plain
`fn main` may not call an async function.

The mechanisms for expressing the split are MoonBit's own:

- `options(supported_targets: "+native+wasm")` on a package — the toolchain then refuses the
  backend before it compiles anything
- `options(targets: { "file.mbt": ["native", "wasm"], ... })` — per-FILE backend membership; a
  file that is **not** listed compiles for every backend
- `#cfg(any(target="native", target="wasm")) import { ... }` — guarded imports, for packages that
  only exist on some backends
- `#cfg(target="wasm-gc")` on a function — guarded definitions

A helper that only the filesystem half uses belongs in the filesystem half's FILE, not in the
shared one: the shared file is compiled for every backend, and a helper nobody calls there is
reported as an unused function on the backends where the filesystem half does not compile.
MEASURED: `effective_concurrency` in `scan.mbt` was reported as unused on `js` and `wasm-gc`
while being used on `native` and `wasm`.

### The argv offset is a backend property

`@env.args()` is the runtime's argv on `native`/`wasm`/`wasm-gc` (`[program, args…]`) and
`process.argv` on `js` (`[node, script.js, args…]`). The count of elements in front of the user's
arguments is declared per backend in `src/command/args_default.mbt` / `args_js.mbt` and applied
once in `src/command/args.mbt`. Do not hardcode an index.

## Project layout

- `main.mbt` — the module's ROOT package, the executable `moonx` resolves (thin forwarder)
- `src/command/` — the CLI, as a LIBRARY: `scan.mbt` (argument parsing), `coord.mbt`
  (coordinate vs path), `args.mbt` (argv), `run.mbt` (async entry), `run_sync.mbt`
  (sync entry), `backend.mbt` / `backend_stub.mbt` (the filesystem layer). It is a
  library and not an entry point because the module has TWO entries — `apps/scan`
  and the root package — and two main packages cannot import each other. It lives
  under `src/` and not under `libs/` because it is the APPLICATION layer, and the
  coverage gate measures library code; the CLI's behaviour is covered by cram.
- `libs/` — one package each: `core-model` (shared types: `Finding`, `RawHit`, `Severity`), `rule`,
  `config`, `source-file`, `lang-registry` (13 languages), `lang-c` (MCIL/C backend), `parser`,
  `query-engine`, `scoring`, `cache`, `taint`, `dataflow` (CFG + worklist engine, not yet wired into
  the scan), `report`, `orchestrator` (wires the pipeline), `daemon`
- `apps/scan` — the `scan` CLI; `apps/scan-daemon` — resident NDJSON daemon (native-only,
  experimental packages); `apps/rules-validate` — rulepack linter
- `grammars/mcil` — vendored MCIL (C IR) grammar; `grammars/moonbit` — vendored MoonBit tree-sitter binding;
  `grammars/ts/` — the 11 vendored community tree-sitter grammars (generated by
  `scripts/vendor_grammars.py`, patched, with their upstream licences)
- **The MCIL C front end carries local patches** (documented in
  `grammars/mcil/README.md`): an unknown type name is an OPAQUE type, a `#define`
  that continues onto the next line is skipped with it, a token's location is
  taken AFTER the whitespace is skipped (before that, every token that starts a
  line carried the previous line, and a finding pointed at the line above its own
  statement), a UTF-8 BOM is skipped as whitespace, the body of an `#if 0` is
  DEAD CODE and is skipped (the preprocessor never compiles it, and the lexer
  used to parse it as live code), and the C11 `_Noreturn` function specifier is
  accepted (the lexer knew the token and the parser had no branch for it, so a
  file declaring one failed to parse entirely). Measured on `riantr/moonbit_openssh@0.2.4` (68 C/H files): 60 of
  them failed to parse and the IR rules ran on nothing, because a typedef that
  lives in a header is an unknown type name to the front end; after the patches
  63 parse, and the 5 that still failed were the ones where a MACRO expands to a
  statement. That last boundary is closed now, but NOT in the front end: the
  front end is still a pure parser, and `libs/c-preproc` expands the macros and
  removes the directives BEFORE either C front end reads the file. The expansion
  happens in the TEXT and keeps the LINE COUNT of the file, so both front ends
  read the same program and a finding still points at the line the developer has
  to look at. Measured on the same tree: 68 of 68 parse and none carries a
  warning, where 5 failed to parse and 63 carried syntax errors before. The
  platform C preprocessor (`gcc -E`) is still NOT run, so a macro that lives in
  an INCLUDED HEADER is not expanded — a real limit, stated rather than implied
- `libs/c-preproc` — the C preprocessor the scan path runs: the macro table, the
  substitution (object-like, function-like, `#`, `##`, `__VA_ARGS__`), and the
  `#if 0` / `#ifdef` handling. It is a leaf package with no imports, so every
  backend compiles it, and it is the ONE place where the semantics of a C macro
  live — the text expander and any other reader of the macros use the same
  pieces, so a rule about how a macro expands cannot be true in one place and
  false in another. `expand_text` skips `//` and `/* ... */` comments (an
  apostrophe in a comment must not swallow a string), and
  `normalize_calling_conventions` blanks the MSVC calling-convention / export
  macros (`__stdcall`, `__cdecl`, `__fastcall`, `WINAPI`, `CALLBACK`,
  `STDMETHODCALLTYPE`, ...) to same-length spaces before either C front end
  reads the text. Measured on the LunaPack tree (`runtime/tests/*.c`): 65 parse
  warnings → 0, 99 of 99 files fully parsed
- `rulepacks/official` — the 88-rule pack (generated) + the embedded constants + the runtime SHA-256 self-check
- `scripts/` — acceptance gates and benchmarks; `scripts/qa/` — measurement helpers (e.g.
  `wasm_imports.mjs`, which reads a wasm artifact's import section; and the taint
  **probe corpus** under `scripts/qa/taint/`, which drives the analysis with the REAL
  manifest and the REAL rule pack — the half the unit tests, which use a hand-made
  spec, cannot reach. The probes are GENERATED by `scripts/qa/gen_taint_probes.py`,
  which owns that directory and deletes what it no longer produces; edit the
  generator, not the fixture)
- `.github/workflows/` — `ci.yml` (the gate on a two-OS matrix) and `release.yml` (the mooncakes.io publish)
- `tests/` — `integration/` (MoonBit), `cram/` (CLI end-to-end), `fixtures/` (golden per-rule cases)
- `_build/`, `.mooncakes/`, `.repos/`, `.tmp-bench*/` — generated; never edit, never commit

### Build artifact paths

The module was renamed, so the artifacts moved with it:

- native: `_build/native/debug/build/apps/scan/scan.exe`
- wasm: `_build/wasm/debug/build/apps/scan/scan.wasm`

Every script under `scripts/` and both workflows refer to those paths. A path that still says
`sast/scan` is stale.

## Code style

- `moon fmt` is the only formatter — run it on every file you touch; `moon fmt --check` is a gate
- 2-space indent, `name : Type` spacing, trailing comma in struct literals and arrays
- A `///|` doc-comment block above every public item; `pub(all)` for package-internal visibility,
  `pub` for the public API
- `assert_eq` / `assert_true` / `assert_false` (this toolchain has no `!` suffix);
  `abort("msg")` for unreachable branches
- Comment tags track milestones — `M1`–`M5`, `P2-S1`–`P2-S5`, `P4`; keep the tag when extending a phase
- Types that cross layer boundaries belong in `libs/core-model`, not in the layer that produces them
- Warnings do not fail the build in this toolchain: `moon check` and `moon test` exit 0 on
  `deprecated`, `deprecated_syntax` and `unused_package` warnings. The tree carries many of them today —
  read the warning output and do not add new ones. The baseline is **329 warnings / 0 errors** on
  `native` and `wasm`, **11 on `js` and 10 on `wasm-gc`** (measured, not assumed). It was 331 until
  0.4.3: the MCIL `#define` rewrite dropped one `not(...)` deprecation on the way.
- Rule knowledge lives in data (`rulepacks/official/rules.json`, `taint.json`), never hardcoded in source

### The reports

- Six formats: `console`, `json`, `junit`, `sarif`, `html`, `markdown`. The **default** is
  `console,markdown`. The reporters live in `libs/report/`; the registry of them is
  `supported_formats()` / `reporter_for()` and the CLI iterates THAT list, so a new format
  is one renderer plus one registry entry.
- `Reporter::render` takes a `ReportContext` (what was asked for, what was read, with which
  rules). It is a PARAMETER and not reporter state: the same reporter renders two runs
  without carrying anything between them. The renderers that do not need it name it `_ctx`.
- A report artifact's file name carries the **tool name and the analyzer version**:
  `LunaShield-<ANALYZER_VERSION>-<base>` (`findings.json`, `findings.md`, `findings.sarif`,
  `findings.html`, `junit.xml`), built by `versioned_file_name` in
  `libs/report/reporter.mbt`. `Reporter::file_name` returns it, so the CLI and the daemon
  (`ReportDto.file_name`) agree. Scripts find the artifact with `find_json_artifact` /
  `json_artifact_name` in `scripts/merge_reports.py`; do not hardcode a bare `findings.json`.
- The **Markdown report is always a FILE**. It carries the Mermaid diagrams, and a diagram
  is worth nothing in a terminal. With no `--out` it lands in the current directory **only
  when the current directory is outside the tree being scanned**; when it is inside,
  `src/command/destination.mbt` sends it to the system's TEMP directory
  (`%TEMP%/lunashield/<tree>/`) instead, and stdout says where it went and why. An inline
  `--source` scan has no scanned tree, but it also NEVER writes into the caller's cwd by
  default: it goes to `%TEMP%/lunashield/inline/LunaShield-<ANALYZER_VERSION>-findings.md`
  with its own note. It NEVER
  lands in the tree that was scanned: a scanner that writes into the tree it just read has
  changed it, and the next scan reads a different tree. The other file formats go to stdout
  without `--out`.
  The backends with no filesystem (`js`, `wasm-gc`) are the exception: there the report
  goes to stdout, because there is nowhere else for it to go.
- The console headline is a **scope statement**, not a bare zero: `files: N scanned,
  M skipped, K raw hits, B bytes`, `rules: N enabled` (when the run context knows the
  rule count), `skipped_by_reason`, `parsed: N fully parsed, M with parse errors`,
  `funnel: K raw hits -> P refuted pruned -> F findings`, `confidence: N confirmed,
  R refuted, U unverified`, and `refuted_pruned: N` followed by up to five compact
  `refuted_hit: path:line:col RULE [severity] (pruned; reason: <reason>)` lines (and
  `refuted_hit: ... and N more (pass --show-refuted to list them)` when there are more).
  `--show-refuted` prints the full detailed `refuted:` lines and suppresses the compact
  summary. The default `--taint` is `strict`: refuted hits are pruned before the gate
  and still listed in JSON `refuted_findings`; an unmodelled guard between source and
  sink is `unresolved` / `unmodelled-guard` (medium, kept), and `--taint-extra <path>`
  merges a repository's own sources/sanitizers/sinks and per-language
  `exported_param_trust` (`unknown` default / `operator` / `untrusted`) over the active
  manifest (extra's value wins). A call's **callee** counts as a source only when its
  name ends with the source word (a getter such as `get_user_path()`), so a handler
  named `cmd_learn(...)` is not attacker input. The console prints `(pass --list-skipped
  to list them)` after `unregistered_by_extension`, and when `test-file` is in
  `skipped_by_reason` that line ends with `(pass --include-tests to scan test paths)`
  (Markdown §8 adds the same hint). When test paths are scanned a `test_paths:` line
  (and Markdown §6 / §6.1 notes) separates test findings/refuted hits as background.
  The Markdown findings table (§6) has a **Verdict** column (`confirmed` / `unresolved` /
  `sanitized` / `no-source` / `not-applicable`) beside Confidence, so an unresolved flow
  is read as `unresolved` instead of a medium severity.
  MoonBit manifests (`moon.mod` / `moon.pkg` / `moon.work`) are skipped as
  `project-metadata`, not `unregistered-language`. When the gate fires with zero
  high-confidence gated findings, a second `hint:` line points at `--profile ci`.
  Test code is skipped by default with reason `test-file` unless `--include-tests` is
  given (an explicit single-file target is always scanned; the predicate is
  `@core.is_test_path` in `libs/core-model/testpath.mbt`). Operator exclusions
  (`--ignore` / `--exclude`) are `excluded-by-operator`
  and distinct from `.gitignore` / `.sastignore` matches (`ignored`); `--exclude <dir>`
  prunes the walk and records the directory itself as one audit entry. Dependency/build
  directories (including `.repos`) are excluded by name and contribute no skip.
  `--baseline` matches on `(primary.path, fingerprint)`: the same snippet in two
  different files is not suppressed by one entry; a minimal baseline entry without a
  path keeps the fingerprint-only meaning. `--write-baseline <path>` writes the run's
  JSON report for a later `--baseline`.
- A **single-file target** is scanned directly (`io_root` is its parent, report path is
  the basename). If no registered language claims it, `--lang` excludes it, or the file
  itself is skipped (binary/invalid-UTF-8/too-large/unreadable), the scan raises
  `ScanError` -> exit 2 rather than silently skipping it as a 0-scanned clean run.
- `--self-check` (CLI, all four backends, no target/filesystem) runs five planted
  positive controls (one per rule family) and one safe negative control against the
  embedded pack: exit 0 when all controls behave, exit 3 when one fails (internal
  failure, not a gate hit), exit 2 when combined with a target/`--source`/`--rules`.
  Report §10's reproduce command pins `@<ANALYZER_VERSION>` instead of `@latest`.
- Finding text is **untrusted input**. A `|` in a snippet breaks a table row and a `<script>`
  in a snippet becomes live HTML in a Markdown viewer, so the table cells and the Mermaid
  labels are escaped SEPARATELY (they have different rules: `&#96;`/`&lt;` versus
  `#quot;`/`#lt;`/`#35;`). Never put raw finding text into either.
- The Markdown report is **deterministic**: no timestamps (`duration_ms` is deliberately not
  reported), no absolute paths, and every table is in the canonical order of the result.
- A path in a report is **relative to the working directory**. `relativize_path` in
  `libs/report/context.mbt` does it, and it strips the working directory only when the
  BOUNDARY is a separator -- both `/` and `\` count, because on Windows the working
  directory comes back with backslashes and the tree fetched under it is joined with
  forward slashes. A path that is not under the working directory is left alone: it has
  no relative form that would mean anything. The CLI applies it to the tree it
  RESOLVED -- a coordinate is fetched into an absolute path under the working directory,
  and the user never named that absolute path, so printing it would pin the report to
  one machine. The daemon resolves nothing: it reports the root the CLIENT named, and
  there is nothing of its own to relativize.
- The Mermaid diagrams in the report are parsed by the **official** parser in gate step 9,
  the same one the README diagrams use. A diagram that would not render would otherwise ship.

## The peer contract with `riantr/LunaFlow`

The two analyzers are peers, and the peer contract is the SAME invocation, the SAME report
skeleton and the SAME vocabulary. It is a contract, not a coincidence, so a change to one side
that breaks the other side is a change that needs saying out loud.

- The invocation is `moonx riantr/LunaShield@latest <target> [flags]`, and the target slot takes
  a coordinate or a path. `--dir <dir>` is the OTHER spelling of that slot and `--exclude <dir>`
  is the other spelling of `--ignore`; the optional leading verb `analyze` reads like a command
  and costs nothing.
- The `analyze` verb is LEXICAL, not a filesystem question: it is a verb only when a TARGET
  follows it, and a following OPTION is not a target. So `scan analyze --format json` still
  scans a directory named `analyze`, and a target that is really named `analyze` is written
  `./analyze`. The rule is lexical because two of the four backends have no filesystem to ask.
- The report's §1 is split: **1.1 Analyzer and invocation** (analyzer version, the argv this
  process received with `--source` payloads masked as `<path>=<source>` and under-cwd paths
  relativized, rule pack/digest/taint mode) and **1.2 Target** (requested target, resolved
  version, tree manifest version, pinning strategy, source root). The pinning sentence is
  rendered from a FACT (`Pinning` in `libs/report/context.mbt`), not from a sentence the CLI
  composed: the version is user-supplied text and it goes through the table cell escaping,
  while the words around it are the report's own. The 1.1 note says a launcher such as
  `moonx` resolves the analyzer coordinate (`@latest`) before this process starts, so the
  target's "(none)" is not the analyzer's version.
- The report's §9 is a TABLE of `Capability | Engine | Precision statement`, and every row
  states where its claim STOPS. §10 is a ```text block carrying the command that reproduces the
  run: it always spells out the effective `--taint <mode>`, `--fail-on <threshold>`,
  `--fail-on-confidence <level>` and non-default flags, includes the actual relative `--out
  <dir>` when one was named, and never uses an unexecutable `--out <dir>` placeholder; a
  following note explains the default Markdown location when `--out` was omitted.
- The differences are DELIBERATE and each one is a place where this tool is strictly better or
  the two measure different things: the target slot is REQUIRED here (an empty target is an
  argument error, not a scan of the current directory), the exit code is MEANINGFUL here, the
  findings table is never truncated, and §3–§8 are different analysis domains.

## Testing instructions

- Unit: `moon test --target native` (needs Clang/MSVC + SDK). The JS backend is partial — `async`/`fs`
  packages are native-only, so `moon test --target js` runs a SUBSET of the suite
- **Tests run with the CWD at the module root**, not at the package directory. A relative path in a
  test is relative to the module root.
- Golden: `python scripts/check_golden.py` — over `tests/fixtures/<RULE_ID>/`, detection ≥ 90%,
  false positives ≤ 10%; each rule's positive/negative case must match `expected.json`
- Rule pack acceptance: `bash scripts/check_rules_validate.sh` — the official pack exits 0, a broken pack
  exits 2 with line/column diagnostics
- Coverage: `python scripts/check_coverage.py` — `libs/**` aggregate ≥ 90%, every file ≥ 75%
- Taint probes: `python scripts/qa/run_taint_probes.py --expect scripts/qa/taint/expected.tsv` — the
  end-to-end half of the taint measurement, driving the analysis with the REAL manifest and the REAL
  rule pack. It is **not** a gate step: `scripts/verify.sh` is 14 steps and its contract is their
  order, so the gate's protection of the taint engine is the unit suite, and the probes are the
  measurement the QA ledger cites
- Corpus sweep: `python scripts/qa/sweep_corpus.py --corpus <dir> --taint report|strict --out <file>`
  — one line per finding, so two builds can be diffed; `--console-dir` writes each tree's console
  output for a byte-for-byte comparison
- Diagrams: `node scripts/qa/check_mermaid.mjs README.md` parses every mermaid block with the
  OFFICIAL mermaid parser, so a diagram that would not render is caught before it is pushed.
  The parser is not vendored (it is a 2 MB npm tarball); fetch it with
  `npm install --prefix _build/qa/mermaid @mermaid-js/parser` or drop the tarball at
  `_build/qa/mermaid/pkg/package/dist/mermaid-parser.core.mjs`. The gate step SKIPS the check
  when the parser is absent, and says so — a gate that cannot run says so rather than passing
  quietly.
- Sharding: `python scripts/check_sharded.py` — the merged shard report must be byte-identical to a single run
- Daemon: `python scripts/check_daemon.py` — cache reuse, determinism, gate, baseline, shutdown
- End-to-end: `moon cram test tests/cram/` — pass the directory explicitly, it is not auto-discovered
- Put unit tests next to the code in the same package as `<file>_test.mbt`; `scripts/verify.sh` is the
  authority on what must pass. In a test file, call the package's own symbols as `@pkg.symbol` —
  an unqualified call is a `test_unqualified_package` warning.

## Rule pack — generated, not hand-edited

- `scripts/gen_rulepack.py` holds the 88 rule definitions and **generates** `rulepacks/official/rules.json`,
  `rulepacks/official/manifest.json`, `rulepacks/official/embedded.mbt`, and every
  `tests/fixtures/<RULE_ID>/{positive,negative,expected.json}`
- `python scripts/gen_rulepack.py --check` fails if any generated file drifts — after editing a rule,
  re-run the generator (without `--check`) instead of patching JSON by hand
- `manifest.json` holds SHA-256 digests over the exact file bytes; the generator writes binary UTF-8 with
  `\n`, so an editor that rewrites line endings breaks the checksum
- `taint.json` is hand-maintained; the generator only checksums it
- The pack snapshot version lives in three places that must agree: the **module** version in the
  root `moon.mod`, the generated `manifest.json` (from `scripts/gen_rulepack.py`), and
  `pack.mbt`'s `PACK_VERSION`. The `"version"` inside `taint.json` is a
  different thing — it is the taint-spec format version and stays `1.0.0`
- The product version also lives in `libs/report/render.mbt`'s `ANALYZER_VERSION` (it is printed
  in every console report and written into the JSON/SARIF output), so a release bumps four files
- **A language's extension must be the extension its files really have.** `libs/lang-registry`
  registers MoonBit as `.mbt`; registering a made-up extension (it was `.mb` until v0.1.1) does not
  fail, it routes every real file to `unregistered-language` and silently disables that language's
  rules — the rule pack looks healthy and fires on nothing. The generator's `EXT` map
  (`scripts/gen_rulepack.py`) holds the SAME extensions as the registry, so the golden fixtures
  exercise exactly what the field does
- The generator OWNS `tests/fixtures/`: it writes every file there and deletes the ones it no
  longer produces. A renamed extension leaves the old fixture behind, and `check_golden.py` picks
  the first `positive.*` it finds and ignores the rest — so the orphan is not a visible failure,
  it is a rule that silently stops being exercised
- **A rule's conditions have two halves, and they do not combine.** The host-side predicates
  (`libs/rule/model.mbt`, 16 kinds) are **ANDed** and carry no regex, so they cannot express an
  **OR**; an OR needs tree-sitter's own native predicate inside the query. Measured: a native
  predicate is enforced **only inside the capture list** — `((node) @cap (#match? @cap "…"))` —
  and a sibling form `(node) @cap (#match? @cap "…")` is accepted by the compiler and then
  **silently ignored**. The regex is the `regex` crate's, so `(?i)`, `|` and `[.]` work.
  `MB010`, `MB012`, `PY009`, `PY010`, `CFG010`, `PY011` and `MB011` are the seven rules that use one
- **A query that fails to compile disables its rule silently** — the scan goes on and only a
  per-file console line says so; nothing in the JSON report carries it. `apps/rules-validate`
  compiles every rule against the real grammar, and `scripts/check_rules_validate.sh` is the
  gate for it, so a bad regex cannot reach a release
- The **primary capture** is the one with the lowest capture index, and the index follows the
  order the captures are written in the query text — so the snippet follows the query's
  writing order, not the tree's. `PY009` binds the receiver through the CALL's text on
  purpose, to keep the snippet `md5` instead of drifting to the receiver name
- A rule may declare an optional **`snippet_capture`** (a capture name): the finding's `snippet`
  — and therefore its fingerprint — is that capture's text, while the primary location stays the
  lowest-index capture. `MB002` sets `"snippet_capture": "call"` because its primary is the
  constant package name `@fs`; without it every `@fs.read_*` in one file shared a fingerprint
  and the per-`(path, fingerprint)` dedupe kept one. `rules-validate` checks the named capture
  exists in the query. Moving a rule to a different snippet capture moves its fingerprints, so
  baselines taken before the change will report its findings as new
- **MoonBit literate `.mbt.md` files** are registered under the `moonbit` language as the
  compound extension `mbt.md`; `libs/source-file/literate.mbt` keeps the lines of compiled
  fences (`mbt check` / `moonbit check` — the two fences the pinned toolchain actually compiles)
  and blanks every other byte to a space of the same UTF-8 length, so line numbers, columns and
  byte offsets stay those of the file on disk. Display-only fences (`mbt`, `moonbit`, `* nocheck`)
  are not scanned. A character outside the BMP is two UTF-16 surrogate halves whose
  `UInt16::to_char` is `None`, so the reader compares code units through `unit_is` /
  `unit_is_fence_space` rather than `unwrap`: a `.mbt.md` that merely mentions an emoji used to
  abort the whole scan in `Option::unwrap[Char]`

## CI and publishing

- `moonbit-version` in the repo root is the MoonBit toolchain pin (currently `0.10.21+06da1ed44`).
  CI installs it with the official `chawyehsu/setup-moonup@v2` action — do **not** re-add
  `scripts/ci/install_moonbit.py` to the workflow; it measured 1,339 seconds on a warm cache
- `scripts/verify.sh` is the gate: 14 steps, and steps 4 and 5 run **all four backends**
- A release bumps the version in every site that carries it: `python scripts/bump_version.py`
  rewrites them all (byte level, so the rule pack checksums survive) and reports the ones
  that are already there. It is a CHECKLIST, not a magic command: if a site has drifted it
  says `STALE` and stops.
- `.github/workflows/ci.yml` runs `bash scripts/verify.sh` on a
  windows-latest + ubuntu-latest matrix. `verify.sh` is the authority on the gate — the workflow only
  provides the toolchain and calls it
- `.github/workflows/release.yml` publishes the **module root** with `moon publish`, triggered by a `v*`
  tag. The tag must equal the `version` in the **root** `moon.mod`; the workflow refuses to publish
  otherwise, and it re-runs the full gate on the tagged commit first
- **A release is published by CI, never from a local machine.** The local part of a release is the
  version, the tag and the push; `moon publish` runs in the workflow, on the tagged commit, after the
  workflow has re-run the gate there. A local `moon publish --dry-run` is the LOCAL check that the
  registry would accept the build — MEASURED on the 0.4.9 release: it printed `Check passed` and
  `Server status: 202 Accepted`, and the registry index still held **16** versions afterwards with no
  0.4.9 among them, so the dry run does NOT create a release
- The registry requires the module namespace to equal the authenticated mooncakes.io username
  (`riantr`), and it refuses a major version greater than 0 for this account — hence `riantr/LunaShield@0.4.18`

## PR & commit conventions

- Default branch is `master`; branch from it, never push to it directly
- Conventional commits: `feat:` / `fix:` / `docs:` / `refactor:` / `test:`
- Keep the gates green: `bash scripts/verify.sh` before proposing a change
- `.gitattributes` pins `text=auto eol=lf` on purpose: the rule pack checksums are
  byte-exact, so a CRLF checkout breaks `gen_rulepack.py --check` on Windows

## Security

- Never commit secrets. The scanner ingests arbitrary untrusted source, so treat finding snippets, rule
  JSON and fixture files as untrusted data — never `eval` them and never interpolate them into a shell command
- `scan` reads a directory tree and writes reports to `--out`; keep report paths inside the requested output directory
- `.mooncakes/` and `_build/` hold fetched dependencies and build output — they are gitignored, do not commit
  them and do not patch them by hand. The grammars under `grammars/ts/` ARE committed, patched, and are
  regenerated by `scripts/vendor_grammars.py` — edit them through that script, not by hand.
  `grammars/moonbit/` and `grammars/mcil/` are NOT managed by that script: their local patches are made
  by hand, and every one of them is recorded in that directory's own `README.md`
