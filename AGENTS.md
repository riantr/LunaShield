# AGENTS.md

LunaShield — a multi-language static application security testing (SAST) scanner written in
MoonBit: tree-sitter parsing, a data-driven rule pack, taint analysis, console/JSON/JUnit/SARIF/HTML
reporting, plus a resident daemon and a sharded scan mode.

## Setup commands

- Fetch deps: `moon check --target native` (populates `.mooncakes/`; best-effort, may fail on a cold cache)
- Patch vendored grammars: `python scripts/patch_grammars.py` — idempotent, **required once per fresh
  dependency fetch**; newly fetched tree-sitter grammars use an old `to_string()` form and will not
  compile until patched
- Build: `moon build --target native apps/scan` (also `apps/scan-daemon`, `apps/rules-validate`)
- Full gate: `bash scripts/verify.sh` — 14 steps; that script is the canonical order, do not reorder it
- Rule pack (its own module, **not** a `moon.work` member): `cd rulepacks/official && moon build --target native`

## Project layout

- `moon.work` — workspace root, 21 members, all in the `sast/*` module namespace
- `libs/` — one package each: `core-model` (shared types: `Finding`, `RawHit`, `Severity`), `rule`,
  `config`, `source-file`, `lang-registry` (13 languages), `lang-c` (MCIL/C backend), `parser`,
  `query-engine`, `scoring`, `cache`, `taint`, `dataflow` (CFG + worklist engine, not yet wired into the
  scan), `report`, `orchestrator` (wires the pipeline), `daemon`
- `apps/scan` — the `scan` CLI; `apps/scan-daemon` — resident NDJSON daemon (native-only, experimental
  packages); `apps/rules-validate` — rulepack linter
- `grammars/mcil` — vendored MCIL (C IR) grammar; `grammars/moonbit` — vendored MoonBit tree-sitter binding
- `rulepacks/official` — publishable data module `lunashield/official-rules`
- `scripts/` — acceptance gates and benchmarks
- `tests/` — `integration/` (MoonBit), `cram/` (CLI end-to-end), `fixtures/` (golden per-rule cases)
- `_build/`, `.mooncakes/`, `.tmp-bench*/` — generated; never edit, never commit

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
  read the warning output and do not add new ones
- Rule knowledge lives in data (`rulepacks/official/rules.json`, `taint.json`), never hardcoded in source

## Testing instructions

- Unit: `moon test --target native` (needs Clang/MSVC + SDK). The JS backend is partial — `async`/`fs`
  packages are native-only, so `moon test --target js` is expected to fail
- Golden: `python scripts/check_golden.py` — over `tests/fixtures/<RULE_ID>/`, detection ≥ 90%,
  false positives ≤ 10%; each rule's positive/negative case must match `expected.json`
- Rule pack acceptance: `bash scripts/check_rules_validate.sh` — the official pack exits 0, a broken pack
  exits 2 with line/column diagnostics
- Coverage: `python scripts/check_coverage.py` — `libs/**` aggregate ≥ 90%, every file ≥ 75%
- Sharding: `python scripts/check_sharded.py` — the merged shard report must be byte-identical to a single run
- Daemon: `python scripts/check_daemon.py` — cache reuse, determinism, gate, baseline, shutdown
- End-to-end: `moon cram test tests/cram/` — pass the directory explicitly, it is not auto-discovered
- Put unit tests next to the code in the same package as `<file>_test.mbt`; `scripts/verify.sh` is the
  authority on what must pass

## Rule pack — generated, not hand-edited

- `scripts/gen_rulepack.py` holds the 84 rule definitions and **generates** `rulepacks/official/rules.json`,
  `rulepacks/official/manifest.json`, and every `tests/fixtures/<RULE_ID>/{positive,negative,expected.json}`
- `python scripts/gen_rulepack.py --check` fails if any generated file drifts — after editing a rule,
  re-run the generator (without `--check`) instead of patching JSON by hand
- `manifest.json` holds SHA-256 digests over the exact file bytes; the generator writes binary UTF-8 with
  `\n`, so an editor that rewrites line endings breaks the checksum
- `taint.json` is hand-maintained; the generator only checksums it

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
  them and do not patch them by hand (grammar patches are applied by script)
