#!/usr/bin/env bash
# Unified verification sequence for local dev and CI.
#
# Usage: bash scripts/verify.sh
#
# FOURTEEN STEPS, AND THE ORDER IS THE CONTRACT. The steps are the gate, and
# a step that moved is a gate that checks something else than it claims to.
#
# Step 4 and step 5 run ALL FOUR backends -- native, js, wasm and wasm-gc --
# because the module declares four backends in `moon.mod`, and a backend that
# does not compile is a backend the declaration is wrong about. The two
# backends with a filesystem (native and wasm) run the whole suite; the two
# without it (js and wasm-gc) run the packages that do not need one.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# GitHub windows runners ship `python`, not always `python3`.
export PY="${PY:-$(command -v python3 || command -v python)}"

echo "==> [1/14] resolve dependencies (best-effort check populates .mooncakes; strict check is step 4)"
# The grammars are VENDORED (grammars/ts/), so a fresh dependency fetch no
# longer brings an unpatched binding with it. The check below is still
# best-effort: it populates .mooncakes for the strict check in step 4.
moon check --target native >/dev/null 2>&1 || true

echo "==> [2/14] apply grammar compatibility patch (idempotent; the vendored bindings are committed patched)"
$PY scripts/patch_grammars.py

echo "==> [3/14] grammar compatibility gate (fails CI if any vendored binding is unpatched)"
$PY scripts/patch_grammars.py --check

echo "==> [4/14] moon check (all four backends: native, js, wasm, wasm-gc)"
# ALL FOUR, and not just native. The module declares four backends, and a
# backend that does not compile is a backend the declaration is wrong about.
# The count is four and the list is fixed: `supported_targets` in moon.mod
# says "+native+wasm+js+wasm-gc", and this loop is the cross-check.
for target in native js wasm wasm-gc; do
  echo "--- moon check --target $target"
  moon check --target "$target"
done

echo "==> [5/14] moon test (all four backends; native is the primary path)"
for target in native js wasm wasm-gc; do
  echo "--- moon test --target $target"
  moon test --target "$target"
done

echo "==> [6/14] moon fmt check + README diagram syntax"
moon fmt --check

# The README's mermaid diagrams are parsed with the OFFICIAL mermaid parser,
# so a diagram that GitHub would not render is caught here.
#
# The parser is not vendored -- it is a 2 MB npm tarball -- so the check is
# SKIPPED when it is not present, and it says so. A gate that cannot run says
# so out loud rather than passing quietly: `scripts/qa/check_mermaid.mjs`
# prints the reason, and this line repeats it in the gate's own log.
MERMAID_PARSER=""
# Two layouts, because the parser is fetched two ways:
#   npm install --prefix _build/qa/mermaid @mermaid-js/parser  -> node_modules/
#   an extracted tarball                                       -> pkg/package/
# The first is what the documented command produces, so it is looked for first.
for candidate in \
  "_build/qa/mermaid/node_modules/@mermaid-js/parser/dist/mermaid-parser.core.mjs" \
  "_build/qa/mermaid/pkg/package/dist/mermaid-parser.core.mjs"
do
  if [ -f "$candidate" ]; then
    MERMAID_PARSER="$candidate"
    break
  fi
done
if [ -n "$MERMAID_PARSER" ]; then
  node scripts/qa/check_mermaid.mjs --parser "$MERMAID_PARSER" README.md
else
  echo "NOTE: the mermaid parser is not installed;"
  echo "      the diagram syntax check is SKIPPED. Install it with:"
  echo "        npm install --prefix _build/qa/mermaid @mermaid-js/parser"
fi

echo "==> [7/14] rules-validate acceptance (exit codes 0 / 2 with line/column)"
bash scripts/check_rules_validate.sh

echo "==> [8/14] cram end-to-end (must pass the tests directory explicitly)"
moon build --target native apps/scan
moon cram test tests/cram/

echo "==> [9/14] golden rulepack check (88 rules, detection/FP thresholds)"
$PY scripts/gen_rulepack.py --check
$PY scripts/check_golden.py

# The Markdown report is part of the PRODUCT, so the gate renders one and
# parses the Mermaid diagrams in it with the same OFFICIAL parser the README
# diagrams use. A diagram that would not render would otherwise ship.
REPORT_DIR="_build/qa/report"
rm -rf "$REPORT_DIR"
_build/native/debug/build/apps/scan/scan.exe tests/fixtures --rules rulepacks/official --format markdown --out "$REPORT_DIR" --fail-on never
if [ -n "$MERMAID_PARSER" ]; then
  REPORT_FILE="$(echo "$REPORT_DIR"/LunaShield-*-findings.md)"
  node scripts/qa/check_mermaid.mjs --parser "$MERMAID_PARSER" "$REPORT_FILE"
else
  echo "NOTE: the mermaid parser is not installed;"
  echo "      the REPORT diagram check is SKIPPED."
fi

echo "==> [10/14] line coverage gate (libs/** aggregate >= 90%, per-file >= 75%)"
# The coverage reporter reads the compiler-generated .trace.source files, and
# it reads ALL of them under _build. Step 5 ran the suite on FOUR backends,
# and each backend's trace file describes a DIFFERENT set of source files:
# on `js` and `wasm-gc` the filesystem half of `libs/orchestrator` does not
# compile, so its trace file covers fewer lines than the source has.
#
# MEASURED: with the other three backends' build directories present, the
# reporter failed with "invalid source range in 'libs\orchestrator\scan.mbt'".
# With only the native one it passes. So the non-native build directories go
# before the reporter runs -- and step 12 builds the wasm artifact again.
for target in js wasm wasm-gc; do
  rm -rf "_build/$target"
done
$PY scripts/check_coverage.py

echo "==> [11/14] sharded scan equivalence (merged report byte-identical)"
$PY scripts/check_sharded.py

echo "==> [12/14] WASM target build (scan.wasm is produced, execution needs a host harness)"
moon build --target wasm apps/scan

echo "==> [13/14] C IR regression (MCIL CFG baseline and IR-only rules)"
moon test libs/lang-c

echo "==> [14/14] resident daemon (cache reuse, determinism, gate, baseline, shutdown)"
moon build --target native apps/scan-daemon
$PY scripts/check_daemon.py

echo "ALL CHECKS PASSED"
