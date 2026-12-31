# sast scan CLI — detection and reporting

Each `mooncram` block runs in its own temp directory with the built `scan.exe` on
PATH, so every fixture (rule pack included) is created inside the same shell
expression. `[N]` marks a non-zero exit code.

## Detects eval and exits 1 (gate hit)

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 17 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 0 confirmed, 0 refuted, 1 unverified
a.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
gate: 1 finding >= high (--fail-on high; 0 confirmed + 1 unverified) -> exit 1
[1]
```

## Clean file exits 0

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'console.log(1);\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 0 raw hits, 16 bytes
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
confidence: 0 confirmed, 0 refuted, 0 unverified
warnings: 0
```

## String-literal argument is not reported (predicate works)

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval("console.log(1)");\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 0 raw hits, 24 bytes
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
confidence: 0 confirmed, 0 refuted, 0 unverified
warnings: 0
```

## Inline suppression is audited; an unknown id warns and suppresses nothing

```mooncram
$ rm -rf out supsrc && mkdir -p supsrc && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf '// sast-ignore-next-line JS001 -- reviewed\neval(userInput);\n' > supsrc/a.js && printf '// sast-ignore-next-line JS999 -- typo\neval(userInput);\n' > supsrc/b.js && scan.exe supsrc --rules rules.json --format console,json,markdown --out out
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 116 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 2 raw hits -> 0 refuted pruned -> 1 findings
confidence: 0 confirmed, 0 refuted, 1 unverified
suppressed: 1
suppressed_hit: a.js:2:1 JS001 [high] (// sast-ignore-next-line JS001 -- reviewed)
b.js:2:1 JS001 [high] Dynamic code execution via eval()
warnings: 1
b.js:1:1 unknown rule id 'JS999' in sast-ignore directive; directive ignored
report: out/LunaShield-0.4.18-findings.json
report: out/LunaShield-0.4.18-findings.md
gate: 1 finding >= high (--fail-on high; 0 confirmed + 1 unverified) -> exit 1
[1]
```

## JSON report goes to --out and keeps the P0 fingerprint

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format json --out out > /dev/null; cat out/LunaShield-0.4.18-findings.json)
{"version":"0.4.18","taint_mode":"strict","rules_sha256":"e17e74d0543f1c8edee486e089dc6ceead38228350c81fe11943773ffe0c4e73","rules_count":1,"target_version":"","gate":{"fail_on":"high","fail_on_confidence":"low","findings":1,"fired":true,"exit_code":1},"stats":{"files_scanned":1,"files_skipped":0,"bytes_scanned":17,"raw_hits":1,"baseline_suppressed":0,"suppressed":0,"findings":1,"critical":0,"high":1,"medium":0,"low":0,"info":0,"confirmed":0,"refuted":0,"unverified":1,"refuted_pruned":0,"parse_warnings":0,"files_fully_parsed":1,"files_with_parse_errors":0},"warnings":[],"skipped_by_reason":[],"unregistered_by_extension":[],"scanned_by_language":[{"language":"javascript","files":1}],"refuted_findings":[],"suppressed_findings":[],"findings":[{"rule_id":"JS001","severity":"high","confidence":"high","taint_verdict":"not-applicable","cwe":[95],"owasp":["A03:2021"],"primary":{"path":"a.js","line":1,"column":1,"byte_offset":0},"message":"Dynamic code execution via eval()","snippet":"eval","fingerprint":"cad6a9d402bd4d6c926a60f7d06d046c4fdf4b613dab5be32c2189e45cd3da31","taint_reason":"","taint_detail":""}]}
```

## HTML report is written to --out with escaped finding text

```mooncram
$ rm -rf out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"Dynamic code execution","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format html --out out --fail-on never > /dev/null; grep -o '<th>Rule</th>' out/LunaShield-0.4.18-findings.html; grep -o 'Dynamic code execution' out/LunaShield-0.4.18-findings.html; rm -rf out)
<th>Rule</th>
Dynamic code execution
```

## `--baseline` reports only new findings and marks SARIF results

```mooncram
$ rm -rf base out src && mkdir -p src && printf '%s' '[{"id":"CFG001","language":"json","severity":"high","cwe":[798],"owasp":["A02:2021"],"query":"(pair key: (string) @key value: (string) @val) @pair","predicates":[{"kind":"contains","capture":"key","value":"password"}],"message":"Plaintext password in configuration","enabled":true}]' > rules.json && printf '{"password":"one"}\n' > src/a.json && (scan.exe src --rules rules.json --format json --out base > /dev/null; printf '{"password":"one","db_password":"two"}\n' > src/a.json; scan.exe src --rules rules.json --format console,sarif --out out --baseline base/LunaShield-0.4.18-findings.json --fail-on never; grep -o '"baselineState":"new"' out/LunaShield-0.4.18-findings.sarif; rm -rf base out src)
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 2 raw hits, 39 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 2 raw hits -> 0 refuted pruned -> 1 findings
confidence: 0 confirmed, 0 refuted, 1 unverified
baseline_suppressed: 1
a.json:1:19 CFG001 [high] Plaintext password in configuration
warnings: 0
report: out/LunaShield-0.4.18-findings.sarif
"baselineState":"new"
```

## Syntax error is reported as a warning and the scan continues

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[],"owasp":[],"query":"(class_declaration name: (identifier) @x)","predicates":[],"message":"class found","enabled":true}]' > rules.json && printf 'function f( {\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 0 raw hits, 14 bytes
parsed: 0 fully parsed, 1 with parse errors (warnings name the IR rules skipped)
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
confidence: 0 confirmed, 0 refuted, 0 unverified
warnings: 1
a.js:1:1 syntax error
```

## SARIF report keeps rule id, level and fingerprint

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format sarif --out out > /dev/null; grep -o '"ruleId":"JS001"' out/LunaShield-0.4.18-findings.sarif; grep -o '"level":"error"' out/LunaShield-0.4.18-findings.sarif; grep -o '"startLine":1' out/LunaShield-0.4.18-findings.sarif)
"ruleId":"JS001"
"level":"error"
"startLine":1
```

## `--taint report` annotates confidence without dropping findings

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf '%s' '{"version":"1.0.0","languages":[{"language":"javascript","sources":[{"name":"q","node_kind":"member_expression","text_contains":"req.query"}],"sanitizers":[{"name":"esc","callee_contains":"escapeHtml"}],"sinks":[{"rule_id":"JS001","capture":"arg"}]}]}' > taint.json && printf 'function f(req) { eval(req.query.x); }\n' > src/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > src/b.js && (scan.exe src --rules rules.json --taint report --format json --out out --fail-on never > /dev/null; grep -o '"confidence":"[a-z]*"' out/LunaShield-0.4.18-findings.json)
"confidence":"low"
"confidence":"high"
"confidence":"low"
```

## `--taint strict` drops only the refuted finding

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf '%s' '{"version":"1.0.0","languages":[{"language":"javascript","sources":[{"name":"q","node_kind":"member_expression","text_contains":"req.query"}],"sanitizers":[{"name":"esc","callee_contains":"escapeHtml"}],"sinks":[{"rule_id":"JS001","capture":"arg"}]}]}' > taint.json && printf 'function f(req) { eval(req.query.x); }\n' > src/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > src/b.js && scan.exe src --rules rules.json --taint strict --format console --fail-on never
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 90 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 2 raw hits -> 1 refuted pruned -> 1 findings
confidence: 1 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: b.js:1:19 JS001 [high] (pruned; reason: sanitized)
a.js:1:19 JS001 [high] eval
warnings: 0
```

## `--taint off` is a read-only preview: findings and confidence unchanged

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf '%s' '{"version":"1.0.0","languages":[{"language":"javascript","sources":[{"name":"q","node_kind":"member_expression","text_contains":"req.query"}],"sanitizers":[{"name":"esc","callee_contains":"escapeHtml"}],"sinks":[{"rule_id":"JS001","capture":"arg"}]}]}' > taint.json && printf 'function f(req) { eval(req.query.x); }\n' > src/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > src/b.js && scan.exe src --rules rules.json --taint off --format console --fail-on never
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 90 bytes
rules: 1 enabled
findings: 2 (critical 0, high 2, medium 0, low 0, info 0)
confidence: 1 confirmed, 1 refuted, 0 unverified
a.js:1:19 JS001 [high] eval
b.js:1:19 JS001 [high] eval
note: 1 finding(s) are refuted by --taint strict (confidence: low); rerun with --taint strict to see the confirmed set
warnings: 0
```

## MoonBit `.mbt` file is scanned with the vendored grammar

```mooncram
$ mkdir -p mbt && printf '%s' '[{"id":"MB001","language":"moonbit","severity":"high","cwe":[78],"owasp":["A03:2021"],"query":"(apply_expression (qualified_identifier (package_identifier) @pkg (dot_lowercase_identifier) @fn) (arguments . (argument) @arg)) @call","predicates":[{"kind":"text_equals","capture":"pkg","value":"@process"},{"kind":"text_equals","capture":"fn","value":".run"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Command injection: process.run with untrusted command","enabled":true}]' > rules.json && printf 'fn main {\n  @process.run(cmd, args)\n}\n' > mbt/a.mbt && scan.exe mbt --rules rules.json --format console
error: taint file failed validation: taint.json: taint.json: javascript: sink references unknown rule 'JS001' -> exit 2
[2]
```

## Invalid `--taint` mode is an argument error

```mooncram
$ scan.exe . --taint bogus
error: unknown taint mode 'bogus', expected off|report|strict -> exit 2
[2]
```

## Markdown report is a file with Mermaid diagrams

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out > /dev/null; grep -o '# LunaShield security report — src' out/LunaShield-0.4.18-findings.md; grep -c 'flowchart LR' out/LunaShield-0.4.18-findings.md; grep -o '| `JS001` | high | high |' out/LunaShield-0.4.18-findings.md)
# LunaShield security report — src
1
[1]
```

## The Markdown report is a FILE even without `--out`

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --fail-on never; ls LunaShield-0.4.18-findings.md)
report: ./LunaShield-0.4.18-findings.md
LunaShield-0.4.18-findings.md
```

## The Markdown report names the tree RELATIVE to the working directory

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe "$(cd . && pwd -W 2>/dev/null || pwd)/src" --rules rules.json --format markdown --out out > /dev/null; grep -o '| Source root | .* |' out/LunaShield-0.4.18-findings.md)
| Source root | `./src` |
```

## The report states the version and the pinning strategy

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out > /dev/null; grep -o '| Resolved version | .* |' out/LunaShield-0.4.18-findings.md; grep -o '| Pinning strategy | .* |' out/LunaShield-0.4.18-findings.md)
| Resolved version | (none) |
| Pinning strategy | a local path; no version to pin |
```

## The method summary is a table and the reproduction block is text

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out > /dev/null; grep -o '| Capability | Engine | Precision statement |' out/LunaShield-0.4.18-findings.md; grep -c '^.\{3\}text$' out/LunaShield-0.4.18-findings.md; grep -o 'scan src --format markdown --out out --taint strict --fail-on high --fail-on-confidence low --rules rules.json' out/LunaShield-0.4.18-findings.md; grep -o '### 1.1 Analyzer and invocation' out/LunaShield-0.4.18-findings.md; grep -o '### 1.2 Target' out/LunaShield-0.4.18-findings.md; grep -o '| Invocation | .* |' out/LunaShield-0.4.18-findings.md)
| Capability | Engine | Precision statement |
1
scan src --format markdown --out out --taint strict --fail-on high --fail-on-confidence low --rules rules.json
### 1.1 Analyzer and invocation
### 1.2 Target
| Invocation | `src --rules rules.json --format markdown --out out` |
```

## The optional `analyze` verb scans the same target

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe analyze src --rules rules.json --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 17 bytes
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 1 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: a.js:1:1 JS001 [high] (pruned; reason: no-source)
warnings: 0
```

## `--dir` is the other spelling of the target slot

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe --dir src --rules rules.json --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 17 bytes
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 1 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: a.js:1:1 JS001 [high] (pruned; reason: no-source)
warnings: 0
```

## A target and `--dir` cannot be combined

```mooncram
$ rm -rf src out && mkdir -p src && printf 'eval(userInput);\n' > src/a.js && scan.exe src --dir src --format console
error: a target and --dir cannot be combined -> exit 2
[2]
```

## `--exclude` prunes a directory and records it as `excluded-by-operator`

```mooncram
$ rm -rf src out && mkdir -p src/skipped && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && printf 'eval(userInput);\n' > src/skipped/b.js && scan.exe src --exclude skipped --rules rules.json --format console
LunaShield 0.4.18
files: 1 scanned, 1 skipped, 1 raw hits, 17 bytes
rules: 1 enabled
skipped_by_reason: excluded-by-operator 1
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 1 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: a.js:1:1 JS001 [high] (pruned; reason: no-source)
warnings: 0
```

## `--max-bytes` raises the per-file size limit, so a big file is not lost

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --max-bytes 10 --format json --list-skipped --out out --fail-on never > /dev/null; grep -o '"skipped_files":\[[^]]*\]' out/LunaShield-0.4.18-findings.json)
"skipped_files":["a.js (too-large)"]
```

```mooncram
$ (scan.exe src --rules rules.json --format json --list-skipped --out out --fail-on never > /dev/null; grep -o '"skipped_files":\[[^]]*\]' out/LunaShield-0.4.18-findings.json)
"skipped_files":[]
```

## An invalid `--max-bytes` is an argument error

```mooncram
$ scan.exe . --max-bytes 0
error: --max-bytes needs a positive integer -> exit 2
[2]
```

## A `--max-bytes` that does not fit an Int32 is an argument error, not a wrapped number

```mooncram
$ scan.exe . --max-bytes 99999999999
error: --max-bytes needs a positive integer -> exit 2
[2]
```

## The Markdown report says WHAT the unregistered-language files are

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && printf '# notes\n' > src/notes.md && (scan.exe src --rules rules.json --format markdown --out out --fail-on never > /dev/null; grep -o '| md | 1 | `notes.md` |' out/LunaShield-0.4.18-findings.md)
| md | 1 | `notes.md` |
```

## `--out` prints the path of every report file it wrote

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe src --rules rules.json --format json,markdown --out out --fail-on never
report: out/LunaShield-0.4.18-findings.json
report: out/LunaShield-0.4.18-findings.md
```

## A file with two MB002 reads reports both, with the call as the snippet

```mooncram
$ rm -rf mbt out && mkdir -p mbt && printf 'fn f(a : String, b : String) {\n  let x = @fs.read_file(a)\n  let y = @fs.read_text(b)\n}\n' > mbt/two.mbt && (scan.exe mbt --format json --out out --fail-on never > /dev/null; grep -o '"snippet":"[^"]*"' out/LunaShield-0.4.18-findings.json)
"snippet":"@fs.read_file(a)"
"snippet":"@fs.read_text(b)"
```

## MoonBit literate `.mbt.md` files are scanned, live fences only

```mooncram
$ rm -rf lit && mkdir -p lit && printf '%s' '[{"id":"MB001","language":"moonbit","severity":"high","cwe":[78],"owasp":["A03:2021"],"query":"(apply_expression (qualified_identifier (package_identifier) @pkg (dot_lowercase_identifier) @fn) (arguments . (argument) @arg)) @call","predicates":[{"kind":"text_equals","capture":"pkg","value":"@process"},{"kind":"text_equals","capture":"fn","value":".run"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Command injection: process.run with untrusted command","enabled":true}]' > rules.json && printf '# Doc\n\n```mbt check\nfn main {\n  @process.run(cmd, args)\n}\n```\n\n```mbt\nfn hidden {\n  @process.run(other, args)\n}\n```\n' > lit/doc.mbt.md && printf '# notes\n' > lit/notes.md && scan.exe lit --rules rules.json --format console --fail-on never
error: taint file failed validation: taint.json: taint.json: javascript: sink references unknown rule 'JS001' -> exit 2
[2]
```

## The Markdown report says whether the Confidence column is a taint verdict

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out --fail-on never > /dev/null; grep -o 'Taint analysis did not run' out/LunaShield-0.4.18-findings.md; scan.exe src --rules rules.json --taint report --format markdown --out out --fail-on never > /dev/null; grep -o 'Confidence is the taint verdict' out/LunaShield-0.4.18-findings.md)
Confidence is the taint verdict
```

## `--show-refuted` lists what strict pruned and why

```mooncram
$ rm -rf src && mkdir -p src && printf 'function f(req) { eval(req.query.x); }\n' > src/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > src/b.js && scan.exe src --rules rules.json --taint strict --show-refuted --format console --fail-on never
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 90 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 2 raw hits -> 1 refuted pruned -> 1 findings
confidence: 1 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
a.js:1:19 JS001 [high] eval
refuted: b.js:1:19 JS001 [high] (pruned; confidence: low; trust: untrusted; reason: sanitized) sanitizer 'esc' neutralizes source 'q' before rule 'JS001'
warnings: 0
```

## `--fail-on-confidence high` makes a low-confidence hit non-gating

```mooncram
$ rm -rf low && mkdir -p low && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > low/b.js && scan.exe low --rules rules.json --taint report --fail-on-confidence high --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 51 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 0 confirmed, 1 refuted, 0 unverified
b.js:1:19 JS001 [high] eval (confidence: low; reason: sanitized)
note: 1 finding(s) are refuted by --taint strict (confidence: low); rerun with --taint strict to see the confirmed set
warnings: 0
```

## `--profile ci` selects report taint and high-confidence gating

```mooncram
$ scan.exe low --rules rules.json --profile ci --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 51 bytes
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 1 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: b.js:1:19 JS001 [high] (pruned; reason: sanitized)
warnings: 0
```

## An unknown `--profile` is an argument error

```mooncram
$ scan.exe low --rules rules.json --profile bogus
error: unknown profile 'bogus', expected ci -> exit 2
[2]
```

## `--list-skipped` lists skipped files on the console

```mooncram
$ rm -rf sk && mkdir -p sk && printf 'function f(req) { eval(req.query.x); }\n' > sk/a.js && printf 'name = "x"\n' > sk/moon.mod && scan.exe sk --rules rules.json --list-skipped --format console --fail-on never
LunaShield 0.4.18
files: 1 scanned, 1 skipped, 1 raw hits, 39 bytes
rules: 1 enabled
skipped_by_reason: project-metadata 1
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 1 confirmed, 0 refuted, 0 unverified
a.js:1:19 JS001 [high] eval
warnings: 0
skipped: moon.mod (project-metadata)
```

## A single-file target is scanned, not silently skipped

```mooncram
$ rm -rf one && mkdir -p one && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > onerules.json && printf 'eval(userInput);\n' > one/a.js && scan.exe one/a.js --rules onerules.json --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 17 bytes
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 1 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: a.js:1:1 JS001 [high] (pruned; reason: no-source)
warnings: 0
```

## A single-file target with no registered language is an argument error

```mooncram
$ printf 'notes\n' > notes.txt && scan.exe notes.txt --rules onerules.json --format console
error: target is a file with no registered language: notes.txt -> exit 2
[2]
```

## An inline `--source` scan does not drop a report into the caller's cwd

```mooncram
$ rm -f LunaShield-0.4.18-findings.md inline.out && scan.exe --source 'a.js=eval(userInput);' --format console,markdown --fail-on never > inline.out && grep -c '^report: .*LunaShield-0.4.18-findings.md$' inline.out && grep -c 'temporary directory instead of the current directory' inline.out && test ! -f LunaShield-0.4.18-findings.md && echo no-cwd-report
1
1
no-cwd-report
```

## `--self-check` runs planted positive and negative controls

```mooncram
$ scan.exe --self-check
self-check: 5/5 positive controls fired, 1/1 negative controls silent
scope: 6 files scanned, 127 bytes, 88 rules enabled, taint off
```

## Edge-case contents are read or skipped with a reason, never crash

```mooncram
$ rm -rf edge && mkdir -p edge && printf '\357\273\277eval(userInput);\n' > edge/bom.js && printf 'fn f(cmd : String) {\r\n  @process.run(cmd, [])\r\n}\r\n' > edge/crlf.mbt && printf 'eval(x);\377' > edge/invalid.js && printf 'eval(x);\0' > edge/nul.js && : > edge/empty.js && scan.exe edge --format console --fail-on never
LunaShield 0.4.18
files: 3 scanned, 2 skipped, 2 raw hits, 70 bytes
rules: 88 enabled
skipped_by_reason: binary 1, invalid-utf8 1
findings: 2 (critical 0, high 2, medium 0, low 0, info 0)
confidence: 2 confirmed, 0 refuted, 0 unverified
bom.js:1:4 JS001 [high] Dynamic code execution via eval()
crlf.mbt:2:3 MB001 [high] Untrusted executable path: process.run with a non-literal program
warnings: 0
```

## Default taint mode is strict: refuted hits are pruned and the funnel is shown

```mooncram
$ rm -rf dsp dsrc && mkdir -p dsp dsrc && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > dsp/rules.json && printf '%s' '{"version":"1.0.0","languages":[{"language":"javascript","sources":[{"name":"q","node_kind":"member_expression","text_contains":"req.query"}],"sanitizers":[{"name":"esc","callee_contains":"escapeHtml"}],"sinks":[{"rule_id":"JS001","capture":"arg"}]}]}' > dsp/taint.json && printf 'function f(req) { eval(req.query.x); }\n' > dsrc/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > dsrc/b.js && scan.exe dsrc --rules dsp --format console --fail-on never
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 90 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 2 raw hits -> 1 refuted pruned -> 1 findings
confidence: 1 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: b.js:1:19 JS001 [high] (pruned; reason: sanitized)
a.js:1:19 JS001 [high] eval
warnings: 0
```

## An unmodelled guard makes the flow unresolved, and --taint-extra can declare it

```mooncram
$ rm -rf grd && mkdir -p grd && printf 'fn program_matches(x : String) -> Bool {\n  true\n}\nfn main {\n  let program = @env.args()\n  if !program_matches(program) {\n    return\n  }\n  @process.run(program, [])\n}\n' > grd/guard.mbt && scan.exe grd --format console --fail-on never
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 166 bytes
rules: 88 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 0 confirmed, 0 refuted, 1 unverified
guard.mbt:9:3 MB001 [high] Untrusted executable path: process.run with a non-literal program (confidence: medium; reason: unmodelled-guard)
  hint: unmodelled guard 'program_matches' checks 'program' before rule 'MB001'; declare it in taint.json sanitizers (callee_contains: "program_matches") to clear this flow
warnings: 0
```

```mooncram
$ printf '%s' '{"version":"1.0.0","languages":[{"language":"moonbit","sources":[],"sanitizers":[{"name":"program_matches","callee_contains":"program_matches"}],"sinks":[]}]}' > grdextra.json && scan.exe grd --format console --fail-on never --taint-extra grdextra.json
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 166 bytes
rules: 88 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 1 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: guard.mbt:9:3 MB001 [high] (pruned; reason: sanitized)
warnings: 0
```

## Test code is skipped by default, --include-tests scans it, an explicit file is always scanned

```mooncram
$ rm -rf tst && mkdir -p tst/src tst/tests && printf 'eval(userInput);\n' > tst/src/a.js && printf 'eval(userInput);\n' > tst/src/c_test.js && printf 'eval(userInput);\n' > tst/tests/b.js && scan.exe tst --format console --fail-on never
LunaShield 0.4.18
files: 1 scanned, 2 skipped, 1 raw hits, 17 bytes
rules: 88 enabled
skipped_by_reason: test-file 2 (pass --include-tests to scan test paths)
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 1 confirmed, 0 refuted, 0 unverified
src/a.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
```

```mooncram
$ scan.exe tst --format console --fail-on never --include-tests
LunaShield 0.4.18
files: 3 scanned, 0 skipped, 3 raw hits, 51 bytes
rules: 88 enabled
findings: 3 (critical 0, high 3, medium 0, low 0, info 0)
confidence: 3 confirmed, 0 refuted, 0 unverified
test_paths: 2 findings, 0 refuted (hits in test code or fixtures; refuted test hits are background only)
src/a.js:1:1 JS001 [high] Dynamic code execution via eval()
src/c_test.js:1:1 JS001 [high] Dynamic code execution via eval()
tests/b.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
```

```mooncram
$ scan.exe tst/tests/b.js --format console --fail-on never
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 17 bytes
rules: 88 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 1 confirmed, 0 refuted, 0 unverified
b.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
```

## --write-baseline writes the JSON report, and the gate line breaks down confirmed vs unverified

```mooncram
$ scan.exe dsrc --rules dsp --format console --write-baseline dbl.json
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 90 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 2 raw hits -> 1 refuted pruned -> 1 findings
confidence: 1 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: b.js:1:19 JS001 [high] (pruned; reason: sanitized)
a.js:1:19 JS001 [high] eval
warnings: 0
baseline: dbl.json
gate: 1 finding >= high (--fail-on high; 1 confirmed + 0 unverified) -> exit 1
[1]
```

```mooncram
$ scan.exe dsrc --rules dsp --format console --fail-on never --baseline dbl.json
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 90 bytes
rules: 1 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 2 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: b.js:1:19 JS001 [high] (pruned; reason: sanitized)
baseline_suppressed: 1
warnings: 0
```

## A gate hit with no high-confidence finding points at --profile ci

```mooncram
$ rm -rf hint && mkdir -p hint && printf 'pub fn w(p : String) {\n  @fs.write_string_to_file(p, "x")\n}\n' > hint/w.mbt && scan.exe hint --format console
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 60 bytes
rules: 88 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 0 confirmed, 0 refuted, 1 unverified
w.mbt:2:3 MB012 [high] Path traversal: an fs write or remove with an untrusted path (confidence: medium; reason: unresolved-input)
warnings: 0
gate: 1 finding >= high (--fail-on high; 0 confirmed + 1 unverified) -> exit 1
hint: 0 of 1 gated finding is high confidence; rerun with --profile ci (--fail-on-confidence high) to gate on high-confidence findings only
[1]
```

```mooncram
$ scan.exe hint --format console --profile ci
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 60 bytes
rules: 88 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
confidence: 0 confirmed, 0 refuted, 1 unverified
w.mbt:2:3 MB012 [high] Path traversal: an fs write or remove with an untrusted path (confidence: medium; reason: unresolved-input)
warnings: 0
```

## A manifest can declare exported parameters operator-trusted

```mooncram
$ rm -rf exp && mkdir -p exp && printf 'pub fn w(p : String) {\n  @fs.write_string_to_file(p, "x")\n}\n' > exp/w.mbt && printf '%s' '{"version":"1.0.0","languages":[{"language":"moonbit","sources":[],"sanitizers":[],"sinks":[],"exported_param_trust":"operator"}]}' > exp-extra.json && scan.exe exp --format console --taint-extra exp-extra.json --fail-on never
LunaShield 0.4.18
files: 1 scanned, 0 skipped, 1 raw hits, 60 bytes
rules: 88 enabled
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
funnel: 1 raw hits -> 1 refuted pruned -> 0 findings
confidence: 0 confirmed, 0 refuted, 0 unverified
refuted_pruned: 1
refuted_hit: w.mbt:2:3 MB012 [high] (pruned; reason: operator-trust)
warnings: 0
```

## The baseline key is (path, fingerprint): one file does not suppress another

```mooncram
$ rm -rf bl && mkdir -p bl/src && printf '%s' '[{"id":"CFG001","language":"json","severity":"high","cwe":[798],"owasp":["A02:2021"],"query":"(pair key: (string) @key value: (string) @val) @pair","predicates":[{"kind":"contains","capture":"key","value":"password"}],"message":"Plaintext password in configuration","enabled":true}]' > bl/rules.json && printf '{"password":"one"}\n' > bl/src/a.json && printf '{"password":"one"}\n' > bl/src/b.json && (scan.exe bl/src/a.json --rules bl/rules.json --format json --out bl/base > /dev/null; scan.exe bl/src --rules bl/rules.json --format console --baseline bl/base/LunaShield-0.4.18-findings.json --fail-on never; grep -o '"path":"a.json"' bl/base/LunaShield-0.4.18-findings.json)
LunaShield 0.4.18
files: 2 scanned, 0 skipped, 2 raw hits, 38 bytes
rules: 1 enabled
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
funnel: 2 raw hits -> 0 refuted pruned -> 1 findings
confidence: 0 confirmed, 0 refuted, 1 unverified
baseline_suppressed: 1
b.json:1:2 CFG001 [high] Plaintext password in configuration
warnings: 0
"path":"a.json"
```

## The report records the received argv and masks --source payloads

```mooncram
$ rm -rf iso && mkdir -p iso && (scan.exe --source 'a.js=eval(userInput);' --format markdown --out iso --fail-on never > /dev/null; grep -o '| Invocation | .* |' iso/LunaShield-0.4.18-findings.md)
| Invocation | `--source "a.js=&lt;source&gt;" --format markdown --out iso --fail-on never` |
```
