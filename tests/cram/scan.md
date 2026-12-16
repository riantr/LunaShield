# sast scan CLI — detection and reporting

Each `mooncram` block runs in its own temp directory with the built `scan.exe` on
PATH, so every fixture (rule pack included) is created inside the same shell
expression. `[N]` marks a non-zero exit code.

## Detects eval and exits 1 (gate hit)

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 1 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
a.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
gate: 1 finding >= high (--fail-on high) -> exit 1
[1]
```

## Clean file exits 0

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'console.log(1);\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 0 raw hits
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
warnings: 0
```

## String-literal argument is not reported (predicate works)

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval("console.log(1)");\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 0 raw hits
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
warnings: 0
```

## JSON report goes to --out and keeps the P0 fingerprint

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format json --out out > /dev/null; cat out/findings.json)
{"version":"0.4.15","stats":{"files_scanned":1,"files_skipped":0,"bytes_scanned":17,"raw_hits":1},"warnings":[],"skipped_files":[],"findings":[{"rule_id":"JS001","severity":"high","confidence":"high","cwe":[95],"owasp":["A03:2021"],"primary":{"path":"a.js","line":1,"column":1,"byte_offset":0},"message":"Dynamic code execution via eval()","snippet":"eval","fingerprint":"cad6a9d402bd4d6c926a60f7d06d046c4fdf4b613dab5be32c2189e45cd3da31"}]}
```

## HTML report is written to --out with escaped finding text

```mooncram
$ rm -rf out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"Dynamic code execution","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format html --out out --fail-on never > /dev/null; grep -o '<th>Rule</th>' out/findings.html; grep -o 'Dynamic code execution' out/findings.html; rm -rf out)
<th>Rule</th>
Dynamic code execution
```

## `--baseline` reports only new findings and marks SARIF results

```mooncram
$ rm -rf base out src && mkdir -p src && printf '%s' '[{"id":"CFG001","language":"json","severity":"high","cwe":[798],"owasp":["A02:2021"],"query":"(pair key: (string) @key value: (string) @val) @pair","predicates":[{"kind":"contains","capture":"key","value":"password"}],"message":"Plaintext password in configuration","enabled":true}]' > rules.json && printf '{"password":"one"}\n' > src/a.json && (scan.exe src --rules rules.json --format json --out base > /dev/null; printf '{"password":"one","db_password":"two"}\n' > src/a.json; scan.exe src --rules rules.json --format console,sarif --out out --baseline base/findings.json --fail-on never; grep -o '"baselineState":"new"' out/findings.sarif; rm -rf base out src)
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 2 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
a.json:1:19 CFG001 [high] Plaintext password in configuration
warnings: 0
report: out/findings.sarif
"baselineState":"new"
```

## Syntax error is reported as a warning and the scan continues

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[],"owasp":[],"query":"(class_declaration name: (identifier) @x)","predicates":[],"message":"class found","enabled":true}]' > rules.json && printf 'function f( {\n' > src/a.js && scan.exe src --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 0 raw hits
findings: 0 (critical 0, high 0, medium 0, low 0, info 0)
warnings: 1
a.js:1:1 syntax error
```

## SARIF report keeps rule id, level and fingerprint

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format sarif --out out > /dev/null; grep -o '"ruleId":"JS001"' out/findings.sarif; grep -o '"level":"error"' out/findings.sarif; grep -o '"startLine":1' out/findings.sarif)
"ruleId":"JS001"
"level":"error"
"startLine":1
```

## `--taint report` annotates confidence without dropping findings

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf '%s' '{"version":"1.0.0","languages":[{"language":"javascript","sources":[{"name":"q","node_kind":"member_expression","text_contains":"req.query"}],"sanitizers":[{"name":"esc","callee_contains":"escapeHtml"}],"sinks":[{"rule_id":"JS001","capture":"arg"}]}]}' > taint.json && printf 'function f(req) { eval(req.query.x); }\n' > src/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > src/b.js && (scan.exe src --rules rules.json --taint report --format json --out out --fail-on never > /dev/null; grep -o '"confidence":"[a-z]*"' out/findings.json)
"confidence":"high"
"confidence":"low"
```

## `--taint strict` drops only the refuted finding

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf '%s' '{"version":"1.0.0","languages":[{"language":"javascript","sources":[{"name":"q","node_kind":"member_expression","text_contains":"req.query"}],"sanitizers":[{"name":"esc","callee_contains":"escapeHtml"}],"sinks":[{"rule_id":"JS001","capture":"arg"}]}]}' > taint.json && printf 'function f(req) { eval(req.query.x); }\n' > src/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > src/b.js && scan.exe src --rules rules.json --taint strict --format console --fail-on never
LunaShield 0.4.15
files: 2 scanned, 0 skipped, 2 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
a.js:1:19 JS001 [high] eval
warnings: 0
```

## `--taint off` keeps the pre-taint output byte for byte

```mooncram
$ mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf '%s' '{"version":"1.0.0","languages":[{"language":"javascript","sources":[{"name":"q","node_kind":"member_expression","text_contains":"req.query"}],"sanitizers":[{"name":"esc","callee_contains":"escapeHtml"}],"sinks":[{"rule_id":"JS001","capture":"arg"}]}]}' > taint.json && printf 'function f(req) { eval(req.query.x); }\n' > src/a.js && printf 'function f(req) { eval(escapeHtml(req.query.x)); }\n' > src/b.js && scan.exe src --rules rules.json --taint off --format console --fail-on never
LunaShield 0.4.15
files: 2 scanned, 0 skipped, 2 raw hits
findings: 2 (critical 0, high 2, medium 0, low 0, info 0)
a.js:1:19 JS001 [high] eval
b.js:1:19 JS001 [high] eval
warnings: 0
```

## MoonBit `.mbt` file is scanned with the vendored grammar

```mooncram
$ mkdir -p mbt && printf '%s' '[{"id":"MB001","language":"moonbit","severity":"high","cwe":[78],"owasp":["A03:2021"],"query":"(apply_expression (qualified_identifier (package_identifier) @pkg (dot_lowercase_identifier) @fn) (arguments . (argument) @arg)) @call","predicates":[{"kind":"text_equals","capture":"pkg","value":"@process"},{"kind":"text_equals","capture":"fn","value":".run"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Command injection: process.run with untrusted command","enabled":true}]' > rules.json && printf 'fn main {\n  @process.run(cmd, args)\n}\n' > mbt/a.mbt && scan.exe mbt --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 1 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
a.mbt:2:3 MB001 [high] Command injection: process.run with untrusted command
warnings: 0
gate: 1 finding >= high (--fail-on high) -> exit 1
[1]
```

## Invalid `--taint` mode is an argument error

```mooncram
$ scan.exe . --taint bogus
error: unknown taint mode 'bogus', expected off|report|strict -> exit 2
[2]
```

## Markdown report is a file with Mermaid diagrams

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out > /dev/null; grep -o '# LunaShield security report — src' out/findings.md; grep -c 'flowchart LR' out/findings.md; grep -o '| `JS001` | high | high |' out/findings.md)
# LunaShield security report — src
2
| `JS001` | high | high |
```

## The Markdown report is a FILE even without `--out`

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --fail-on never; ls findings.md)
report: ./findings.md
findings.md
```

## The Markdown report names the tree RELATIVE to the working directory

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe "$(cd . && pwd -W 2>/dev/null || pwd)/src" --rules rules.json --format markdown --out out > /dev/null; grep -o '| Source root | .* |' out/findings.md)
| Source root | `./src` |
```

## The report states the version and the pinning strategy

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out > /dev/null; grep -o '| Resolved version | .* |' out/findings.md; grep -o '| Pinning strategy | .* |' out/findings.md)
| Resolved version | (none) |
| Pinning strategy | a local path; no version to pin |
```

## The method summary is a table and the reproduction block is text

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out > /dev/null; grep -o '| Capability | Engine | Precision statement |' out/findings.md; grep -c '^.\{3\}text$' out/findings.md; grep -o 'scan src --rules rules.json --format markdown --out <dir>' out/findings.md)
| Capability | Engine | Precision statement |
1
scan src --rules rules.json --format markdown --out <dir>
```

## The optional `analyze` verb scans the same target

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe analyze src --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 1 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
a.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
gate: 1 finding >= high (--fail-on high) -> exit 1
[1]
```

## `--dir` is the other spelling of the target slot

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe --dir src --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 0 skipped, 1 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
a.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
gate: 1 finding >= high (--fail-on high) -> exit 1
[1]
```

## A target and `--dir` cannot be combined

```mooncram
$ rm -rf src out && mkdir -p src && printf 'eval(userInput);\n' > src/a.js && scan.exe src --dir src --format console
error: a target and --dir cannot be combined -> exit 2
[2]
```

## `--exclude` skips a directory, exactly like `--ignore`

```mooncram
$ rm -rf src out && mkdir -p src/skipped && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":["A03:2021"],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Dynamic code execution via eval()","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && printf 'eval(userInput);\n' > src/skipped/b.js && scan.exe src --exclude skipped --rules rules.json --format console
LunaShield 0.4.15
files: 1 scanned, 1 skipped, 1 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
a.js:1:1 JS001 [high] Dynamic code execution via eval()
warnings: 0
gate: 1 finding >= high (--fail-on high) -> exit 1
[1]
```

## `--max-bytes` raises the per-file size limit, so a big file is not lost

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --max-bytes 10 --format json --out out --fail-on never > /dev/null; grep -o '"skipped_files":\[[^]]*\]' out/findings.json)
"skipped_files":["a.js (too-large)"]
```

```mooncram
$ (scan.exe src --rules rules.json --format json --out out --fail-on never > /dev/null; grep -o '"skipped_files":\[[^]]*\]' out/findings.json)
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
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && printf 'name = "x"\n' > src/moon.mod && (scan.exe src --rules rules.json --format markdown --out out --fail-on never > /dev/null; grep -o '| mod | 1 | `moon.mod` |' out/findings.md)
| mod | 1 | `moon.mod` |
```

## `--out` prints the path of every report file it wrote

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && scan.exe src --rules rules.json --format json,markdown --out out --fail-on never
report: out/findings.json
report: out/findings.md
```

## A file with two MB002 reads reports both, with the call as the snippet

```mooncram
$ rm -rf mbt out && mkdir -p mbt && printf 'fn f(a : String, b : String) {\n  let x = @fs.read_file(a)\n  let y = @fs.read_text(b)\n}\n' > mbt/two.mbt && (scan.exe mbt --format json --out out --fail-on never > /dev/null; grep -o '"snippet":"[^"]*"' out/findings.json)
"snippet":"@fs.read_file(a)"
"snippet":"@fs.read_text(b)"
```

## MoonBit literate `.mbt.md` files are scanned, live fences only

```mooncram
$ rm -rf lit && mkdir -p lit && printf '%s' '[{"id":"MB001","language":"moonbit","severity":"high","cwe":[78],"owasp":["A03:2021"],"query":"(apply_expression (qualified_identifier (package_identifier) @pkg (dot_lowercase_identifier) @fn) (arguments . (argument) @arg)) @call","predicates":[{"kind":"text_equals","capture":"pkg","value":"@process"},{"kind":"text_equals","capture":"fn","value":".run"},{"kind":"not_has_prefix","capture":"arg","value":"\""}],"message":"Command injection: process.run with untrusted command","enabled":true}]' > rules.json && printf '# Doc\n\n```mbt check\nfn main {\n  @process.run(cmd, args)\n}\n```\n\n```mbt\nfn hidden {\n  @process.run(other, args)\n}\n```\n' > lit/doc.mbt.md && printf '# notes\n' > lit/notes.md && scan.exe lit --rules rules.json --format console --fail-on never
LunaShield 0.4.15
files: 1 scanned, 1 skipped, 1 raw hits
findings: 1 (critical 0, high 1, medium 0, low 0, info 0)
doc.mbt.md:5:3 MB001 [high] Command injection: process.run with untrusted command
warnings: 0
```

## The Markdown report says whether the Confidence column is a taint verdict

```mooncram
$ rm -rf src out && mkdir -p src && printf '%s' '[{"id":"JS001","language":"javascript","severity":"high","cwe":[95],"owasp":[],"query":"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call","predicates":[{"kind":"text_equals","capture":"callee","value":"eval"}],"message":"eval","enabled":true}]' > rules.json && printf 'eval(userInput);\n' > src/a.js && (scan.exe src --rules rules.json --format markdown --out out --fail-on never > /dev/null; grep -o 'Taint analysis did not run' out/findings.md; scan.exe src --rules rules.json --taint report --format markdown --out out --fail-on never > /dev/null; grep -o 'Confidence is the taint verdict' out/findings.md)
Taint analysis did not run
Confidence is the taint verdict
```
