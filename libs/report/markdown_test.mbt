///|
fn ctx() -> @report.ReportContext {
  {
    ..@report.empty_context(),
    target: "riantr/moonbit_markdown@0.1.4",
    source_root: ".repos/riantr/moonbit_markdown/0.1.4",
    resolved_version: "0.1.4",
    pinning: @report.Explicit,
    rule_pack: "embedded in the artifact",
    taint_mode: "off",
    rule_languages: { "JS001": "javascript", "MB001": "moonbit" },
    rule_count: 86,
    rules_sha256: "abc123",
    scanned_by_language: [("javascript", 1), ("moonbit", 2)],
    reproduce: "moonx riantr/LunaShield@0.4.18 riantr/moonbit_markdown@0.1.4",
  }
}

///|
fn finding(
  id : String,
  severity : @core.Severity,
  path : String,
  line : Int32,
) -> @core.Finding {
  {
    rule_id: id,
    severity,
    confidence: @core.High,
    cwe: [95],
    owasp: ["A03:2021"],
    primary: { path, line, column: 1, byte_offset: 0, },
    related: [],
    message: "Dynamic code execution via eval()",
    snippet: "eval",
    fingerprint: "f",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
}

///|
fn result_with(
  findings : Array[@core.Finding],
  skipped : Array[String],
  scanned : Int32,
) -> @core.ScanResult {
  {
    findings,
    warnings: [],
    skipped_files: skipped,
    stats: {
      files_scanned: scanned,
      files_skipped: skipped.length().to_int(),
      bytes_scanned: 100,
      raw_hits: findings.length().to_int(),
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
}

///|
fn count_of(haystack : String, needle : String) -> Int32 {
  let mut n = 0
  let mut rest = haystack
  while true {
    match rest.find(needle) {
      None => break
      Some(i) => {
        n += 1
        rest = rest[i + needle.length():].to_owned()
      }
    }
  }
  n
}

///|
test "markdown: the report is a titled document with numbered sections" {
  let text = @report.render_markdown(
    result_with([finding("JS001", @core.High, "a.js", 2)], [], 1),
    ctx(),
  )
  assert_true(
    text.has_prefix(
      "# LunaShield security report — riantr/moonbit_markdown@0.1.4\n",
    ),
  )
  assert_true(text.contains("## 1. Acquisition and version pinning\n"))
  assert_true(text.contains("## 2. Ingestion statistics\n"))
  assert_true(text.contains("## 3. The funnel\n"))
  assert_true(text.contains("## 4. Severity distribution\n"))
  assert_true(text.contains("## 5. Where the findings are\n"))
  assert_true(text.contains("## 6. Findings\n"))
  assert_true(text.contains("## 7. The rules that fired\n"))
  assert_true(text.contains("## 8. Skipped files\n"))
  assert_true(text.contains("## 9. Method summary\n"))
  assert_true(text.contains("## 10. Reproduction\n"))
}

///|
test "markdown: the acquisition table names the target, the version and the pack" {
  let text = @report.render_markdown(result_with([], [], 0), ctx())
  assert_true(
    text.contains("| Requested target | `riantr/moonbit_markdown@0.1.4` |"),
  )
  assert_true(text.contains("| Resolved version | `0.1.4` |"))
  assert_true(
    text.contains(
      "| Pinning strategy | explicit version `0.1.4`; no resolution step |",
    ),
  )
  assert_true(
    text.contains("| Source root | `./.repos/riantr/moonbit_markdown/0.1.4` |"),
  )
  assert_true(text.contains("| Rule pack | embedded in the artifact |"))
  assert_true(text.contains("| Taint mode | off |"))
  assert_true(text.contains("| Analyzer | LunaShield 0.4.18 |"))
}

///|
test "markdown: a resolved coordinate says which tree was scanned" {
  let resolved = @report.ReportContext::{
    ..ctx(),
    resolved_version: "0.1.4",
    pinning: @report.Latest,
  }
  let text = @report.render_markdown(result_with([], [], 0), resolved)
  assert_true(text.contains("| Resolved version | `0.1.4` |"))
  assert_true(
    text.contains(
      "| Pinning strategy | `@latest` resolved to `0.1.4`; that tree is what was scanned |",
    ),
  )
}

///|
test "markdown: a local tree says that there is no version to pin" {
  let tree = @report.ReportContext::{
    ..ctx(),
    source_root: "src",
    resolved_version: "",
    pinning: @report.LocalPath,
  }
  let text = @report.render_markdown(result_with([], [], 0), tree)
  assert_true(text.contains("| Resolved version | (none) |"))
  assert_true(
    text.contains("| Pinning strategy | a local path; no version to pin |"),
  )
  assert_true(text.contains("| Source root | `./src` |"))
}

///|
test "markdown: an inline scan says so instead of naming a directory" {
  let empty = @report.empty_context()
  let text = @report.render_markdown(result_with([], [], 0), empty)
  assert_true(text.contains("| Requested target | `(inline sources)` |"))
  assert_true(text.contains("(inline sources, no directory was read)"))
  assert_true(text.contains("| Resolved version | (none) |"))
  assert_true(
    text.contains("| Pinning strategy | inline sources; no version to pin |"),
  )
}

///|
test "markdown: the funnel diagram counts every stage" {
  let text = @report.render_markdown(
    result_with(
      [finding("JS001", @core.High, "a.js", 2)],
      ["x.md (unregistered-language)"],
      1,
    ),
    ctx(),
  )
  assert_true(text.contains("```mermaid\nflowchart LR\n"))
  assert_true(
    text.contains(
      "f0[\"discovered 2\"]:::stage --> f1[\"scanned 1\"]:::stage --> f2[\"raw hits 1\"]:::stage --> f3[\"findings 1\"]:::result",
    ),
  )
  assert_true(text.contains("| Files discovered | 2 |"))
  assert_true(text.contains("| Files scanned | 1 |"))
  assert_true(text.contains("| Findings after scoring | 1 |"))
}

///|
test "markdown: the severity pie carries only the severities that occur" {
  let text = @report.render_markdown(
    result_with(
      [
        finding("JS001", @core.High, "a.js", 2),
        finding("MB001", @core.Low, "b.mbt", 3),
      ],
      [],
      2,
    ),
    ctx(),
  )
  assert_true(text.contains("pie title Findings by severity\n"))
  assert_true(text.contains("  \"high\" : 1\n"))
  assert_true(text.contains("  \"low\" : 1\n"))
  assert_true(text.contains("  \"medium\" : 0\n") == false)
  assert_true(text.contains("| critical | 0 |"))
  assert_true(text.contains("| high | 1 |"))
  assert_true(text.contains("| info | 0 |"))
}

///|
test "markdown: a clean scan says so and draws no severity pie" {
  let text = @report.render_markdown(result_with([], [], 3), ctx())
  assert_true(text.contains("_No findings._"))
  assert_true(text.contains("_No rule fired._"))
  assert_true(!text.contains("pie title"))
  assert_true(!text.contains("```mermaid\nflowchart LR\n  classDef rule"))
}

///|
test "markdown: the findings diagram links each rule to its finding" {
  let text = @report.render_markdown(
    result_with(
      [finding("MB001", @core.High, "src/mdcli/io_native.mbt", 134)],
      [],
      1,
    ),
    ctx(),
  )
  assert_true(text.contains("r0[\"MB001\"]:::rule"))
  assert_true(
    text.contains("r0 --> n0[\"src/mdcli/io_native.mbt:134:1\"]:::high"),
  )
}

///|
test "markdown: the diagram is capped and says so" {
  let findings : Array[@core.Finding] = []
  for i in 0..<20 {
    findings.push(
      finding("JS001", @core.High, "a" + i.to_string() + ".js", i.to_int()),
    )
  }
  let text = @report.render_markdown(result_with(findings, [], 20), ctx())
  assert_true(count_of(text, ":::rule") == 1)
  assert_true(count_of(text, "]:::high") == 12)
  assert_true(text.contains("_The diagram shows the first 12 findings;"))
}

///|
test "markdown: the findings table carries the rule, the CWE and the place" {
  let text = @report.render_markdown(
    result_with([finding("JS001", @core.High, "a.js", 2)], [], 1),
    ctx(),
  )
  assert_true(
    text.contains(
      "| `JS001` | high | high | not-applicable | 95 | A03:2021 | `a.js:2:1` |",
    ),
  )
  assert_true(text.contains("Dynamic code execution via eval()"))
  assert_true(text.contains("`eval`"))
}

///|
test "markdown: the rules table names the language the pack gave the rule" {
  let text = @report.render_markdown(
    result_with(
      [
        finding("JS001", @core.High, "a.js", 2),
        finding("MB001", @core.High, "b.mbt", 3),
      ],
      [],
      2,
    ),
    ctx(),
  )
  assert_true(text.contains("| `JS001` | javascript | high |"))
  assert_true(text.contains("| `MB001` | moonbit | high |"))
}

///|
test "markdown: a rule the context does not know says so" {
  let text = @report.render_markdown(
    result_with([finding("ZZ999", @core.High, "a.js", 2)], [], 1),
    ctx(),
  )
  assert_true(text.contains("| `ZZ999` | (unknown) | high |"))
}

///|
test "markdown: a rule that fired twice is counted twice" {
  let text = @report.render_markdown(
    result_with(
      [
        finding("JS001", @core.High, "a.js", 2),
        finding("JS001", @core.High, "b.js", 9),
      ],
      [],
      2,
    ),
    ctx(),
  )
  assert_true(
    text.contains("| `JS001` | javascript | high | 95 | A03:2021 | 2 |"),
  )
}

///|
test "markdown: skipped files are grouped by reason with examples" {
  let text = @report.render_markdown(
    result_with(
      [],
      [
        "LICENSE (unregistered-language)", "moon.mod (unregistered-language)", "x.bin (binary)",
      ],
      0,
    ),
    ctx(),
  )
  assert_true(
    text.contains("| unregistered-language | 2 | `LICENSE`, `moon.mod` |"),
  )
  assert_true(text.contains("| binary | 1 | `x.bin` |"))
}

///|
test "markdown: nothing skipped says so" {
  let text = @report.render_markdown(result_with([], [], 1), ctx())
  assert_true(text.contains("_Nothing was skipped._"))
}

///|
test "markdown: the unregistered-language files are counted by extension" {
  // The reason table says HOW MANY; this one says WHAT. A tree's own
  // metadata and a source file in a language the scanner does not know are
  // not the same kind of skip, and one number cannot tell them apart.
  let text = @report.render_markdown(
    result_with(
      [],
      [
        "LICENSE (unregistered-language)", "moon.mod (unregistered-language)", "a/moon.pkg (unregistered-language)",
        "b/moon.pkg (unregistered-language)", "AGENTS.md (unregistered-language)",
        "x.bin (binary)",
      ],
      0,
    ),
    ctx(),
  )
  assert_true(text.contains("### 8.1 What the unregistered-language files are"))
  // the largest group first, and the extension is the part after the LAST dot
  assert_true(text.contains("| pkg | 2 | `a/moon.pkg`, `b/moon.pkg` |"))
  // a file with no dot in its name has no extension
  assert_true(text.contains("| (none) | 1 | `LICENSE` |"))
  assert_true(text.contains("| md | 1 | `AGENTS.md` |"))
  assert_true(text.contains("| mod | 1 | `moon.mod` |"))
  // the other reasons are not broken down: only `unregistered-language` is
  assert_false(text.contains("| bin |"))
}

///|
test "markdown: a tree with nothing unregistered has no 8.1" {
  let text = @report.render_markdown(
    result_with([], ["x.bin (binary)"], 0),
    ctx(),
  )
  assert_false(text.contains("### 8.1"))
}

///|
test "markdown: hostile text cannot break a table row or become live HTML" {
  let evil : @core.Finding = {
    rule_id: "JS001",
    severity: @core.High,
    confidence: @core.High,
    cwe: [],
    owasp: [],
    primary: { path: "a|b.js", line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "<script>alert(1)</script> & \"q\"",
    snippet: "a|b",
    fingerprint: "f",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
  let text = @report.render_markdown(result_with([evil], [], 1), ctx())
  assert_true(text.contains("a\\|b.js"))
  assert_true(text.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp;"))
  assert_true(!text.contains("<script>"))
}

///|
test "markdown: a hostile path cannot break the Mermaid label" {
  let evil : @core.Finding = {
    rule_id: "JS001",
    severity: @core.High,
    confidence: @core.High,
    cwe: [],
    owasp: [],
    primary: { path: "a\"b<c>#d.js", line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "m",
    snippet: "s",
    fingerprint: "f",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
  let text = @report.render_markdown(result_with([evil], [], 1), ctx())
  assert_true(text.contains("a#quot;b#lt;c#gt;#35;d.js:1:1"))
}

///|
test "markdown: a finding without a CWE or an OWASP category shows a dash" {
  let bare : @core.Finding = {
    rule_id: "JS001",
    severity: @core.Info,
    confidence: @core.Low,
    cwe: [],
    owasp: [],
    primary: { path: "a.js", line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "m",
    snippet: "s",
    fingerprint: "f",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
  let text = @report.render_markdown(result_with([bare], [], 1), ctx())
  assert_true(
    text.contains("| `JS001` | info | low | not-applicable | - | - |"),
  )
}

///|
test "markdown: the reproduction command is the one that was run" {
  let text = @report.render_markdown(result_with([], [], 0), ctx())
  assert_true(
    text.contains(
      "```text\nmoonx riantr/LunaShield@0.4.18 riantr/moonbit_markdown@0.1.4\n```",
    ),
  )
}

///|
test "markdown: the method summary is a table of capability, engine and limit" {
  let text = @report.render_markdown(result_with([], [], 0), ctx())
  assert_true(text.contains("| Capability | Engine | Precision statement |"))
  assert_true(
    text.contains(
      "| Parsing | tree-sitter grammars, one per registered language |",
    ),
  )
  assert_true(
    text.contains(
      "| Rule matching | data-driven tree-sitter queries plus host-side predicates, and for seven rules a native #match? inside the query |",
    ),
  )
  assert_true(text.contains("| C rules (MCIL) |"))
  // The C row says where the IR pass stops: the in-file macros are expanded
  // by libs/c-preproc, but an included header's macros are NOT.
  assert_true(
    text.contains(
      "an unknown type name is an opaque type and a #define that continues onto the next line is skipped with it",
    ),
  )
  assert_true(text.contains("a macro from an INCLUDED header is NOT expanded"))
  assert_true(text.contains("| Taint |"))
  assert_true(text.contains("| Scoring and suppression |"))
  assert_true(
    text.contains(
      "| Fingerprints | SHA-256 over the rule id and the normalized snippet |",
    ),
  )
  // Every row has to state where its claim stops: a method that does not say
  // what it cannot prove is a method whose silence is worth nothing.
  assert_true(text.contains("never counted as clean"))
  assert_true(text.contains("a pattern is not a proof"))
  // The old prose is gone, and its caveat survives as a sentence.
  assert_true(!text.contains("Every source file whose extension is registered"))
  assert_true(
    text.contains(
      "It does not execute the code, and a file without a finding is not a proof that the file is safe.",
    ),
  )
}

///|
test "markdown: two renders of the same run are byte identical" {
  let result = result_with([finding("JS001", @core.High, "a.js", 2)], [], 1)
  assert_eq(
    @report.render_markdown(result, ctx()),
    @report.render_markdown(result, ctx()),
  )
}

///|
test "markdown: the report carries no timestamp" {
  let text = @report.render_markdown(
    result_with([finding("JS001", @core.High, "a.js", 2)], [], 1),
    ctx(),
  )
  assert_true(!text.contains("duration"))
  assert_true(!text.contains("elapsed"))
}

///|
test "markdown: the reporter is registered and writes a versioned findings.md" {
  match @report.reporter_for("markdown") {
    None => abort("markdown reporter not registered")
    Some(rep) => {
      assert_eq(rep.name(), "markdown")
      assert_eq(
        rep.file_name(),
        Some(@report.versioned_file_name("findings.md")),
      )
      assert_true(
        rep
        .render(result_with([], [], 0), ctx())
        .has_prefix("# LunaShield security report"),
      )
    }
  }
  assert_true(@report.supported_formats().contains("markdown"))
}

///|
test "context: an empty context knows nothing and says so" {
  let empty = @report.empty_context()
  assert_eq(empty.target, "(inline sources)")
  assert_eq(empty.source_root, "")
  assert_eq(empty.resolved_version, "")
  assert_eq(empty.pinning, @report.Inline)
  assert_eq(empty.rule_pack, "embedded in the artifact")
  assert_eq(empty.taint_mode, "off")
  assert_eq(@report.language_of(empty, "JS001"), "(unknown)")
}

///|
test "markdown: the confidence note states whether taint analysis ran" {
  let result = result_with([finding("JS001", @core.High, "a.js", 2)], [], 1)
  let off = @report.render_markdown(result, ctx())
  assert_true(off.contains("Taint analysis did not run"))
  assert_true(off.contains("`Taint mode: off`"))
  let report = @report.render_markdown(result, {
    ..ctx(),
    taint_mode: "report",
  })
  assert_true(report.contains("Confidence is the taint verdict"))
  assert_true(!report.contains("Taint analysis did not run"))
  assert_true(report.contains("`--taint report` lowers confidence only"))
  assert_true(
    report.contains("Function parameters are treated as taint sources"),
  )
}

///|
test "markdown: analyzer and target are separate tables" {
  let text = @report.render_markdown(result_with([], [], 0), {
    ..ctx(),
    invocation: "scan src --format markdown --out out",
  })
  assert_true(text.contains("### 1.1 Analyzer and invocation\n"))
  assert_true(text.contains("### 1.2 Target\n"))
  assert_true(
    text.contains("| Invocation | `scan src --format markdown --out out` |"),
  )
  assert_true(text.contains("| Analyzer | LunaShield 0.4.18 |"))
  assert_true(text.contains("### 1.2 Target\n\n| Item | Value |"))
  let bare = @report.render_markdown(
    result_with([], [], 0),
    @report.empty_context(),
  )
  assert_true(bare.contains("| Invocation | (not recorded) |"))
}

///|
test "markdown: an unresolved finding shows the word in the verdict column" {
  let unresolved : @core.Finding = {
    ..finding("MB012", @core.High, "w.mbt", 2),
    confidence: @core.Medium,
    taint_verdict: @core.Unresolved,
    taint_reason: "unresolved-input",
  }
  let text = @report.render_markdown(result_with([unresolved], [], 1), {
    ..ctx(),
    taint_mode: "strict",
  })
  assert_true(
    text.contains(
      "| `MB012` | high | medium | unresolved | 95 | A03:2021 | `w.mbt:2:1` |",
    ),
  )
  assert_true(text.contains("The Verdict column spells the same verdict"))
}

///|
test "markdown: skipped test paths point at --include-tests" {
  let text = @report.render_markdown(
    result_with([], ["tests/a_test.js (test-file)"], 1),
    ctx(),
  )
  assert_true(
    text.contains(
      "_Test paths were skipped as `test-file`; pass `--include-tests` to scan them._",
    ),
  )
}

///|
test "markdown: the reproduction note explains the default output location" {
  let text = @report.render_markdown(result_with([], [], 0), ctx())
  assert_true(
    text.contains(
      "Without `--out`, the Markdown report is written to the current directory when that directory is outside the scanned tree",
    ),
  )
}
