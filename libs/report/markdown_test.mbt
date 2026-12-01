///|
fn ctx() -> @report.ReportContext {
  {
    target: "riantr/moonbit_markdown@0.1.4",
    source_root: ".repos/riantr/moonbit_markdown/0.1.4",
    rule_pack: "embedded in the artifact",
    taint_mode: "off",
    rule_languages: { "JS001": "javascript", "MB001": "moonbit" },
    reproduce: "moonx riantr/LunaShield@latest riantr/moonbit_markdown@0.1.4",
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
      "# LunaShield security report - riantr/moonbit_markdown@0.1.4\n",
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
test "markdown: the acquisition table names the target, the root and the pack" {
  let text = @report.render_markdown(result_with([], [], 0), ctx())
  assert_true(
    text.contains("| Requested target | `riantr/moonbit_markdown@0.1.4` |"),
  )
  assert_true(
    text.contains("| Source root | `.repos/riantr/moonbit_markdown/0.1.4` |"),
  )
  assert_true(text.contains("| Rule pack | embedded in the artifact |"))
  assert_true(text.contains("| Taint mode | off |"))
  assert_true(text.contains("| Analyzer | LunaShield 0.2.0 |"))
}

///|
test "markdown: an inline scan says so instead of naming a directory" {
  let empty = @report.empty_context()
  let text = @report.render_markdown(result_with([], [], 0), empty)
  assert_true(text.contains("| Requested target | `(inline sources)` |"))
  assert_true(text.contains("(inline sources, no directory was read)"))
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
    text.contains("| `JS001` | high | high | 95 | A03:2021 | `a.js:2:1` |"),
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
  }
  let text = @report.render_markdown(result_with([bare], [], 1), ctx())
  assert_true(text.contains("| `JS001` | info | low | - | - |"))
}

///|
test "markdown: the reproduction command is the one that was run" {
  let text = @report.render_markdown(result_with([], [], 0), ctx())
  assert_true(
    text.contains(
      "```sh\nmoonx riantr/LunaShield@latest riantr/moonbit_markdown@0.1.4\n```",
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
test "markdown: the reporter is registered and writes findings.md" {
  match @report.reporter_for("markdown") {
    None => abort("markdown reporter not registered")
    Some(rep) => {
      assert_eq(rep.name(), "markdown")
      assert_eq(rep.file_name(), Some("findings.md"))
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
  assert_eq(empty.rule_pack, "embedded in the artifact")
  assert_eq(empty.taint_mode, "off")
  assert_eq(@report.language_of(empty, "JS001"), "(unknown)")
}
