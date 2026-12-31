///|
fn sample_result() -> @core.ScanResult {
  let finding : @core.Finding = {
    rule_id: "JS001",
    severity: @core.High,
    confidence: @core.High,
    cwe: [95],
    owasp: ["A03:2021"],
    primary: { path: "a.js", line: 2, column: 1, byte_offset: 13, },
    related: [],
    message: "Dynamic code execution via eval()",
    snippet: "eval",
    fingerprint: "cad6a9d402bd4d6c926a60f7d06d046c4fdf4b613dab5be32c2189e45cd3da31",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
  let warning : @core.ParseWarning = {
    path: "b.js",
    line: 3,
    column: 5,
    message: "syntax error",
  }
  {
    findings: [finding],
    warnings: [warning],
    skipped_files: ["c.bin (binary)"],
    stats: {
      files_scanned: 2,
      files_skipped: 1,
      bytes_scanned: 42,
      raw_hits: 3,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
}

///|
test "console: summary and finding lines are stable" {
  let text = @report.render_console(sample_result())
  assert_true(text.has_prefix("LunaShield 0.4.18\n"))
  assert_true(
    text.contains("files: 2 scanned, 1 skipped, 3 raw hits, 42 bytes\n"),
  )
  // With a real run context the enabled-rule count is part of the headline;
  // a bare render_console (empty context) has no rule count to state.
  let with_ctx = @report.render_console_with(sample_result(), {
    ..@report.empty_context(),
    rule_count: 7,
  })
  assert_true(with_ctx.contains("rules: 7 enabled\n"))
  assert_true(!text.contains("rules:"))
  assert_true(
    text.contains("findings: 1 (critical 0, high 1, medium 0, low 0, info 0)\n"),
  )
  assert_true(
    text.contains("a.js:2:1 JS001 [high] Dynamic code execution via eval()\n"),
  )
  assert_true(text.contains("warnings: 1\n"))
  assert_true(text.has_suffix("b.js:3:5 syntax error"))
}

///|
test "json: fixed key order, lowercase severity, no timestamps" {
  let text = @report.render_json(sample_result())
  assert_true(
    text.has_prefix(
      "{\"version\":\"0.4.18\",\"taint_mode\":\"off\",\"rules_sha256\":\"\",\"rules_count\":0,\"target_version\":\"\",\"gate\":{",
    ),
  )
  assert_true(
    text.contains(
      "\"parse_warnings\":1,\"files_fully_parsed\":1,\"files_with_parse_errors\":1},\"warnings\"",
    ),
  )
  assert_true(text.contains("\"severity\":\"high\""))
  assert_true(text.contains("\"confidence\":\"high\""))
  assert_true(
    text.contains(
      "\"fingerprint\":\"cad6a9d402bd4d6c926a60f7d06d046c4fdf4b613dab5be32c2189e45cd3da31\"",
    ),
  )
  // The default JSON stores skipped COUNTS, not the full list.
  assert_true(
    text.contains("\"skipped_by_reason\":[{\"reason\":\"binary\",\"count\":1}]"),
  )
  assert_true(!text.contains("\"skipped_files\""))
  assert_true(!text.contains("time"))
}

///|
test "json: renders identically for equal inputs" {
  assert_eq(
    @report.render_json(sample_result()),
    @report.render_json(sample_result()),
  )
}

///|
test "junit: one testcase per finding with escaped attributes" {
  let text = @report.render_junit(sample_result())
  assert_true(text.has_prefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"))
  assert_true(
    text.contains("<testsuite name=\"sast\" tests=\"1\" failures=\"1\""),
  )
  assert_true(text.contains("<testcase classname=\"JS001\" name=\"a.js:2:1\">"))
  assert_true(
    text.contains("<failure message=\"Dynamic code execution via eval()\">"),
  )
  assert_true(text.contains("        eval"))
}

///|
test "junit: xml special characters are escaped" {
  let evil : @core.Finding = {
    rule_id: "JS<00>1",
    severity: @core.Low,
    confidence: @core.High,
    cwe: [],
    owasp: [],
    primary: { path: "a&b.js", line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "x < y && z > w \"q\" 'r'",
    snippet: "<script>",
    fingerprint: "f",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
  let result : @core.ScanResult = {
    findings: [evil],
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 1,
      files_skipped: 0,
      bytes_scanned: 1,
      raw_hits: 1,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let text = @report.render_junit(result)
  assert_true(text.contains("classname=\"JS&lt;00&gt;1\""))
  assert_true(text.contains("name=\"a&amp;b.js:1:1\""))
  assert_true(
    text.contains("x &lt; y &amp;&amp; z &gt; w &quot;q&quot; &apos;r&apos;"),
  )
  assert_true(text.contains("&lt;script&gt;"))
}

///|
test "render: medium confidence is spelled out in the JSON DTO" {
  let f : @core.Finding = {
    rule_id: "JS001",
    severity: @core.High,
    confidence: @core.Medium,
    cwe: [95],
    owasp: ["A03:2021"],
    primary: { path: "a.js", line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "m",
    snippet: "eval",
    fingerprint: "f",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
  let result : @core.ScanResult = {
    findings: [f],
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 1,
      files_skipped: 0,
      bytes_scanned: 1,
      raw_hits: 1,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  assert_true(@report.render_json(result).contains("\"confidence\":\"medium\""))
}

///|
test "console: skipped reasons and unregistered extensions are grouped and sorted" {
  let result : @core.ScanResult = {
    findings: [],
    warnings: [],
    skipped_files: [
      "z.ps1 (unregistered-language)", "moon.pkg (unregistered-language)", "a.ps1 (unregistered-language)",
      "README.mbt.md (unregistered-language)", "x.js (unregistered-language)", "lib/noext (unregistered-language)",
      ".gitignore (unregistered-language)", "UP.JS (unregistered-language)", "bin.dat (binary)",
      "big.c (too-large)", "big2.c (too-large)", "odd entry", "broken (", "weird)",
      "dir/a.js (ignored)",
    ],
    stats: {
      files_scanned: 0,
      files_skipped: 15,
      bytes_scanned: 0,
      raw_hits: 0,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let text = @report.render_console(result)
  // Largest group first, ties by lexical name; malformed entries land in (unknown).
  assert_true(
    text.contains(
      "skipped_by_reason: unregistered-language 8, (unknown) 3, too-large 2, binary 1, ignored 1\n",
    ),
  )
  // Extensions only count unregistered-language entries; the dotfile and the
  // extensionless file both become (none); case is lowered.
  assert_true(
    text.contains(
      "unregistered_by_extension: (none) 2, js 2, ps1 2, md 1, pkg 1 (pass --list-skipped to list them)\n",
    ),
  )
  // Default console does NOT list the skipped paths.
  assert_true(!text.contains("skipped: "))
  assert_true(!text.contains("refuted_pruned:"))
  assert_true(!text.contains("baseline_suppressed:"))
}

///|
test "console: --list-skipped lists every skipped entry" {
  let result : @core.ScanResult = {
    findings: [],
    warnings: [],
    skipped_files: ["a.bin (binary)", "b.ps1 (unregistered-language)"],
    stats: {
      files_scanned: 0,
      files_skipped: 2,
      bytes_scanned: 0,
      raw_hits: 0,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let ctx : @report.ReportContext = {
    ..@report.empty_context(),
    list_skipped: true,
  }
  let text = @report.render_console_with(result, ctx)
  assert_true(
    text.contains(
      "skipped: a.bin (binary)\nskipped: b.ps1 (unregistered-language)",
    ),
  )
  let plain = @report.render_console(result)
  assert_true(!plain.contains("skipped: a.bin"))
}

///|
test "json: --list-skipped adds the skipped_files array after warnings" {
  let result : @core.ScanResult = {
    findings: [],
    warnings: [],
    skipped_files: ["a.bin (binary)"],
    stats: {
      files_scanned: 0,
      files_skipped: 1,
      bytes_scanned: 0,
      raw_hits: 0,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let with_list = @report.render_json_with(result, true)
  assert_true(
    with_list.contains(
      "\"warnings\":[],\"skipped_files\":[\"a.bin (binary)\"],\"skipped_by_reason\"",
    ),
  )
  assert_eq(
    @report.render_json_with(result, false),
    @report.render_json(result),
  )
  assert_true(!@report.render_json(result).contains("\"skipped_files\""))
  // The dedicated DTO exposes the same list as a field.
  assert_eq(@report.report_dto_with_skipped(result).skipped_files.length(), 1)
  assert_eq(@report.report_dto(result).findings.length(), 0)
}

///|
test "console: confidence buckets, pruned count, baseline suppressed and refuted note" {
  let confirmed : @core.Finding = {
    rule_id: "PY001",
    severity: @core.Critical,
    confidence: @core.High,
    cwe: [],
    owasp: [],
    primary: { path: "a.py", line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "confirmed sink",
    snippet: "exec",
    fingerprint: "f1",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.Confirmed,
    taint_reason: "confirmed",
    taint_detail: "",
  }
  let weak : @core.Finding = {
    rule_id: "PY002",
    severity: @core.Low,
    confidence: @core.Low,
    cwe: [],
    owasp: [],
    primary: { path: "b.py", line: 2, column: 1, byte_offset: 0, },
    related: [],
    message: "weak sink",
    snippet: "open",
    fingerprint: "f2",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.NoSource,
    taint_reason: "no-source",
    taint_detail: "",
  }
  let refuted_pruned : @core.RefutedFinding = {
    rule_id: "PY003",
    severity: @core.High,
    confidence: @core.Low,
    trust: "none",
    reason: "no-source",
    primary: { path: "c.py", line: 3, column: 1, byte_offset: 0, },
    message: "pruned sink",
    snippet: "open",
    fingerprint: "f3",
    detail: "no source reaches the sink",
    pruned: true,
  }
  let refuted_reported : @core.RefutedFinding = {
    rule_id: "PY004",
    severity: @core.Medium,
    confidence: @core.Low,
    trust: "operator",
    reason: "operator-trust",
    primary: { path: "d.py", line: 4, column: 1, byte_offset: 0, },
    message: "reported sink",
    snippet: "open",
    fingerprint: "f4",
    detail: "only the operator's value reaches the sink",
    pruned: false,
  }
  let result : @core.ScanResult = {
    findings: [confirmed, weak],
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 3,
      files_skipped: 0,
      bytes_scanned: 10,
      raw_hits: 4,
      duration_ms: 0,
    },
    refuted_findings: [refuted_pruned, refuted_reported],
    suppressed_findings: [],
    baseline_suppressed: 3,
  }
  let text = @report.render_console_with(result, {
    ..@report.empty_context(),
    show_refuted: true,
  })
  assert_true(
    text.contains("confidence: 1 confirmed, 1 refuted, 0 unverified\n"),
  )
  assert_true(text.contains("refuted_pruned: 1\n"))
  assert_true(text.contains("baseline_suppressed: 3\n"))
  // Non-default confidence is spelled out; high confidence is not.
  assert_true(
    text.contains(
      "b.py:2:1 PY002 [low] weak sink (confidence: low; reason: no-source)\n",
    ),
  )
  assert_true(!text.contains("confirmed sink (confidence:"))
  assert_true(
    text.contains(
      "refuted: c.py:3:1 PY003 [high] (pruned; confidence: low; trust: none; reason: no-source) no source reaches the sink",
    ),
  )
  assert_true(
    text.contains(
      "refuted: d.py:4:1 PY004 [medium] (reported; confidence: low; trust: operator; reason: operator-trust) only the operator's value reaches the sink",
    ),
  )
  assert_true(
    text.contains(
      "note: 1 finding(s) are refuted by --taint strict (confidence: low); rerun with --taint strict to see the confirmed set",
    ),
  )
  // Without --show-refuted the detail lines are absent, a compact pruned
  // summary is shown by default, and the note remains.
  let plain = @report.render_console(result)
  assert_true(!plain.contains("refuted: c.py"))
  assert_true(plain.contains("refuted_pruned: 1"))
  assert_true(
    plain.contains(
      "refuted_hit: c.py:3:1 PY003 [high] (pruned; reason: no-source)",
    ),
  )
  assert_true(plain.contains("note: 1 finding(s) are refuted"))
  // JSON stats layer the same buckets and the audit list.
  let json = @report.render_json(result)
  assert_true(json.contains("\"baseline_suppressed\":3"))
  assert_true(
    json.contains(
      "\"confirmed\":1,\"refuted\":1,\"unverified\":0,\"refuted_pruned\":1",
    ),
  )
  assert_true(json.contains("\"detail\":\"no source reaches the sink\""))
  assert_true(json.contains("\"pruned\":true"))
  assert_true(json.contains("\"taint_verdict\":\"no-source\""))
  assert_true(json.contains("\"taint_reason\":\"no-source\""))
  assert_true(json.contains("\"taint_detail\":\"\""))
}

///|
test "console: an unresolved guard names its reason and the annotation hint" {
  let result : @core.ScanResult = {
    findings: [
      {
        rule_id: "MB001",
        severity: @core.High,
        confidence: @core.Medium,
        cwe: [426],
        owasp: ["A03:2021"],
        primary: { path: "src/guard.mbt", line: 8, column: 12, byte_offset: 0, },
        related: [],
        message: "Untrusted executable path: process.run with a non-literal program",
        snippet: "call",
        fingerprint: "g1",
        baseline_state: @core.NotCompared,
        taint_verdict: @core.Unresolved,
        taint_reason: "unmodelled-guard",
        taint_detail: "unmodelled guard 'program_matches' checks 'program' before rule 'MB001'; declare it in taint.json sanitizers (callee_contains: \"program_matches\") to clear this flow",
      },
      {
        rule_id: "MB002",
        severity: @core.Medium,
        confidence: @core.Medium,
        cwe: [22],
        owasp: ["A01:2021"],
        primary: { path: "src/read.mbt", line: 2, column: 3, byte_offset: 0, },
        related: [],
        message: "Path traversal: an fs read with an untrusted path",
        snippet: "call",
        fingerprint: "g2",
        baseline_state: @core.NotCompared,
        taint_verdict: @core.Unresolved,
        taint_reason: "unresolved-input",
        taint_detail: "exported function parameter 'p' reaches 'path' for rule 'MB002'; caller may supply attacker input",
      },
    ],
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 2,
      files_skipped: 0,
      bytes_scanned: 100,
      raw_hits: 2,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let text = @report.render_console(result)
  assert_true(
    text.contains(
      "MB001 [high] Untrusted executable path: process.run with a non-literal program (confidence: medium; reason: unmodelled-guard)\n",
    ),
  )
  assert_true(
    text.contains(
      "  hint: unmodelled guard 'program_matches' checks 'program' before rule 'MB001'; declare it in taint.json sanitizers (callee_contains: \"program_matches\") to clear this flow\n",
    ),
  )
  assert_true(
    text.contains(
      "MB002 [medium] Path traversal: an fs read with an untrusted path (confidence: medium; reason: unresolved-input)\n",
    ),
  )
  // Only an unmodelled guard carries the actionable hint line.
  assert_eq(text.split("  hint: ").count(), 2)
  let json = @report.render_json(result)
  assert_true(json.contains("\"taint_reason\":\"unmodelled-guard\""))
  assert_true(
    json.contains(
      "declare it in taint.json sanitizers (callee_contains: \\\"program_matches\\\") to clear this flow",
    ),
  )
  assert_true(json.contains("\"taint_reason\":\"unresolved-input\""))
}

///|
test "console: severity and verdict buckets cover all values" {
  let mk = fn(
    rule : String,
    sev : @core.Severity,
    verdict : @core.TaintVerdict,
  ) -> @core.Finding {
    {
      rule_id: rule,
      severity: sev,
      confidence: @core.High,
      cwe: [],
      owasp: [],
      primary: { path: "a.js", line: 1, column: 1, byte_offset: 0, },
      related: [],
      message: "m",
      snippet: "s",
      fingerprint: rule,
      baseline_state: @core.NotCompared,
      taint_verdict: verdict,
      taint_reason: "",
      taint_detail: "",
    }
  }
  let result : @core.ScanResult = {
    findings: [
      mk("A", @core.Critical, @core.Confirmed),
      mk("B", @core.High, @core.Sanitized),
      mk("C", @core.Medium, @core.NotApplicable),
      mk("D", @core.Low, @core.NoSource),
      mk("E", @core.Info, @core.Confirmed),
    ],
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 1,
      files_skipped: 0,
      bytes_scanned: 1,
      raw_hits: 5,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let text = @report.render_console(result)
  assert_true(
    text.contains("findings: 5 (critical 1, high 1, medium 1, low 1, info 1)\n"),
  )
  assert_true(
    text.contains("confidence: 2 confirmed, 2 refuted, 1 unverified\n"),
  )
  let dto = @report.report_dto(result)
  assert_eq(dto.stats.critical, 1)
  assert_eq(dto.stats.high, 1)
  assert_eq(dto.stats.medium, 1)
  assert_eq(dto.stats.low, 1)
  assert_eq(dto.stats.info, 1)
  assert_eq(dto.stats.confirmed, 2)
  assert_eq(dto.stats.refuted, 2)
  assert_eq(dto.stats.unverified, 1)
  assert_eq(dto.stats.refuted_pruned, 0)
}

///|
/// A suppressed hit appears in every report surface: the console count and
/// record, the JSON `suppressed_findings` array with `stats.suppressed`, and
/// Markdown section 6.2.
test "suppressed: console, JSON and Markdown carry the audit record" {
  let suppressed : @core.SuppressedFinding = {
    rule_id: "JS001",
    severity: @core.High,
    primary: { path: "a.js", line: 2, column: 1, byte_offset: 13, },
    directive: "// sast-ignore-next-line JS001 -- approved fixture",
    reason: "approved fixture",
  }
  let result : @core.ScanResult = {
    ..sample_result(),
    suppressed_findings: [suppressed],
  }
  let console = @report.render_console(result)
  assert_true(console.contains("suppressed: 1\n"))
  assert_true(
    console.contains(
      "suppressed_hit: a.js:2:1 JS001 [high] (// sast-ignore-next-line JS001 -- approved fixture)\n",
    ),
  )
  let json = @report.render_json(result)
  assert_true(json.contains("\"suppressed\":1,\"findings\":1"))
  assert_true(
    json.contains(
      "\"suppressed_findings\":[{\"rule_id\":\"JS001\",\"severity\":\"high\",\"primary\":{\"path\":\"a.js\",\"line\":2,\"column\":1,\"byte_offset\":13},\"directive\":\"// sast-ignore-next-line JS001 -- approved fixture\",\"reason\":\"approved fixture\"}]",
    ),
  )
  let md = @report.render_markdown(result, @report.empty_context())
  assert_true(md.contains("| Suppressed by directive | 1 |"))
  assert_true(md.contains("### 6.2 Suppressed findings"))
  assert_true(md.contains("| `JS001` | high | `a.js:2:1` |"))
}

///|
/// Hits that sit in test code or fixtures are summarised separately in the
/// console and in Markdown, so a scan made with `--include-tests` cannot be
/// read as "the test helper is a production sink".
test "test paths: console and Markdown summarise test-path findings and refuted hits" {
  let prod : @core.Finding = {
    rule_id: "MB012",
    severity: @core.High,
    confidence: @core.High,
    cwe: [],
    owasp: [],
    primary: { path: "src/cli.mbt", line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "prod sink",
    snippet: "write",
    fingerprint: "f1",
    baseline_state: @core.NotCompared,
    taint_verdict: @core.Confirmed,
    taint_reason: "confirmed",
    taint_detail: "",
  }
  let in_test : @core.Finding = {
    ..prod,
    primary: { path: "src/cli_test.mbt", line: 2, column: 1, byte_offset: 0, },
    fingerprint: "f2",
  }
  let refuted_test : @core.RefutedFinding = {
    rule_id: "MB002",
    severity: @core.Medium,
    confidence: @core.Low,
    trust: "operator",
    reason: "operator-trust",
    primary: { path: "tests/helper.mbt", line: 3, column: 1, byte_offset: 0, },
    message: "test helper sink",
    snippet: "read",
    fingerprint: "f3",
    detail: "only the operator's value reaches the sink",
    pruned: true,
  }
  let refuted_prod : @core.RefutedFinding = {
    ..refuted_test,
    primary: { path: "src/cli.mbt", line: 4, column: 1, byte_offset: 0, },
    fingerprint: "f4",
  }
  let result : @core.ScanResult = {
    findings: [prod, in_test],
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 2,
      files_skipped: 0,
      bytes_scanned: 10,
      raw_hits: 4,
      duration_ms: 0,
    },
    refuted_findings: [refuted_test, refuted_prod],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let console = @report.render_console(result)
  assert_true(
    console.contains(
      "test_paths: 1 findings, 1 refuted (hits in test code or fixtures; refuted test hits are background only)\n",
    ),
  )
  // A production-only result carries no test_paths line.
  let prod_only : @core.ScanResult = {
    ..result,
    findings: [prod],
    refuted_findings: [refuted_prod],
  }
  assert_true(!@report.render_console(prod_only).contains("test_paths:"))
  let md = @report.render_markdown(result, @report.empty_context())
  assert_true(md.contains("1 of these findings are in test paths"))
  assert_true(md.contains("1 of the refuted hit(s) are in test paths"))
  let md_prod = @report.render_markdown(prod_only, @report.empty_context())
  assert_true(!md_prod.contains("in test paths"))
}

///|
test "console: skipped test paths point at --include-tests" {
  let result : @core.ScanResult = {
    findings: [],
    warnings: [],
    skipped_files: ["tests/a_test.js (test-file)", "src/b.js (test-file)"],
    stats: {
      files_scanned: 0,
      files_skipped: 2,
      bytes_scanned: 0,
      raw_hits: 0,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let text = @report.render_console(result)
  assert_true(
    text.contains(
      "skipped_by_reason: test-file 2 (pass --include-tests to scan test paths)\n",
    ),
  )
}

///|
test "console: default refuted summary is capped and keeps the detail opt-in" {
  let base : @core.RefutedFinding = {
    rule_id: "JS001",
    severity: @core.High,
    confidence: @core.Low,
    trust: "none",
    reason: "no-source",
    primary: { path: "x0.js", line: 1, column: 1, byte_offset: 0, },
    message: "m",
    snippet: "eval",
    fingerprint: "f0",
    detail: "no source reaches the sink",
    pruned: true,
  }
  let refuted : Array[@core.RefutedFinding] = []
  for i in 0..<6 {
    refuted.push({
      ..base,
      primary: {
        path: "x" + i.to_string() + ".js",
        line: 1,
        column: 1,
        byte_offset: 0,
      },
      fingerprint: "f" + i.to_string(),
    })
  }
  let result : @core.ScanResult = {
    findings: [],
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 1,
      files_skipped: 0,
      bytes_scanned: 10,
      raw_hits: 6,
      duration_ms: 0,
    },
    refuted_findings: refuted,
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
  let text = @report.render_console(result)
  assert_true(text.contains("refuted_pruned: 6\n"))
  assert_true(text.contains("refuted_hit: x0.js:1:1 JS001 [high]"))
  assert_true(!text.contains("refuted_hit: x5.js"))
  assert_true(
    text.contains(
      "refuted_hit: ... and 1 more (pass --show-refuted to list them)\n",
    ),
  )
  let detailed = @report.render_console_with(result, {
    ..@report.empty_context(),
    show_refuted: true,
  })
  assert_true(!detailed.contains("refuted_hit:"))
  assert_true(detailed.contains("refuted: x5.js:1:1 JS001"))
}
