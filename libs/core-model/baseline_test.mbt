///|
fn fp_finding_at(path : String, fp : String) -> @core-model.Finding {
  {
    rule_id: "CFG001",
    severity: @core-model.High,
    confidence: @core-model.High,
    cwe: [],
    owasp: [],
    primary: { path, line: 1, column: 1, byte_offset: 0, },
    related: [],
    message: "plaintext password",
    snippet: fp,
    fingerprint: fp,
    baseline_state: @core-model.NotCompared,
    taint_verdict: @core-model.NotApplicable,
    taint_reason: "",
    taint_detail: "",
  }
}

///|
fn fp_finding(fp : String) -> @core-model.Finding {
  fp_finding_at("a.json", fp)
}

///|
fn fp_result(findings : Array[@core-model.Finding]) -> @core-model.ScanResult {
  {
    findings,
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 1,
      files_skipped: 0,
      bytes_scanned: 4,
      raw_hits: findings.length().to_int(),
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
}

///|
test "baseline: parse fingerprints from a JSON report" {
  let text = "{\"findings\":[{\"fingerprint\":\"a\",\"primary\":{\"path\":\"a.json\"}},{\"fingerprint\":\"b\",\"primary\":{\"path\":\"b.json\"}},{\"message\":\"no fp\"}]}"
  let known = @core-model.parse_baseline_fingerprints(text).unwrap()
  let marked = @core-model.mark_baseline(
    fp_result([
      fp_finding_at("a.json", "a"),
      fp_finding_at("b.json", "b"),
      fp_finding_at("a.json", "message"),
    ]),
    known,
  )
  assert_eq(marked.findings[0].baseline_state, @core-model.Unchanged)
  assert_eq(marked.findings[1].baseline_state, @core-model.Unchanged)
  assert_eq(marked.findings[2].baseline_state, @core-model.New)
  assert_eq(@core-model.parse_baseline_fingerprints("not json"), None)
  assert_eq(@core-model.parse_baseline_fingerprints("{\"findings\":42}"), None)
}

///|
test "baseline: a minimal fingerprint-only entry still matches" {
  let known = @core-model.parse_baseline_fingerprints(
    "{\"findings\":[{\"fingerprint\":\"a\"},{\"fingerprint\":\"b\"}]}",
  ).unwrap()
  let marked = @core-model.mark_baseline(
    fp_result([fp_finding_at("x.json", "a"), fp_finding_at("y.json", "c")]),
    known,
  )
  assert_eq(marked.findings[0].baseline_state, @core-model.Unchanged)
  assert_eq(marked.findings[1].baseline_state, @core-model.New)
}

///|
test "baseline: unchanged findings are marked and pruned" {
  let known = @core-model.parse_baseline_fingerprints(
    "{\"findings\":[{\"fingerprint\":\"old\",\"primary\":{\"path\":\"a.json\"}}]}",
  ).unwrap()
  let marked = @core-model.mark_baseline(
    fp_result([fp_finding("old"), fp_finding("new")]),
    known,
  )
  assert_eq(marked.findings[0].baseline_state, @core-model.Unchanged)
  assert_eq(marked.findings[1].baseline_state, @core-model.New)
  let fresh = @core-model.keep_new(marked)
  assert_eq(fresh.findings.length(), 1)
  assert_eq(fresh.findings[0].fingerprint, "new")
  assert_eq(fresh.findings[0].baseline_state, @core-model.New)
}

///|
test "baseline: the same snippet in another file is not suppressed" {
  let text = "{\"findings\":[{\"fingerprint\":\"same\",\"primary\":{\"path\":\"a.json\"}}]}"
  let known = @core-model.parse_baseline_fingerprints(text).unwrap()
  let marked = @core-model.mark_baseline(
    fp_result([fp_finding_at("a.json", "same"), fp_finding_at("b.json", "same")]),
    known,
  )
  assert_eq(marked.findings[0].baseline_state, @core-model.Unchanged)
  assert_eq(marked.findings[1].baseline_state, @core-model.New)
  let fresh = @core-model.keep_new(marked)
  assert_eq(fresh.findings.length(), 1)
  assert_eq(fresh.findings[0].primary.path, "b.json")
  assert_eq(fresh.baseline_suppressed, 1)
}

///|
test "baseline: names are the SARIF vocabulary" {
  assert_eq(
    @core-model.baseline_state_name(@core-model.NotCompared),
    "not-compared",
  )
  assert_eq(@core-model.baseline_state_name(@core-model.New), "new")
  assert_eq(@core-model.baseline_state_name(@core-model.Unchanged), "unchanged")
}
