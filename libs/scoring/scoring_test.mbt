///|
fn hit(
  rule_id : String,
  path : String,
  line : Int32,
  column : Int32,
  snippet : String,
) -> @core.RawHit {
  hit_tainted(rule_id, path, line, column, snippet, @core.NotApplicable)
}

///|
fn hit_tainted(
  rule_id : String,
  path : String,
  line : Int32,
  column : Int32,
  snippet : String,
  taint : @core.TaintVerdict,
) -> @core.RawHit {
  {
    rule_id,
    language: "javascript",
    severity: @core.High,
    cwe: [95],
    owasp: ["A03:2021"],
    message: "Dynamic code execution via eval()",
    primary: { path, line, column, byte_offset: 0, },
    snippet,
    captures: Map([]),
    taint,
  }
}

///|
test "fingerprint: P0 baseline constant is reproduced byte for byte" {
  assert_eq(
    @scoring.make_fingerprint("JS001", "eval"),
    "cad6a9d402bd4d6c926a60f7d06d046c4fdf4b613dab5be32c2189e45cd3da31",
  )
}

///|
test "fingerprint: whitespace-only differences do not change the hash" {
  let base = @scoring.make_fingerprint("JS001", "eval(userInput)")
  assert_eq(@scoring.make_fingerprint("JS001", "  eval(userInput)\n"), base)
  assert_eq(
    @scoring.make_fingerprint("JS001", "eval(\n\tuserInput)"),
    @scoring.make_fingerprint("JS001", "eval( userInput)"),
  )
}

///|
test "normalize: trims and collapses internal whitespace runs" {
  assert_eq(@scoring.normalize_snippet("  eval(x)\n\t"), "eval(x)")
  assert_eq(@scoring.normalize_snippet("a\n\t b   c"), "a b c")
  assert_eq(@scoring.normalize_snippet(""), "")
  assert_eq(@scoring.normalize_snippet("   "), "")
}

///|
test "finalize: duplicate snippets collapse to one finding" {
  let hits = [
    hit("JS001", "danger.js", 2, 1, "eval"),
    hit("JS001", "danger.js", 4, 10, "eval"),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 1)
  assert_eq(result.stats.raw_hits, 2)
  let f = result.findings[0]
  assert_eq(f.rule_id, "JS001")
  assert_eq(f.severity, @core.High)
  assert_eq(f.confidence, @core.High)
  assert_eq(f.primary.line, 2)
  assert_eq(f.snippet, "eval")
  assert_eq(
    f.fingerprint,
    "cad6a9d402bd4d6c926a60f7d06d046c4fdf4b613dab5be32c2189e45cd3da31",
  )
}

///|
test "finalize: the same snippet in two files stays two findings" {
  let hits = [
    hit("JS001", "a.js", 1, 1, "eval"),
    hit("JS001", "b.js", 1, 1, "eval"),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 2)
  assert_eq(result.findings[0].primary.path, "a.js")
  assert_eq(result.findings[1].primary.path, "b.js")
  // Same fingerprint, different files — the pair is a real duplicate signal too.
  assert_eq(result.findings[0].fingerprint, result.findings[1].fingerprint)
}

///|
test "finalize: ordering is path, then line, then column" {
  let hits = [
    hit("JS001", "b.js", 1, 1, "eval"),
    hit("JS001", "a.js", 9, 2, "eval(x)"),
    hit("JS001", "a.js", 2, 7, "eval(y)"),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 3)
  assert_eq(result.findings[0].primary.path, "a.js")
  assert_eq(result.findings[0].primary.line, 2)
  assert_eq(result.findings[1].primary.path, "a.js")
  assert_eq(result.findings[1].primary.line, 9)
  assert_eq(result.findings[2].primary.path, "b.js")
}

///|
test "suppression: same line, next line and rule scoping" {
  let hits = [
    hit("JS001", "a.js", 3, 1, "eval"),
    hit("JS001", "a.js", 7, 1, "eval"),
    hit("JS002", "a.js", 9, 1, "eval"),
  ]
  let sups = @scoring.parse_suppressions(
    "line1\nline2\n// sast-ignore\nline4\nline5\n// sast-ignore-next-line\nline7\nline8\n// sast-ignore: JS002\n",
  )
  let result = @scoring.finalize_with(hits, sups)
  // line 3 suppressed by its own line, line 7 by the next-line directive on
  // line 6, line 9 by the rule-scoped directive on line 9.
  assert_eq(result.findings.length(), 0)
  assert_eq(result.stats.raw_hits, 3)
}

///|
test "suppression: rule-scoped directive does not silence other rules" {
  let hits = [hit("JS001", "a.js", 2, 1, "eval")]
  let sups = @scoring.parse_suppressions("line1\n// sast-ignore: JS002\n")
  let result = @scoring.finalize_with(hits, sups)
  assert_eq(result.findings.length(), 1)
}

///|
test "suppression: parser records target lines and rule lists" {
  let sups = @scoring.parse_suppressions(
    "a\n// sast-ignore\nb\n// sast-ignore-next-line: JS001, JS003\n",
  )
  assert_eq(sups.length(), 2)
  assert_eq(sups[0].line, 2)
  assert_eq(sups[0].rule_ids.length(), 0)
  assert_eq(sups[1].line, 5)
  assert_eq(sups[1].rule_ids, ["JS001", "JS003"])
}

///|
test "suppression: space-separated ids and a -- reason are parsed" {
  let sups = @scoring.parse_suppressions(
    "// sast-ignore-next-line MB002 -- reviewed: constant path\nlet path = \"/tmp/x\"\n",
  )
  assert_eq(sups.length(), 1)
  assert_eq(sups[0].line, 2)
  assert_eq(sups[0].directive_line, 1)
  assert_eq(sups[0].rule_ids, ["MB002"])
  assert_eq(sups[0].reason, "reviewed: constant path")
  assert_eq(
    sups[0].directive,
    "// sast-ignore-next-line MB002 -- reviewed: constant path",
  )
}

///|
test "suppression: a space-separated id scopes the directive to that rule" {
  let hits = [
    hit("MB002", "a.mbt", 2, 1, "read_file"),
    hit("MB001", "a.mbt", 2, 1, "other"),
  ]
  let sups = @scoring.parse_suppressions(
    "// sast-ignore-next-line MB002 -- ok\nread_file\n",
  )
  let result = @scoring.finalize_with(hits, sups)
  assert_eq(result.findings.length(), 1)
  assert_eq(result.findings[0].rule_id, "MB001")
  assert_eq(result.suppressed_findings.length(), 1)
  assert_eq(result.suppressed_findings[0].rule_id, "MB002")
  assert_eq(
    result.suppressed_findings[0].directive,
    "// sast-ignore-next-line MB002 -- ok",
  )
  assert_eq(result.suppressed_findings[0].reason, "ok")
}

///|
test "suppression: `ID: reason` is not a silent failure -- the tail becomes ids" {
  let sups = @scoring.parse_suppressions(
    "// sast-ignore-next-line MB002: reason\nread_file\n",
  )
  assert_eq(sups.length(), 1)
  // Colon syntax is only accepted as a PREFIX (`sast-ignore: MB002`). An id
  // followed by `: reason` yields two malformed ids, which the pipeline
  // rejects with a warning instead of silently dropping the directive.
  assert_eq(sups[0].rule_ids, ["MB002:", "reason"])
  assert_eq(sups[0].reason, "")
}

///|
test "taint: verdict maps to confidence (NotApplicable keeps the baseline)" {
  assert_eq(@scoring.confidence_from_taint(@core.NotApplicable), @core.High)
  assert_eq(@scoring.confidence_from_taint(@core.Confirmed), @core.High)
  assert_eq(@scoring.confidence_from_taint(@core.Sanitized), @core.Low)
  assert_eq(@scoring.confidence_from_taint(@core.NoSource), @core.Low)
  // Unresolved is neither confirmed nor refuted: medium, and strict keeps it.
  assert_eq(@scoring.confidence_from_taint(@core.Unresolved), @core.Medium)
  assert_true(!@scoring.is_weak_verdict(@core.Unresolved))
}

///|
test "taint: finding_from_hit carries verdict-derived confidence" {
  let confirmed = hit_tainted("JS001", "a.js", 1, 1, "eval", @core.Confirmed)
  let sanitized = hit_tainted("JS001", "b.js", 1, 1, "eval", @core.Sanitized)
  let no_source = hit_tainted("JS001", "c.js", 1, 1, "eval", @core.NoSource)
  assert_eq(@scoring.finding_from_hit(confirmed).confidence, @core.High)
  assert_eq(@scoring.finding_from_hit(sanitized).confidence, @core.Low)
  assert_eq(@scoring.finding_from_hit(no_source).confidence, @core.Low)
  // severity and fingerprint are untouched by taint
  assert_eq(@scoring.finding_from_hit(sanitized).severity, @core.High)
  assert_eq(
    @scoring.finding_from_hit(sanitized).fingerprint,
    @scoring.make_fingerprint("JS001", "eval"),
  )
}

///|
test "taint: finalize downgrades refuted findings but keeps their count" {
  let hits = [
    hit_tainted("JS001", "a.js", 1, 1, "eval", @core.Confirmed),
    hit_tainted("JS001", "b.js", 1, 1, "eval", @core.Sanitized),
    hit_tainted("JS001", "c.js", 1, 1, "eval", @core.NoSource),
    hit_tainted("JS001", "d.js", 1, 1, "eval", @core.NotApplicable),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 4)
  assert_eq(result.findings[0].confidence, @core.High) // a.js confirmed
  assert_eq(result.findings[1].confidence, @core.Low) // b.js sanitized
  assert_eq(result.findings[2].confidence, @core.Low) // c.js no-source
  assert_eq(result.findings[3].confidence, @core.High) // d.js not-applicable
}

///|
test "taint: prune_by_taint drops only weak verdicts" {
  assert_true(@scoring.is_weak_verdict(@core.Sanitized))
  assert_true(@scoring.is_weak_verdict(@core.NoSource))
  assert_true(!@scoring.is_weak_verdict(@core.Confirmed))
  assert_true(!@scoring.is_weak_verdict(@core.NotApplicable))
  let hits = [
    hit_tainted("JS001", "a.js", 1, 1, "eval", @core.Confirmed),
    hit_tainted("JS001", "b.js", 1, 1, "eval", @core.Sanitized),
    hit_tainted("JS001", "c.js", 1, 1, "eval", @core.NoSource),
    hit_tainted("JS001", "d.js", 1, 1, "eval", @core.NotApplicable),
  ]
  let kept = @scoring.prune_by_taint(hits)
  assert_eq(kept.length(), 2)
  assert_eq(kept[0].primary.path, "a.js")
  assert_eq(kept[1].primary.path, "d.js")
  // Identity when taint was never run.
  let all_na = [hit("JS001", "a.js", 1, 1, "eval")]
  assert_eq(@scoring.prune_by_taint(all_na).length(), 1)
}

///|
test "finalize: ties sort by column, then rule id, then fingerprint" {
  // Same path+line: column decides first.
  let by_col = @scoring.finalize([
    hit("JS001", "a.js", 3, 9, "eval"),
    hit("JS001", "a.js", 3, 2, "exec"),
  ])
  assert_eq(by_col.findings[0].primary.column, 2)
  assert_eq(by_col.findings[1].primary.column, 9)
  // Same position: rule id decides.
  let by_rule = @scoring.finalize([
    hit("JS002", "a.js", 3, 2, "eval"),
    hit("JS001", "a.js", 3, 2, "eval"),
  ])
  assert_eq(by_rule.findings[0].rule_id, "JS001")
  assert_eq(by_rule.findings[1].rule_id, "JS002")
  // Same rule, same position: fingerprint decides, and it is stable.
  let a = @scoring.finalize([
    hit("JS001", "a.js", 3, 2, "b"),
    hit("JS001", "a.js", 3, 2, "a"),
  ])
  let b = @scoring.finalize([
    hit("JS001", "a.js", 3, 2, "a"),
    hit("JS001", "a.js", 3, 2, "b"),
  ])
  assert_eq(a.findings[0].fingerprint, b.findings[0].fingerprint)
  assert_eq(a.findings[1].fingerprint, b.findings[1].fingerprint)
  assert_true(a.findings[0].fingerprint < a.findings[1].fingerprint)
}

///|
test "finalize: a group keeps its strongest claim, not its first match" {
  // Two matches of one rule in one file: the analysis confirmed the second
  // and could not confirm the first. The confirmed one represents the file.
  let hits = [
    hit_tainted("MB002", "store.mbt", 57, 14, "@fs", @core.NoSource),
    hit_tainted("MB002", "store.mbt", 97, 16, "@fs", @core.Confirmed),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 1)
  assert_eq(result.stats.raw_hits, 2)
  assert_eq(result.findings[0].primary.line, 97)
  assert_eq(result.findings[0].confidence, @core.High)
}

///|
test "finalize: equal claims keep the first match in the canonical order" {
  let hits = [
    hit_tainted("MB002", "store.mbt", 57, 14, "@fs", @core.NoSource),
    hit_tainted("MB002", "store.mbt", 97, 16, "@fs", @core.NoSource),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 1)
  assert_eq(result.findings[0].primary.line, 57)
  assert_eq(result.findings[0].confidence, @core.Low)
}

///|
test "finalize: the canonical order survives a representative that moves" {
  // The MB002 group keeps its later, stronger match, and the findings are
  // still ordered by path, line, column.
  let hits = [
    hit("JS001", "a.js", 5, 1, "eval"),
    hit_tainted("MB002", "a.js", 9, 1, "@fs", @core.Confirmed),
    hit_tainted("MB002", "a.js", 2, 1, "@fs", @core.NoSource),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 2)
  assert_eq(result.findings[0].rule_id, "JS001")
  assert_eq(result.findings[0].primary.line, 5)
  assert_eq(result.findings[1].rule_id, "MB002")
  assert_eq(result.findings[1].primary.line, 9)
}

///|
test "finalize: the default output does not move" {
  // With the analysis off every verdict is the same, so the representative is
  // still the first match and the findings are exactly what they were.
  let hits = [
    hit("MB002", "store.mbt", 57, 14, "@fs"),
    hit("MB002", "store.mbt", 97, 16, "@fs"),
  ]
  let result = @scoring.finalize(hits)
  assert_eq(result.findings.length(), 1)
  assert_eq(result.findings[0].primary.line, 57)
  assert_eq(result.findings[0].confidence, @core.High)
}
