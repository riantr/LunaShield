// Three MVP renderers (console / json / junit) over one DTO layer.
//
// Determinism contract: no timestamps, no absolute paths (the orchestrator already
// stores root-relative POSIX paths), and JSON is produced from fixed-order structs
// instead of a Map so key order never depends on hashing.

///|
pub const PRODUCT_NAME : String = "LunaShield"

///|
pub const ANALYZER_VERSION : String = "0.4.18"

///|
#derive(@json.ToJson)
pub(all) struct LocDto {
  path : String
  line : Int32
  column : Int32
  byte_offset : Int32
}

///|
#derive(@json.ToJson)
pub(all) struct FindingDto {
  rule_id : String
  severity : String
  confidence : String
  /// The taint verdict that produced `confidence` (`not-applicable` when the
  /// verdict had no opinion). Lets a summary count confirmed vs refuted
  /// without re-deriving from `confidence`.
  taint_verdict : String
  cwe : Array[Int32]
  owasp : Array[String]
  primary : LocDto
  message : String
  snippet : String
  fingerprint : String
  /// Stable taint reason code (`unmodelled-guard`, `unresolved-input`,
  /// `confirmed`, `no-source`, ...; empty when the stage did not run).
  taint_reason : String
  /// Human-readable taint derivation, including the annotation hint that
  /// clears an unmodelled guard.
  taint_detail : String
}

///|
#derive(@json.ToJson)
pub(all) struct WarningDto {
  path : String
  line : Int32
  column : Int32
  message : String
}

///|
/// Summary numbers of a report. Everything a consumer needs to layer the
/// result WITHOUT parsing the findings array: severity distribution,
/// confidence layering (`confirmed` / `refuted` / `unverified`), the pruned
/// count and the baseline-suppressed count.
#derive(@json.ToJson)
pub(all) struct StatsDto {
  files_scanned : Int32
  files_skipped : Int32
  bytes_scanned : Int32
  raw_hits : Int32
  baseline_suppressed : Int32
  suppressed : Int32
  findings : Int32
  critical : Int32
  high : Int32
  medium : Int32
  low : Int32
  info : Int32
  confirmed : Int32
  refuted : Int32
  unverified : Int32
  refuted_pruned : Int32
  parse_warnings : Int32
  /// Scanned files with NO parse error (tree-sitter `ERROR` / `MISSING` node,
  /// grammar load failure, or an MCIL parse/conversion failure). Derived from
  /// the warnings so the cache schema stays unchanged.
  files_fully_parsed : Int32
  /// Scanned files that produced at least one parse warning. A C file whose
  /// MCIL front end failed names the IR rules it skipped in that warning
  /// (`IR rules skipped: C009, C010`): the tree-sitter rules still run on the
  /// partial tree, the IR rules do not run at all.
  files_with_parse_errors : Int32
}

///|
/// The gate decision for this run: the thresholds that were in effect, how
/// many findings met both, and the exit code the CLI will produce.
#derive(@json.ToJson)
pub(all) struct GateDto {
  fail_on : String
  fail_on_confidence : String
  findings : Int32
  fired : Bool
  exit_code : Int32
}

///|
/// Files scanned, grouped by language id.
#derive(@json.ToJson)
pub(all) struct LanguageCountDto {
  language : String
  files : Int32
}

///|
#derive(@json.ToJson)
pub(all) struct ReasonCountDto {
  reason : String
  count : Int32
}

///|
#derive(@json.ToJson)
pub(all) struct ExtensionCountDto {
  extension : String
  count : Int32
}

///|
/// One refuted hit in the audit list: where it is, which rule, the confidence
/// it carried, who controlled the value (`trust`), why it was refuted
/// (`reason`) and whether `--taint strict` pruned it.
#derive(@json.ToJson)
pub(all) struct RefutedFindingDto {
  rule_id : String
  severity : String
  confidence : String
  trust : String
  reason : String
  primary : LocDto
  message : String
  snippet : String
  fingerprint : String
  detail : String
  pruned : Bool
}

///|
/// A hit removed by an inline suppression directive: where it was, which rule,
/// the directive line and its optional reason.
#derive(@json.ToJson)
pub(all) struct SuppressedFindingDto {
  rule_id : String
  severity : String
  primary : LocDto
  directive : String
  reason : String
}

///|
/// Default report DTO: skipped files are represented by COUNTS only
/// (`skipped_by_reason`, `unregistered_by_extension`). The full list is opt-in
/// (`--list-skipped`) and lives in `ReportDtoWithSkipped`, so a report body is
/// not drowned by dependency/build directories.
#derive(@json.ToJson)
pub(all) struct ReportDto {
  version : String
  taint_mode : String
  rules_sha256 : String
  rules_count : Int32
  target_version : String
  gate : GateDto
  stats : StatsDto
  warnings : Array[WarningDto]
  skipped_by_reason : Array[ReasonCountDto]
  unregistered_by_extension : Array[ExtensionCountDto]
  scanned_by_language : Array[LanguageCountDto]
  refuted_findings : Array[RefutedFindingDto]
  suppressed_findings : Array[SuppressedFindingDto]
  findings : Array[FindingDto]
}

///|
/// Report DTO with the complete `skipped_files` list, emitted only when
/// `--list-skipped` is requested.
#derive(@json.ToJson)
pub(all) struct ReportDtoWithSkipped {
  version : String
  taint_mode : String
  rules_sha256 : String
  rules_count : Int32
  target_version : String
  gate : GateDto
  stats : StatsDto
  warnings : Array[WarningDto]
  skipped_files : Array[String]
  skipped_by_reason : Array[ReasonCountDto]
  unregistered_by_extension : Array[ExtensionCountDto]
  scanned_by_language : Array[LanguageCountDto]
  refuted_findings : Array[RefutedFindingDto]
  suppressed_findings : Array[SuppressedFindingDto]
  findings : Array[FindingDto]
}

///|
fn loc_dto(loc : @core.SourceLoc) -> LocDto {
  {
    path: loc.path,
    line: loc.line,
    column: loc.column,
    byte_offset: loc.byte_offset,
  }
}

///|
fn finding_dto(f : @core.Finding) -> FindingDto {
  {
    rule_id: f.rule_id,
    severity: @core.severity_name(f.severity),
    confidence: @core.confidence_name(f.confidence),
    taint_verdict: @core.verdict_name(f.taint_verdict),
    cwe: f.cwe,
    owasp: f.owasp,
    primary: loc_dto(f.primary),
    message: f.message,
    snippet: f.snippet,
    fingerprint: f.fingerprint,
    taint_reason: f.taint_reason,
    taint_detail: f.taint_detail,
  }
}

///|
fn suppressed_dto(s : @core.SuppressedFinding) -> SuppressedFindingDto {
  {
    rule_id: s.rule_id,
    severity: @core.severity_name(s.severity),
    primary: loc_dto(s.primary),
    directive: s.directive,
    reason: s.reason,
  }
}

///|
fn refuted_dto(r : @core.RefutedFinding) -> RefutedFindingDto {
  {
    rule_id: r.rule_id,
    severity: @core.severity_name(r.severity),
    confidence: @core.confidence_name(r.confidence),
    trust: r.trust,
    reason: r.reason,
    primary: loc_dto(r.primary),
    message: r.message,
    snippet: r.snippet,
    fingerprint: r.fingerprint,
    detail: r.detail,
    pruned: r.pruned,
  }
}

///|
fn warning_dto(w : @core.ParseWarning) -> WarningDto {
  { path: w.path, line: w.line, column: w.column, message: w.message, }
}

///|
/// The reason a file was skipped, taken off the tail of the entry.
///
/// The orchestrator writes `"<path> (<reason>)"`, and the reason is the only
/// part that is not a path.
fn skip_reason(entry : String) -> String {
  if !entry.has_suffix(")") {
    return "(unknown)"
  }
  match entry.rev_find(" (") {
    Some(i) => entry[i + 2:entry.length() - 1].to_owned()
    None => "(unknown)"
  }
}

///|
/// The file part of a skipped-files entry.
fn skip_path(entry : String) -> String {
  if !entry.has_suffix(")") {
    return entry
  }
  match entry.rev_find(" (") {
    Some(i) => entry[0:i].to_owned()
    None => entry
  }
}

///|
/// The extension of a path: the part after its LAST dot, lower-cased.
///
/// A file with no dot in its name has the extension `(none)`, and so has a
/// dotfile (`.gitignore`): the dot is at the start, so there is no
/// extension. This is the SAME rule `source-file` uses to decide a file's
/// language, and the two answers must agree.
fn skip_extension(path : String) -> String {
  let base = match path.rev_find("/") {
    Some(i) => path[i + 1:]
    None => path
  }
  match base.rev_find(".") {
    Some(0) => "(none)"
    Some(i) => base[i + 1:].to_owned().to_lower()
    None => "(none)"
  }
}

///|
/// Count skipped entries by reason: largest group first, then name. The order
/// is total, so two runs over the same tree produce the same output.
fn skipped_by_reason(entries : Array[String]) -> Array[(String, Int32)] {
  let order : Array[String] = []
  let counts : Map[String, Int32] = Map([])
  for entry in entries {
    let reason = skip_reason(entry)
    match counts.get(reason) {
      Some(n) => counts.set(reason, n + 1)
      None => {
        counts.set(reason, 1)
        order.push(reason)
      }
    }
  }
  let out : Array[(String, Int32)] = []
  for reason in order {
    out.push((reason, counts.get(reason).unwrap()))
  }
  out
  .mut_view()
  .sort_by(fn(a, b) {
    if a.1 != b.1 {
      return if a.1 > b.1 { -1 } else { 1 }
    }
    a.0[:].lexical_compare(b.0[:]).to_int()
  })
  out
}

///|
/// Count the `unregistered-language` files BY EXTENSION: largest group first,
/// then name. A tree's own metadata (`moon.mod`, `AGENTS.md`) and a source
/// file in a language the scanner does not know are not the same kind of gap.
fn unregistered_extensions(entries : Array[String]) -> Array[(String, Int32)] {
  let order : Array[String] = []
  let counts : Map[String, Int32] = Map([])
  for entry in entries {
    if skip_reason(entry) != "unregistered-language" {
      continue
    }
    let ext = skip_extension(skip_path(entry))
    match counts.get(ext) {
      Some(n) => counts.set(ext, n + 1)
      None => {
        counts.set(ext, 1)
        order.push(ext)
      }
    }
  }
  let out : Array[(String, Int32)] = []
  for ext in order {
    out.push((ext, counts.get(ext).unwrap()))
  }
  out
  .mut_view()
  .sort_by(fn(a, b) {
    if a.1 != b.1 {
      return if a.1 > b.1 { -1 } else { 1 }
    }
    a.0[:].lexical_compare(b.0[:]).to_int()
  })
  out
}

///|
fn severity_count(
  findings : Array[@core.Finding],
  sev : @core.Severity,
) -> Int32 {
  let mut n = 0
  for f in findings {
    if f.severity == sev {
      n += 1
    }
  }
  n
}

///|
/// Confidence bucket of a verdict: 0 confirmed, 1 refuted, 2 unverified.
fn verdict_bucket(v : @core.TaintVerdict) -> Int32 {
  match v {
    @core.Confirmed => 0
    @core.Sanitized => 1
    @core.NoSource => 1
    @core.Unresolved => 2
    @core.NotApplicable => 2
  }
}

///|
fn bucket_count(findings : Array[@core.Finding], bucket : Int32) -> Int32 {
  let mut n = 0
  for f in findings {
    if verdict_bucket(f.taint_verdict) == bucket {
      n += 1
    }
  }
  n
}

///|
/// Hits whose path is test code or fixture material, using the predicate
/// discovery used to skip them by default: (findings, refuted). When tests
/// are included (`--include-tests` or an explicit target), the refuted test
/// hits are audit background, not evidence about production paths.
fn test_path_counts(result : @core.ScanResult) -> (Int32, Int32) {
  let mut findings = 0
  for f in result.findings {
    if @core.is_test_path(f.primary.path) {
      findings += 1
    }
  }
  let mut refuted = 0
  for r in result.refuted_findings {
    if @core.is_test_path(r.primary.path) {
      refuted += 1
    }
  }
  (findings, refuted)
}

///|
/// How many refuted hits `--taint strict` pruned.
fn pruned_count(result : @core.ScanResult) -> Int32 {
  let mut n = 0
  for r in result.refuted_findings {
    if r.pruned {
      n += 1
    }
  }
  n
}

///|
/// Whether a warning is a PARSE-level problem: the grammar failed, no tree
/// was produced, the tree carries `ERROR` / `MISSING` nodes, or the C IR front
/// end could not parse/convert the preprocessed source. Other warnings (an
/// unknown rule id in a suppression directive, a query that failed to run)
/// leave the parse intact and are not counted here.
fn is_parse_warning_message(message : String) -> Bool {
  message == "syntax error" ||
  message.has_prefix("missing '") ||
  message.has_prefix("failed to load grammar") ||
  message.has_prefix("parser produced no tree") ||
  message.has_prefix("MCIL parse failed") ||
  message.has_prefix("MCIL conversion failed")
}

///|
/// Number of distinct files with at least one parse warning.
fn parse_error_file_count(result : @core.ScanResult) -> Int32 {
  let seen : Array[String] = []
  for w in result.warnings {
    if is_parse_warning_message(w.message) && !seen.contains(w.path) {
      seen.push(w.path)
    }
  }
  seen.length()
}

///|
fn stats_dto(result : @core.ScanResult) -> StatsDto {
  let findings = result.findings
  let parse_bad = parse_error_file_count(result)
  let mut fully = result.stats.files_scanned - parse_bad
  if fully < 0 {
    fully = 0
  }
  {
    files_scanned: result.stats.files_scanned,
    files_skipped: result.stats.files_skipped,
    bytes_scanned: result.stats.bytes_scanned,
    raw_hits: result.stats.raw_hits,
    baseline_suppressed: result.baseline_suppressed,
    suppressed: result.suppressed_findings.length(),
    findings: findings.length(),
    critical: severity_count(findings, @core.Critical),
    high: severity_count(findings, @core.High),
    medium: severity_count(findings, @core.Medium),
    low: severity_count(findings, @core.Low),
    info: severity_count(findings, @core.Info),
    confirmed: bucket_count(findings, 0),
    refuted: bucket_count(findings, 1),
    unverified: bucket_count(findings, 2),
    refuted_pruned: pruned_count(result),
    parse_warnings: result.warnings.length(),
    files_fully_parsed: fully,
    files_with_parse_errors: parse_bad,
  }
}

///|
/// The version of the scanned tree: a coordinate's pinned version when there
/// is one, otherwise the local tree's `moon.mod` version.
fn target_version(ctx : ReportContext) -> String {
  if ctx.resolved_version.length() > 0 {
    ctx.resolved_version
  } else {
    ctx.tree_version
  }
}

///|
fn gate_dto(ctx : ReportContext) -> GateDto {
  {
    fail_on: ctx.gate_fail_on,
    fail_on_confidence: ctx.gate_min_confidence,
    findings: ctx.gate_findings,
    fired: ctx.gate_fired,
    exit_code: if ctx.gate_fired {
      1
    } else {
      0
    },
  }
}

///|
fn language_counts(ctx : ReportContext) -> Array[LanguageCountDto] {
  ctx.scanned_by_language.map(fn(p) { { language: p.0, files: p.1, } })
}

///|
/// Build the serializable default report DTO (no complete skipped list).
/// Exposed so tests can assert on structure.
pub fn report_dto(result : @core.ScanResult) -> ReportDto {
  report_dto_ctx(result, empty_context())
}

///|
/// Build the default report DTO with the acquisition context of the run.
pub fn report_dto_ctx(
  result : @core.ScanResult,
  ctx : ReportContext,
) -> ReportDto {
  {
    version: ANALYZER_VERSION,
    taint_mode: ctx.taint_mode,
    rules_sha256: ctx.rules_sha256,
    rules_count: ctx.rule_count,
    target_version: target_version(ctx),
    gate: gate_dto(ctx),
    stats: stats_dto(result),
    warnings: result.warnings.map(warning_dto),
    skipped_by_reason: skipped_by_reason(result.skipped_files).map(fn(p) {
      { reason: p.0, count: p.1, }
    }),
    unregistered_by_extension: unregistered_extensions(result.skipped_files).map(fn(
        p,
      ) {
        { extension: p.0, count: p.1, }
      },
    ),
    scanned_by_language: language_counts(ctx),
    refuted_findings: result.refuted_findings.map(refuted_dto),
    suppressed_findings: result.suppressed_findings.map(suppressed_dto),
    findings: result.findings.map(finding_dto),
  }
}

///|
/// Build the report DTO that CARRIES the full skipped list (`--list-skipped`).
pub fn report_dto_with_skipped(
  result : @core.ScanResult,
) -> ReportDtoWithSkipped {
  report_dto_with_skipped_ctx(result, empty_context())
}

///|
/// Build the skipped-list DTO with the acquisition context of the run.
pub fn report_dto_with_skipped_ctx(
  result : @core.ScanResult,
  ctx : ReportContext,
) -> ReportDtoWithSkipped {
  {
    version: ANALYZER_VERSION,
    taint_mode: ctx.taint_mode,
    rules_sha256: ctx.rules_sha256,
    rules_count: ctx.rule_count,
    target_version: target_version(ctx),
    gate: gate_dto(ctx),
    stats: stats_dto(result),
    warnings: result.warnings.map(warning_dto),
    skipped_files: result.skipped_files,
    skipped_by_reason: skipped_by_reason(result.skipped_files).map(fn(p) {
      { reason: p.0, count: p.1, }
    }),
    unregistered_by_extension: unregistered_extensions(result.skipped_files).map(fn(
        p,
      ) {
        { extension: p.0, count: p.1, }
      },
    ),
    scanned_by_language: language_counts(ctx),
    refuted_findings: result.refuted_findings.map(refuted_dto),
    suppressed_findings: result.suppressed_findings.map(suppressed_dto),
    findings: result.findings.map(finding_dto),
  }
}

///|
/// Compact JSON, one line, fixed key order. The full skipped list is omitted;
/// use `render_json_with(result, true)` for `--list-skipped`.
pub fn render_json(result : @core.ScanResult) -> String {
  @json.to_json(report_dto(result)).stringify()
}

///|
/// Compact JSON with the acquisition context (taint mode, rule digest, target
/// version, gate result, language histogram) and the opt-in skipped list.
pub fn render_json_ctx(
  result : @core.ScanResult,
  ctx : ReportContext,
) -> String {
  if ctx.list_skipped {
    @json.to_json(report_dto_with_skipped_ctx(result, ctx)).stringify()
  } else {
    @json.to_json(report_dto_ctx(result, ctx)).stringify()
  }
}

///|
/// JSON with the complete skipped list included when `include_skipped` is true.
pub fn render_json_with(
  result : @core.ScanResult,
  include_skipped : Bool,
) -> String {
  if include_skipped {
    @json.to_json(report_dto_with_skipped(result)).stringify()
  } else {
    render_json(result)
  }
}

///|
/// Human summary for stdout. Every line is deterministic so cram can assert it.
pub fn render_console(result : @core.ScanResult) -> String {
  render_console_with(result, empty_context())
}

///|
/// Human summary for stdout with the per-run context. The extra lines layer
/// the result: skipped reasons, confidence (confirmed / refuted / unverified),
/// the refuted audit list (`--show-refuted`), the baseline-suppressed count
/// and the skipped list (`--list-skipped`).
pub fn render_console_with(
  result : @core.ScanResult,
  ctx : ReportContext,
) -> String {
  let lines : Array[String] = []
  lines.push("\{PRODUCT_NAME} \{ANALYZER_VERSION}")
  lines.push(
    "files: \{result.stats.files_scanned} scanned, \{result.stats.files_skipped} skipped, \{result.stats.raw_hits} raw hits, \{result.stats.bytes_scanned} bytes",
  )
  let parse_bad = parse_error_file_count(result)
  if parse_bad > 0 {
    let mut fully = result.stats.files_scanned - parse_bad
    if fully < 0 {
      fully = 0
    }
    lines.push(
      "parsed: \{fully} fully parsed, \{parse_bad} with parse errors (warnings name the IR rules skipped)",
    )
  }
  if ctx.rule_count > 0 {
    lines.push("rules: \{ctx.rule_count} enabled")
  }
  let reasons = skipped_by_reason(result.skipped_files)
  if reasons.length() > 0 {
    let mut has_test_file = false
    for p in reasons {
      if p.0 == "test-file" {
        has_test_file = true
      }
    }
    let test_hint = if has_test_file {
      " (pass --include-tests to scan test paths)"
    } else {
      ""
    }
    lines.push(
      "skipped_by_reason: " +
      reasons.map(fn(p) { p.0 + " " + p.1.to_string() }).join(", ") +
      test_hint,
    )
  }
  let exts = unregistered_extensions(result.skipped_files)
  if exts.length() > 0 {
    lines.push(
      "unregistered_by_extension: " +
      exts.map(fn(p) { p.0 + " " + p.1.to_string() }).join(", ") +
      " (pass --list-skipped to list them)",
    )
  }
  lines.push(
    "findings: \{result.findings.length()} (critical \{severity_count(result.findings, @core.Critical)}, high \{severity_count(result.findings, @core.High)}, medium \{severity_count(result.findings, @core.Medium)}, low \{severity_count(result.findings, @core.Low)}, info \{severity_count(result.findings, @core.Info)})",
  )
  let pruned = pruned_count(result)
  if pruned > 0 || result.stats.raw_hits != result.findings.length() {
    lines.push(
      "funnel: \{result.stats.raw_hits} raw hits -> \{pruned} refuted pruned -> \{result.findings.length()} findings",
    )
  }
  lines.push(
    "confidence: \{bucket_count(result.findings, 0)} confirmed, \{bucket_count(result.findings, 1)} refuted, \{bucket_count(result.findings, 2)} unverified",
  )
  let (test_findings, test_refuted) = test_path_counts(result)
  if test_findings > 0 || test_refuted > 0 {
    lines.push(
      "test_paths: \{test_findings} findings, \{test_refuted} refuted (hits in test code or fixtures; refuted test hits are background only)",
    )
  }
  if pruned > 0 {
    lines.push("refuted_pruned: \{pruned}")
    // Without --show-refuted, list a compact summary of the pruned hits so an
    // auditor can see what was excluded and why; --show-refuted keeps the
    // detailed `refuted:` lines below.
    if !ctx.show_refuted {
      let mut shown = 0
      let mut more = 0
      for r in result.refuted_findings {
        if r.pruned {
          if shown < 5 {
            lines.push(
              "refuted_hit: \{r.primary.path}:\{r.primary.line}:\{r.primary.column} \{r.rule_id} [\{@core.severity_name(r.severity)}] (pruned; reason: \{r.reason})",
            )
            shown += 1
          } else {
            more += 1
          }
        }
      }
      if more > 0 {
        lines.push(
          "refuted_hit: ... and \{more} more (pass --show-refuted to list them)",
        )
      }
    }
  }
  if result.baseline_suppressed > 0 {
    lines.push("baseline_suppressed: \{result.baseline_suppressed}")
  }
  if result.suppressed_findings.length() > 0 {
    lines.push("suppressed: \{result.suppressed_findings.length()}")
    for s in result.suppressed_findings {
      lines.push(
        "suppressed_hit: \{s.primary.path}:\{s.primary.line}:\{s.primary.column} \{s.rule_id} [\{@core.severity_name(s.severity)}] (\{s.directive})",
      )
    }
  }
  for f in result.findings {
    // The confidence is shown ONLY when it is not the default. A finding the
    // taint analysis could not confirm is worth saying out loud, and the
    // Markdown report has a column for it -- but a scan without the taint
    // analysis has no opinion, and its output stays byte-for-byte what it
    // was.
    let confidence_note = if f.confidence == @core.High {
      ""
    } else if f.taint_reason.length() > 0 {
      " (confidence: \{@core.confidence_name(f.confidence)}; reason: \{f.taint_reason})"
    } else {
      " (confidence: \{@core.confidence_name(f.confidence)})"
    }
    lines.push(
      "\{f.primary.path}:\{f.primary.line}:\{f.primary.column} \{f.rule_id} [\{@core.severity_name(f.severity)}] \{f.message}\{confidence_note}",
    )
    if f.taint_reason == "unmodelled-guard" && f.taint_detail.length() > 0 {
      lines.push("  hint: \{f.taint_detail}")
    }
  }
  let mut reported_refuted = 0
  for r in result.refuted_findings {
    if !r.pruned {
      reported_refuted += 1
    }
    if ctx.show_refuted {
      let state = if r.pruned { "pruned" } else { "reported" }
      lines.push(
        "refuted: \{r.primary.path}:\{r.primary.line}:\{r.primary.column} \{r.rule_id} [\{@core.severity_name(r.severity)}] (\{state}; confidence: \{@core.confidence_name(r.confidence)}; trust: \{r.trust}; reason: \{r.reason}) \{r.detail}",
      )
    }
  }
  if reported_refuted > 0 {
    lines.push(
      "note: \{reported_refuted} finding(s) are refuted by --taint strict (confidence: low); rerun with --taint strict to see the confirmed set",
    )
  }
  lines.push("warnings: \{result.warnings.length()}")
  for w in result.warnings {
    lines.push("\{w.path}:\{w.line}:\{w.column} \{w.message}")
  }
  if ctx.list_skipped {
    for s in result.skipped_files {
      lines.push("skipped: \{s}")
    }
  }
  lines.join("\n")
}

///|
fn xml_escape(s : String) -> String {
  let parts : Array[String] = []
  for c in s {
    if c == '&' {
      parts.push("&amp;")
    } else if c == '<' {
      parts.push("&lt;")
    } else if c == '>' {
      parts.push("&gt;")
    } else if c == '"' {
      parts.push("&quot;")
    } else if c == '\'' {
      parts.push("&apos;")
    } else {
      parts.push("\{c}")
    }
  }
  parts.join("")
}

///|
/// Minimal JUnit XML: one testcase per finding, failures carry the message and
/// the matched snippet as CDATA-free text.
pub fn render_junit(result : @core.ScanResult) -> String {
  let out : Array[String] = []
  out.push("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
  out.push("<testsuites>")
  out.push(
    "  <testsuite name=\"sast\" tests=\"\{result.findings.length()}\" failures=\"\{result.findings.length()}\" errors=\"0\" skipped=\"0\">",
  )
  for f in result.findings {
    let name = "\{f.primary.path}:\{f.primary.line}:\{f.primary.column}"
    out.push(
      "    <testcase classname=\"\{xml_escape(f.rule_id)}\" name=\"\{xml_escape(name)}\">",
    )
    out.push("      <failure message=\"\{xml_escape(f.message)}\">")
    out.push("        \{xml_escape(f.snippet)}")
    out.push("      </failure>")
    out.push("    </testcase>")
  }
  out.push("  </testsuite>")
  out.push("</testsuites>")
  out.join("\n")
}
