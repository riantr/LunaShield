// Scan orchestration: parse -> query -> taint verdict -> suppress ->
// deterministic aggregation.
//
// THE BACKEND SPLIT. This file is the PURE half of the package: it takes
// source text and produces findings, and it touches no filesystem and no
// process. It is therefore compiled for every backend -- `native`, `wasm`,
// `wasm-gc` and `js`.
//
// The filesystem half -- discovering files, reading them, and the incremental
// cache -- lives in `tree.mbt` and is compiled for `native` and `wasm` only,
// because `moonbitlang/core/async/fs` exists on those two backends alone.
//
// All ordering happens at the end, so task completion order can never leak
// into the report.

///|
/// Unrecoverable setup problems (rules missing / invalid). The CLI maps this to
/// exit code 2; per-file problems are warnings, not errors.
pub suberror ScanError {
  ScanError(message~ : String)
}

///|
/// The error prints as its message, so a caller that catches it and prints
/// it gets something a reader can act on.
///
/// A `suberror` is a VARIANT and not a struct, so the field is read by
/// matching the constructor and not by `self.message`.
///
/// The impl is `pub` because the CLI catches the error in another package,
/// and a package-private impl is invisible from there.
pub impl Show for ScanError with fn to_string(self) {
  match self {
    ScanError(message~) => message
  }
}

///|
/// Resolved taint manifest plus the digest that goes into the cache key. The
/// digest includes the mode name, so off/report/strict never share cached
/// findings even when they read the same manifest.
pub(all) struct TaintSetup {
  spec : @taint.TaintSpec?
  /// A manifest parsed ONLY to preview what `--taint strict` would refute in
  /// the default `off` mode. It never changes a finding's confidence.
  preview_spec : @taint.TaintSpec?
  digest : String
}

///|
/// The spec the scan path should hand to the analyzer: the active spec when
/// taint is on, else the read-only preview spec when one could be parsed.
pub fn taint_spec_for_scan(setup : TaintSetup) -> @taint.TaintSpec? {
  match setup.spec {
    Some(spec) => Some(spec)
    None => setup.preview_spec
  }
}

///|
/// The `rules.json` of a rule pack. Accepts either the file itself or the
/// directory that holds it.
pub fn rules_file(rules_path : String) -> String {
  if rules_path.has_suffix(".json") {
    rules_path
  } else {
    rules_path + "/rules.json"
  }
}

///|
/// Last POSIX or Windows separator in a path, whichever comes later. Paths
/// arrive from the CLI verbatim, so `D:\pack\rules.json` must resolve its
/// sibling manifest just as `pack/rules.json` does.
fn last_separator(path : String) -> Int32? {
  let slash = path.rev_find("/")
  let backslash = path.rev_find("\\")
  match (slash, backslash) {
    (Some(a), Some(b)) => if a > b { Some(a) } else { Some(b) }
    (Some(a), None) => Some(a)
    (None, Some(b)) => Some(b)
    (None, None) => None
  }
}

///|
/// `taint.json` sits next to `rules.json` (or directly in the pack directory).
///
/// A silent miss here would downgrade every verdict to NotApplicable and make
/// `--taint` look enabled while doing nothing, so the path is spelled out
/// explicitly for every flavour the CLI can receive.
pub fn taint_file(rules_path : String) -> String {
  if rules_path.has_suffix(".json") {
    match last_separator(rules_path) {
      Some(i) => rules_path[:i + 1].to_owned() + "taint.json"
      None => "taint.json"
    }
  } else {
    let sep = match rules_path.rev_find("\\") {
      Some(_) => "\\"
      None => "/"
    }
    rules_path + sep + "taint.json"
  }
}

///|
/// Result of one scan plus bookkeeping the CLI prints (rule count, cache stats).
pub(all) struct ScanOutcome {
  result : @core.ScanResult
  rule_count : Int32
  cache_hits : Int32
  cache_misses : Int32
  /// SHA-256 of the rule pack bytes that ran. Empty when the caller supplied
  /// bare rules without a pack text (e.g. a programmatic `scan_sources`).
  rules_digest : String
  /// Files actually scanned, grouped by language id: largest group first,
  /// then language name. The total equals `result.stats.files_scanned`.
  scanned_by_language : Array[(String, Int32)]
  /// The rule id -> language map of the pack that ran.
  ///
  /// A report that says WHICH LANGUAGE a rule belongs to needs the pack's own
  /// answer, not a guess from the rule id: the id prefixes are not injective
  /// (`TS` is both `typescript` and `tsx`), so the prefix cannot be inverted.
  rule_languages : Map[String, String]
}

///|
/// The rule id -> language map of a rule pack.
pub fn language_map(rules : Array[@rule.Rule]) -> Map[String, String] {
  let map : Map[String, String] = Map([])
  for r in rules {
    map.set(r.id, r.language)
  }
  map
}

///|
/// Per-file scan output. `skipped` is `Some("path (reason)")` when the file was
/// deliberately not analyzed.
priv struct FileScan {
  findings : Array[@core.Finding]
  raw_hits : Int32
  warnings : Array[@core.ParseWarning]
  refuted : Array[@core.RefutedFinding]
  suppressed : Array[@core.SuppressedFinding]
  skipped : String?
  bytes : Int32
  cache_hit : Bool
  /// Language id of the scanned file ("" when it was skipped).
  language : String
}

///|
/// One source file handed to the scanner: the path it will carry in the
/// report, and its text.
///
/// This is what makes the scanner usable on a backend with no filesystem: the
/// caller supplies the sources, and everything downstream is identical.
pub(all) struct Source {
  path : String
  text : String
}

///|
/// A loaded rule pack: the enabled rules plus the digest used as a cache key
/// component. The digest is over the raw bytes, so editing a rule without
/// bumping the manifest still invalidates every cache entry.
pub(all) struct RulePack {
  rules : Array[@rule.Rule]
  digest : String
}

///|
/// Build a `ScanError` from another package.
///
/// A `suberror` cannot be constructed outside the package that defines it,
/// so the packages that need to raise one ask for it here. The message is
/// the whole error: the CLI prints it and exits with code 2.
pub fn scan_error(message : String) -> ScanError {
  ScanError(message~)
}

///|
/// The rule pack EMBEDDED in the artifact.
///
/// The published WASM module runs where the pack's files are not on disk --
/// the executing module is not in `.repos/` either -- so the default pack is
/// the copy that travels inside the artifact. This is the pure way to reach
/// it, and it works on every backend.
pub fn embedded_rule_pack() -> RulePack raise ScanError {
  parse_rule_pack(@official.rules_json(), "the embedded rule pack")
}

///|
/// The taint manifest EMBEDDED in the artifact. See `embedded_rule_pack`.
pub fn embedded_taint_setup(
  rule_ids : Array[String],
  mode : @config.TaintMode,
) -> TaintSetup raise ScanError {
  parse_taint_setup(
    Some(@official.taint_json()),
    "the embedded taint manifest",
    rule_ids,
    mode,
  )
}

///|
/// Parse and validate a rule pack from its TEXT.
///
/// This is the PURE half of the rule loading. The bytes come from wherever
/// the caller got them: a file on disk on `native` and `wasm`, or the copy
/// embedded in the published artifact on every backend.
///
/// `origin` names where the text came from, and it is what the error
/// messages say -- a path on disk, or "the embedded rule pack".
pub fn parse_rule_pack(
  text : String,
  origin : String,
) -> RulePack raise ScanError {
  let parsed = @json.parse(text) catch {
    e =>
      raise ScanError(message="rules file is not valid JSON: \{origin}: \{e}")
  }
  let rules = @rule.parse_rules(parsed) catch {
    @rule.RuleError(path~, message~) =>
      raise ScanError(
        message="rules file failed schema checks: \{origin}: \{path}: \{message}",
      )
  }
  @rule.validate_rule_set(rules) catch {
    @rule.RuleError(path~, message~) =>
      raise ScanError(
        message="rules file failed rule-set checks: \{origin}: \{path}: \{message}",
      )
  }
  let enabled : Array[@rule.Rule] = []
  for r in rules {
    if r.enabled {
      enabled.push(r)
    }
  }
  { rules: enabled, digest: @source-file.sha256_hex(text), }
}

///|
/// Parse the optional taint manifest from its TEXT.
///
/// `text` is `None` when there is no manifest at all, which is the safe
/// default that keeps pre-S4b behaviour: taint analysis off. A malformed or
/// inconsistent manifest is a setup error when the user explicitly asked for
/// taint analysis.
pub fn parse_taint_setup(
  text : String?,
  origin : String,
  rule_ids : Array[String],
  mode : @config.TaintMode,
) -> TaintSetup raise ScanError {
  let prefix = @config.taint_mode_name(mode)
  if mode == @config.Off {
    // The default mode is READ-ONLY. It never fails on a manifest and never
    // changes a finding's confidence, but a valid manifest is still parsed so
    // the report can name what `--taint strict` would refute. The digest
    // carries the manifest when it is usable, so the incremental cache can
    // never replay a preview computed from different bytes.
    match text {
      None => return { spec: None, preview_spec: None, digest: prefix, }
      Some(body) => {
        let value = @json.parse(body) catch {
          _ => return { spec: None, preview_spec: None, digest: prefix, }
        }
        let spec = @taint.parse_spec(value) catch {
          _ => return { spec: None, preview_spec: None, digest: prefix, }
        }
        @taint.validate_spec(spec, rule_ids) catch {
          _ => return { spec: None, preview_spec: None, digest: prefix, }
        }
        return {
          spec: None,
          preview_spec: Some(spec),
          digest: prefix + "|" + @source-file.sha256_hex(body),
        }
      }
    }
  }
  match text {
    None => return { spec: None, preview_spec: None, digest: prefix + "|none", }
    Some(body) => {
      let value = @json.parse(body) catch {
        e =>
          raise ScanError(
            message="taint file is not valid JSON: \{origin}: \{e}",
          )
      }
      let spec = @taint.parse_spec(value) catch {
        @taint.TaintSpecError(message~) =>
          raise ScanError(
            message="taint file failed schema checks: \{origin}: \{message}",
          )
      }
      @taint.validate_spec(spec, rule_ids) catch {
        @taint.TaintSpecError(message~) =>
          raise ScanError(
            message="taint file failed validation: \{origin}: \{message}",
          )
      }
      return {
        spec: Some(spec),
        preview_spec: None,
        digest: prefix + "|" + @source-file.sha256_hex(body),
      }
    }
  }
}

///|
/// Merge an EXTRA taint manifest (`--taint-extra`) onto a parsed setup.
///
/// `extra_text` is `None` or empty when no extra manifest was given, in which
/// case the setup is returned as-is. The merged spec is validated against
/// `rule_ids` like a normal manifest; an invalid extra file is a setup error
/// in the active modes and ignored in the read-only `off` preview (the same
/// tolerance the base manifest has there). The extra bytes are appended to
/// the cache digest, so two runs with different extra manifests never replay
/// each other's cached findings.
pub fn add_taint_extra(
  setup : TaintSetup,
  rule_ids : Array[String],
  mode : @config.TaintMode,
  extra_text : String?,
  extra_origin : String,
) -> TaintSetup raise ScanError {
  let body = match extra_text {
    Some(text) => text
    None => return setup
  }
  if body.length() == 0 {
    return setup
  }
  let extra_sha = @source-file.sha256_hex(body)
  let digest = setup.digest + "|extra:" + extra_sha
  let base_spec : @taint.TaintSpec? = match setup.spec {
    Some(s) => Some(s)
    None => setup.preview_spec
  }
  if mode == @config.Off {
    // Read-only preview: an extra manifest that does not parse is ignored,
    // exactly like a base manifest that does not parse in this mode.
    let base = match base_spec {
      Some(s) => s
      None => return setup
    }
    let parsed = @json.parse(body) catch { _ => return setup }
    let extra = @taint.parse_spec(parsed) catch { _ => return setup }
    let merged = @taint.merge_spec(base, extra)
    @taint.validate_spec(merged, rule_ids) catch {
      _ => return setup
    }
    return { spec: None, preview_spec: Some(merged), digest, }
  }
  let parsed = @json.parse(body) catch {
    e =>
      raise ScanError(
        message="taint extra file is not valid JSON: \{extra_origin}: \{e}",
      )
  }
  let extra = @taint.parse_spec(parsed) catch {
    @taint.TaintSpecError(message~) =>
      raise ScanError(
        message="taint extra file failed schema checks: \{extra_origin}: \{message}",
      )
  }
  @taint.validate_spec(extra, rule_ids) catch {
    @taint.TaintSpecError(message~) =>
      raise ScanError(
        message="taint extra file failed validation: \{extra_origin}: \{message}",
      )
  }
  let base = match base_spec {
    Some(s) => s
    None => @taint.TaintSpec::{ version: "1.0.0", languages: [], }
  }
  let merged = @taint.merge_spec(base, extra)
  @taint.validate_spec(merged, rule_ids) catch {
    @taint.TaintSpecError(message~) =>
      raise ScanError(
        message="merged taint manifest failed validation: \{extra_origin}: \{message}",
      )
  }
  { spec: Some(merged), preview_spec: None, digest, }
}

///|
/// Parse + query + taint verdict + suppress, without touching the cache.
///
/// `Off` runs the analyzer only as a READ-ONLY PREVIEW when a manifest is
/// available: the verdict is recorded on the finding and the refuted audit
/// list, but the finding's confidence is forced back to `High`, so the set of
/// findings and the gate are those of a plain AST scan. `Report` lets the
/// verdict annotate confidence. `Strict` additionally prunes refuted hits and
/// records them as `pruned` in the audit list. `NotApplicable` hits are always
/// preserved.
fn analyze(
  path : String,
  spec : @lang.LanguageSpec,
  text : String,
  rules : Array[@rule.Rule],
  bytes : Int32,
  taint_spec : @taint.TaintSpec?,
  taint_mode : @config.TaintMode,
) -> FileScan {
  // The C source is PREPROCESSED before either front end reads it: the
  // macros are expanded and the directives are gone.
  //
  // Both front ends read the SAME text, so they cannot disagree about the
  // program, and the expansion keeps the line count of the file, so a
  // finding still points at the line the developer has to look at.
  //
  // MEASURED on riantr/moonbit_openssh@0.2.4: without this, 5 of the 68
  // C-family files failed to parse at all and the other 63 carried syntax
  // errors -- a macro invocation without a trailing `;` is an incomplete
  // statement, and a macro body was never read at all.
  let literate = spec.id == "moonbit" && path.to_lower().has_suffix(".mbt.md")
  let source = if spec.id == "c" {
    @cpreproc.preprocess(text)
  } else if literate {
    @source-file.literate_moonbit(text)
  } else {
    text
  }
  let parsed = @parser.parse(spec, source, path)
  // A suppression directive OUTSIDE a live fence is documentation prose,
  // not a comment in the program, so the literate source is what is read.
  let raw_suppressions = @scoring.parse_suppressions(
    if literate {
      source
    } else {
      text
    },
  )
  // Rule ids in a directive must name rules the pack knows. An unknown id is
  // reported as a warning and the whole directive is IGNORED: a typo like
  // `MB999` used to suppress every rule on the line while looking like a
  // rule-scoped directive, which hides findings silently.
  let known_rules : Map[String, Bool] = Map([])
  for rule in rules {
    known_rules.set(rule.id, true)
  }
  let suppressions : Array[@scoring.Suppression] = []
  for sup in raw_suppressions {
    let unknown : Array[String] = []
    for id in sup.rule_ids {
      if known_rules.get(id) is None && !unknown.contains(id) {
        unknown.push(id)
      }
    }
    if unknown.length() > 0 {
      for id in unknown {
        parsed.warnings.push({
          path,
          line: sup.directive_line,
          column: 1,
          message: "unknown rule id '\{id}' in sast-ignore directive; directive ignored",
        })
      }
    } else {
      suppressions.push(sup)
    }
  }
  let run = @query-engine.run_rules(parsed, rules)
  let ir_warnings : Array[@core.ParseWarning] = []
  if spec.id == "c" {
    // The C IR pass needs the MCIL front end, whose package imports a
    // process -- so it exists on `native` and `wasm` only. The scan path
    // does NOT run the platform C preprocessor. The stub
    // for the other two backends returns no hits, and the tree-sitter C
    // grammar still covers the language there.
    let (extra_hits, extra_warnings) = analyze_c(path, source, rules)
    for h in extra_hits {
      run.hits.push(h)
    }
    for w in extra_warnings {
      ir_warnings.push(w)
    }
  }
  let findings : Array[@core.Finding] = []
  let refuted : Array[@core.RefutedFinding] = []
  let suppressed_hits : Array[@core.SuppressedFinding] = []
  // The trust anchor is a fact about the FILE: a file that shows no
  // attacker input of its own has no way for an attacker's value to arrive,
  // so what enters its functions is the operator's. It is computed once
  // here, because a file is read once and then analysed hit by hit.
  let anchored = match taint_spec {
    Some(manifest) => @taint.spec_has_untrusted_source(manifest, parsed)
    None => false
  }
  for h in run.hits {
    let mut hit = h
    match
      @scoring.suppression_for(suppressions, hit.primary.line, hit.rule_id) {
      Some(sup) => {
        // A suppressed hit is not reported as a finding and not refuted into
        // the audit list, but it IS recorded: raw_hits - findings alone
        // cannot tell a suppression from a rule that never fired.
        suppressed_hits.push({
          rule_id: hit.rule_id,
          severity: hit.severity,
          primary: hit.primary,
          directive: sup.directive,
          reason: sup.reason,
        })
        continue
      }
      None => ()
    }
    let mut taint_reason = ""
    let mut taint_detail = ""
    match taint_spec {
      Some(manifest) => {
        let result = @taint.analyze_with_spec_anchored(
          parsed, hit, manifest, anchored,
        )
        hit = { ..hit, taint: result.verdict, }
        taint_reason = result.reason
        taint_detail = result.detail
        if @scoring.is_weak_verdict(result.verdict) {
          refuted.push({
            rule_id: hit.rule_id,
            severity: hit.severity,
            confidence: @scoring.confidence_from_taint(result.verdict),
            trust: result.trust,
            reason: result.reason,
            primary: hit.primary,
            message: hit.message,
            snippet: hit.snippet,
            fingerprint: @scoring.make_fingerprint(hit.rule_id, hit.snippet),
            detail: result.detail,
            pruned: taint_mode == @config.Strict,
          })
          if taint_mode == @config.Strict {
            continue
          }
        }
      }
      None => ()
    }
    let f = { ..@scoring.finding_from_hit(hit), taint_reason, taint_detail, }
    if taint_mode == @config.Off {
      // Preview only: the default scan keeps its structural baseline.
      findings.push({ ..f, confidence: @core.High, })
    } else {
      findings.push(f)
    }
  }
  let warnings = parsed.warnings
  for w in ir_warnings {
    warnings.push(w)
  }
  for fail in run.failures {
    warnings.push({
      path,
      line: 1,
      column: 1,
      message: "rule \{fail.rule_id}: \{fail.message}",
    })
  }
  {
    findings,
    raw_hits: run.hits.length().to_int(),
    warnings,
    refuted,
    suppressed: suppressed_hits,
    skipped: None,
    bytes,
    cache_hit: false,
    language: spec.id,
  }
}

///|
/// Scan sources that are ALREADY IN MEMORY.
///
/// This is the entry point for the backends with no filesystem: the same
/// rules, the same queries, the same taint verdicts and the same report
/// shape, with the sources supplied directly instead of discovered on disk.
///
/// There is no cache here: the cache is a filesystem structure, and a scan
/// over sources the caller already holds has nothing to gain from it.
pub fn scan_sources(
  config : @config.ScanConfig,
  rules : Array[@rule.Rule],
  taint_spec : @taint.TaintSpec?,
  sources : Array[Source],
  rules_digest? : String,
) -> ScanOutcome {
  let results : Array[FileScan] = []
  for source in sources {
    let spec = match @lang.spec_by_path(source.path) {
      Some(s) => s
      None => {
        results.push({
          findings: [],
          raw_hits: 0,
          warnings: [],
          refuted: [],
          suppressed: [],
          skipped: Some("\{source.path} (unregistered-language)"),
          bytes: 0,
          cache_hit: false,
          language: "",
        })
        continue
      }
    }
    let bytes = @source-file.byte_len(source.text)
    results.push(
      analyze(
        source.path,
        spec,
        source.text,
        rules,
        bytes,
        taint_spec,
        config.taint_mode,
      ),
    )
  }
  let digest = match rules_digest {
    Some(d) => d
    None => ""
  }
  aggregate(results, [], rules.length(), false, language_map(rules), digest)
}

///|
fn cmp_str(a : String, b : String) -> Int32 {
  a[:].lexical_compare(b[:]).to_int()
}

///|
fn cmp_i32(a : Int32, b : Int32) -> Int32 {
  if a < b {
    -1
  } else if a > b {
    1
  } else {
    0
  }
}

///|
fn compare_warnings(a : @core.ParseWarning, b : @core.ParseWarning) -> Int32 {
  let by_path = cmp_str(a.path, b.path)
  if by_path != 0 {
    return by_path
  }
  let by_line = cmp_i32(a.line, b.line)
  if by_line != 0 {
    return by_line
  }
  cmp_i32(a.column, b.column)
}

///|
/// Total order over suppressed-hit audit records.
fn compare_suppressed(
  a : @core.SuppressedFinding,
  b : @core.SuppressedFinding,
) -> Int32 {
  let by_path = cmp_str(a.primary.path, b.primary.path)
  if by_path != 0 {
    return by_path
  }
  let by_line = cmp_i32(a.primary.line, b.primary.line)
  if by_line != 0 {
    return by_line
  }
  let by_col = cmp_i32(a.primary.column, b.primary.column)
  if by_col != 0 {
    return by_col
  }
  let by_rule = cmp_str(a.rule_id, b.rule_id)
  if by_rule != 0 {
    return by_rule
  }
  let by_directive = cmp_str(a.directive, b.directive)
  if by_directive != 0 {
    return by_directive
  }
  cmp_str(a.reason, b.reason)
}

///|
/// Total order over refuted findings: path, line, column, rule_id,
/// fingerprint, reason.
fn compare_refuted(a : @core.RefutedFinding, b : @core.RefutedFinding) -> Int32 {
  let by_path = cmp_str(a.primary.path, b.primary.path)
  if by_path != 0 {
    return by_path
  }
  let by_line = cmp_i32(a.primary.line, b.primary.line)
  if by_line != 0 {
    return by_line
  }
  let by_col = cmp_i32(a.primary.column, b.primary.column)
  if by_col != 0 {
    return by_col
  }
  let by_rule = cmp_str(a.rule_id, b.rule_id)
  if by_rule != 0 {
    return by_rule
  }
  let by_fp = cmp_str(a.fingerprint, b.fingerprint)
  if by_fp != 0 {
    return by_fp
  }
  cmp_str(a.reason, b.reason)
}

///|
/// Fold the per-file results into the final report.
///
/// The ordering happens HERE and not during the scan, so the order in which
/// the files were processed -- which depends on the task schedule -- can
/// never leak into the output.
fn aggregate(
  results : Array[FileScan],
  skipped : Array[String],
  rule_count : Int32,
  cache : Bool,
  rule_languages : Map[String, String],
  rules_digest : String,
) -> ScanOutcome {
  let findings : Array[@core.Finding] = []
  let warnings : Array[@core.ParseWarning] = []
  let all_refuted : Array[@core.RefutedFinding] = []
  let all_suppressed : Array[@core.SuppressedFinding] = []
  let mut raw_hits : Int32 = 0
  let mut bytes_scanned : Int32 = 0
  let mut scanned : Int32 = 0
  let mut cache_hits : Int32 = 0
  let mut cache_misses : Int32 = 0
  let lang_order : Array[String] = []
  let lang_counts : Map[String, Int32] = Map([])
  for fs in results {
    for f in fs.findings {
      findings.push(f)
    }
    for w in fs.warnings {
      warnings.push(w)
    }
    for r in fs.refuted {
      all_refuted.push(r)
    }
    for s in fs.suppressed {
      all_suppressed.push(s)
    }
    match fs.skipped {
      Some(s) => skipped.push(s)
      None => {
        scanned += 1
        bytes_scanned += fs.bytes
        raw_hits += fs.raw_hits
        if fs.language.length() > 0 {
          match lang_counts.get(fs.language) {
            Some(n) => lang_counts.set(fs.language, n + 1)
            None => {
              lang_counts.set(fs.language, 1)
              lang_order.push(fs.language)
            }
          }
        }
        // Cache statistics only exist when the cache does: a non-incremental
        // scan must not report every file as a miss.
        if cache {
          if fs.cache_hit {
            cache_hits += 1
          } else {
            cache_misses += 1
          }
        }
      }
    }
  }
  let scanned_by_language : Array[(String, Int32)] = []
  for lang in lang_order {
    scanned_by_language.push((lang, lang_counts.get(lang).unwrap()))
  }
  scanned_by_language
  .mut_view()
  .sort_by(fn(a, b) {
    if a.1 != b.1 {
      return if a.1 > b.1 { -1 } else { 1 }
    }
    a.0[:].lexical_compare(b.0[:]).to_int()
  })
  warnings.mut_view().sort_by(compare_warnings)
  skipped.sort_by_key(fn(s) { s })
  let finalized = @scoring.finalize_findings(findings, raw_hits)
  // A non-pruned refuted entry is the audit record of a REPORTED weak finding:
  // if dedupe picked a stronger representative for the same
  // `(path, fingerprint)`, or the finding disappeared, the entry goes too.
  // Pruned entries (`--taint strict`) were never findings and always stay.
  let weak_keys : Map[String, Bool] = Map([])
  for f in finalized.findings {
    if @scoring.is_weak_verdict(f.taint_verdict) {
      weak_keys.set(f.primary.path + "\u{0}" + f.fingerprint, true)
    }
  }
  let kept_refuted : Array[@core.RefutedFinding] = []
  for r in all_refuted {
    let keep = if r.pruned {
      true
    } else {
      match weak_keys.get(r.primary.path + "\u{0}" + r.fingerprint) {
        Some(_) => true
        None => false
      }
    }
    if keep {
      kept_refuted.push(r)
    }
  }
  kept_refuted.mut_view().sort_by(compare_refuted)
  let refuted_unique : Array[@core.RefutedFinding] = []
  let seen_refuted : Map[String, Bool] = Map([])
  for r in kept_refuted {
    let key = r.primary.path + "\u{0}" + r.fingerprint
    match seen_refuted.get(key) {
      Some(_) => ()
      None => {
        seen_refuted.set(key, true)
        refuted_unique.push(r)
      }
    }
  }
  all_suppressed.mut_view().sort_by(compare_suppressed)
  let suppressed_unique : Array[@core.SuppressedFinding] = []
  let seen_suppressed : Map[String, Bool] = Map([])
  for s in all_suppressed {
    let key = s.primary.path +
      "\u{0}" +
      s.primary.line.to_string() +
      "\u{0}" +
      s.primary.column.to_string() +
      "\u{0}" +
      s.rule_id +
      "\u{0}" +
      s.directive +
      "\u{0}" +
      s.reason
    match seen_suppressed.get(key) {
      Some(_) => ()
      None => {
        seen_suppressed.set(key, true)
        suppressed_unique.push(s)
      }
    }
  }
  let result : @core.ScanResult = {
    findings: finalized.findings,
    warnings,
    skipped_files: skipped,
    stats: {
      files_scanned: scanned,
      files_skipped: skipped.length().to_int(),
      bytes_scanned,
      raw_hits: finalized.stats.raw_hits,
      duration_ms: 0,
    },
    refuted_findings: refuted_unique,
    suppressed_findings: suppressed_unique,
    baseline_suppressed: 0,
  }
  {
    result,
    rule_count,
    cache_hits,
    cache_misses,
    rules_digest,
    scanned_by_language,
    rule_languages,
  }
}
