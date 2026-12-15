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
  digest : String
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
  skipped : String?
  bytes : Int32
  cache_hit : Bool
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
    return { spec: None, digest: prefix, }
  }
  match text {
    None => return { spec: None, digest: prefix + "|none", }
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
      {
        spec: Some(spec),
        digest: prefix + "|" + @source-file.sha256_hex(body),
      }
    }
  }
}

///|
/// Parse + query + taint verdict + suppress, without touching the cache.
/// `Off` never calls the analyzer: every hit stays `NotApplicable`, so the
/// pre-S4b output is reproduced exactly. `Strict` drops only verdicts the
/// analyzer actively refuted; `NotApplicable` findings are always preserved.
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
  let suppressions = @scoring.parse_suppressions(
    if literate {
      source
    } else {
      text
    },
  )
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
    if taint_mode != @config.Off {
      match taint_spec {
        Some(manifest) => {
          let result = @taint.analyze_with_spec_anchored(
            parsed, hit, manifest, anchored,
          )
          hit = { ..hit, taint: result.verdict, }
        }
        None => ()
      }
    }
    if taint_mode == @config.Strict && @scoring.is_weak_verdict(hit.taint) {
      continue
    }
    if !@scoring.is_hit_suppressed(suppressions, hit.primary.line, hit.rule_id) {
      findings.push(@scoring.finding_from_hit(hit))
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
    skipped: None,
    bytes,
    cache_hit: false,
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
          skipped: Some("\{source.path} (unregistered-language)"),
          bytes: 0,
          cache_hit: false,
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
  aggregate(results, [], rules.length(), false, language_map(rules))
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
) -> ScanOutcome {
  let findings : Array[@core.Finding] = []
  let warnings : Array[@core.ParseWarning] = []
  let mut raw_hits : Int32 = 0
  let mut bytes_scanned : Int32 = 0
  let mut scanned : Int32 = 0
  let mut cache_hits : Int32 = 0
  let mut cache_misses : Int32 = 0
  for fs in results {
    for f in fs.findings {
      findings.push(f)
    }
    for w in fs.warnings {
      warnings.push(w)
    }
    match fs.skipped {
      Some(s) => skipped.push(s)
      None => {
        scanned += 1
        bytes_scanned += fs.bytes
        raw_hits += fs.raw_hits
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
  warnings.mut_view().sort_by(compare_warnings)
  skipped.sort_by_key(fn(s) { s })
  let finalized = @scoring.finalize_findings(findings, raw_hits)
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
  }
  { result, rule_count, cache_hits, cache_misses, rule_languages, }
}
