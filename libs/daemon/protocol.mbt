// NDJSON wire protocol for the resident scan daemon.
//
// One request per line, one response per line, both compact JSON. The request
// mirrors the `scan` CLI options so a client can issue the same scan it would
// run as a subprocess, but inside a process whose grammar/query caches stay
// warm. All paths are interpreted relative to the daemon process — clients
// should send absolute paths (or share a working directory) to be explicit.
//
// Determinism contract: response key order is fixed by struct declaration and
// report texts are produced by the same reporters as the CLI. No timestamps,
// no absolute-path rewriting, no client metadata beyond the echoed `id`.

///|
pub const DEFAULT_ADDR : String = "127.0.0.1:49311"

///|
pub const PROTOCOL_VERSION : String = "1"

///|
#derive(@json.ToJson)
pub(all) struct ReportPayload {
  format : String
  text : String
  file_name : String?
}

///|
#derive(@json.ToJson)
pub(all) struct DaemonStats {
  /// Number of grammar tables materialized so far in this process.
  grammar_loads : Int32
  /// Number of tree-sitter Query compilations so far in this process.
  query_compiles : Int32
}

///|
#derive(@json.ToJson)
pub(all) struct DaemonResponse {
  id : String
  ok : Bool
  /// Mirrors the CLI: 0 clean, 1 gate hit, 2 config/rule error, 3 scan failure.
  exit_code : Int32
  error : String
  reports : Array[ReportPayload]
  rule_count : Int32
  cache_hits : Int32
  cache_misses : Int32
  stats : DaemonStats
}

///|
pub fn error_response(id : String, message : String) -> DaemonResponse {
  DaemonResponse::{
    id,
    ok: false,
    exit_code: 2,
    error: message,
    reports: [],
    rule_count: 0,
    cache_hits: 0,
    cache_misses: 0,
    stats: { grammar_loads: 0, query_compiles: 0, },
  }
}

///|
fn field(obj : Map[String, @json.Json], key : String) -> @json.Json? {
  obj.get(key)
}

///|
fn str_field(
  obj : Map[String, @json.Json],
  key : String,
  default : String,
) -> String {
  match field(obj, key) {
    Some(@json.String(s)) => s
    None => default
    _ => default
  }
}

///|
fn bool_field(
  obj : Map[String, @json.Json],
  key : String,
  default : Bool,
) -> Bool {
  match field(obj, key) {
    Some(@json.True) => true
    Some(@json.False) => false
    None => default
    _ => default
  }
}

///|
fn int_field(
  obj : Map[String, @json.Json],
  key : String,
  default : Int32,
) -> Int32 {
  match field(obj, key) {
    Some(@json.Number(n, ..)) if n == n.floor() => n.to_int()
    None => default
    _ => default
  }
}

///|
fn str_array_field(
  obj : Map[String, @json.Json],
  key : String,
  default : Array[String],
) -> Array[String] {
  match field(obj, key) {
    Some(@json.Array(arr)) => {
      let out : Array[String] = []
      for item in arr {
        match item {
          @json.String(s) => out.push(s)
          _ => ()
        }
      }
      if out.length() > 0 {
        out
      } else {
        default
      }
    }
    None => default
    _ => default
  }
}

///|
fn parse_shard(s : String) -> (Int32, Int32)? {
  let parts = match s.find("/") {
    Some(i) => [s[:i].to_owned(), s[i + 1:].to_owned()]
    None => return None
  }
  let a = parts[0].trim()
  let b = parts[1].trim()
  guard a.length() > 0 && b.length() > 0 else { return None }
  let mut index = 0
  let mut total = 0
  for c in a {
    guard c >= '0' && c <= '9' else { return None }
    index = index * 10 + (c.to_uint().reinterpret_as_int() - 48)
  }
  for c in b {
    guard c >= '0' && c <= '9' else { return None }
    total = total * 10 + (c.to_uint().reinterpret_as_int() - 48)
  }
  guard total >= 1 && index < total else { return None }
  Some((index, total))
}

///|
/// Decode one request line into a scan configuration plus the options the
/// reporter layer needs. Unknown fields are ignored, matching JSON tolerance
/// elsewhere in the product; malformed known fields fall back to defaults.
pub fn parse_request(
  text : String,
) -> (String, @config.ScanConfig, Array[String], String)? {
  let value = @json.parse(text) catch { _ => return None }
  guard value is @json.Object(obj) else { return None }
  let id = str_field(obj, "id", "")
  let root = str_field(obj, "root", "")
  let mut cfg = @config.default_config(root)
  let langs = str_array_field(obj, "langs", cfg.langs)
  let rules_path = str_field(obj, "rules", cfg.rules_path)
  let formats = str_array_field(obj, "format", cfg.formats)
  let fail_on = match @config.parse_fail_on(str_field(obj, "fail_on", "high")) {
    Some(f) => f
    None => @config.Threshold(@core.High)
  }
  let taint = match
    @config.parse_taint_mode(str_field(obj, "taint", "strict")) {
    Some(t) => t
    None => @config.Strict
  }
  let min_confidence = match
    @core.confidence_from_string(str_field(obj, "fail_on_confidence", "low")) {
    Some(c) => c
    None => @core.Low
  }
  let shard = match parse_shard(str_field(obj, "shard", "0/1")) {
    Some((i, n)) => (i, n)
    None => (0, 1)
  }
  cfg = {
    ..cfg,
    langs,
    rules_path,
    formats,
    fail_on,
    min_confidence,
    taint_mode: taint,
    shard_index: shard.0,
    shard_total: shard.1,
    ignore_patterns: str_array_field(obj, "ignore", []),
    max_concurrency: int_field(obj, "max_concurrency", 0),
    incremental: bool_field(obj, "incremental", false),
    cache_dir: str_field(obj, "cache_dir", cfg.cache_dir),
    fast_cache: bool_field(obj, "fast_cache", false),
    max_bytes: int_field(obj, "max_bytes", cfg.max_bytes),
    include_tests: bool_field(obj, "include_tests", false),
    taint_extra_path: str_field(obj, "taint_extra", ""),
  }
  let baseline = str_field(obj, "baseline", "")
  Some((id, cfg, formats, baseline))
}

///|
/// Compare the current line against a baseline supplied inline as JSON report
/// text. `None` means the baseline text is not a LunaShield JSON report.
fn apply_baseline(
  result : @core.ScanResult,
  baseline_text : String,
) -> @core.ScanResult? {
  if baseline_text.length() == 0 {
    return Some(result)
  }
  let fingerprints = match @core.parse_baseline_fingerprints(baseline_text) {
    Some(f) => f
    None => return None
  }
  Some(@core.keep_new(@core.mark_baseline(result, fingerprints)))
}

///|
fn error_response_ex(
  id : String,
  message : String,
  code : Int32,
) -> DaemonResponse {
  DaemonResponse::{
    id,
    ok: false,
    exit_code: code,
    error: message,
    reports: [],
    rule_count: 0,
    cache_hits: 0,
    cache_misses: 0,
    stats: { grammar_loads: 0, query_compiles: 0, },
  }
}

///|
/// Execute one parsed request. This is the shared hot path: unlike spawning a
/// fresh `scan` process, the grammar and Query caches remain resident between
/// calls, so repeated scans only pay for discovery, I/O and query execution.
pub async fn handle_request(text : String) -> DaemonResponse {
  let parsed = match parse_request(text) {
    Some(p) => p
    None => return error_response("", "invalid request JSON")
  }
  let (id, cfg, formats, baseline_text) = parsed
  if cfg.root.length() == 0 {
    return error_response(id, "root is required")
  }
  for f in formats {
    guard @report.reporter_for(f) is Some(_) else {
      return error_response(
        id,
        "unknown format '\{f}', expected \{@report.supported_formats().join(",")}",
      )
    }
  }
  let outcome = @orchestrator.scan(cfg) catch {
    @orchestrator.ScanError(message~) => return error_response(id, message)
    e => return error_response_ex(id, "scan failed: \{e}", 3)
  }
  let result = match apply_baseline(outcome.result, baseline_text) {
    Some(r) => r
    None =>
      return error_response(id, "baseline is not a LunaShield JSON report")
  }
  let reports : Array[ReportPayload] = []
  let mut gate_findings = 0
  for f in result.findings {
    if @config.meets_fail_on(cfg, f.severity) &&
      @config.meets_min_confidence(cfg, f.confidence) {
      gate_findings += 1
    }
  }
  let gated = gate_findings > 0
  let manifest = if cfg.root.has_suffix("/") || cfg.root.has_suffix("\\") {
    cfg.root + "moon.mod"
  } else {
    cfg.root + "/moon.mod"
  }
  let manifest_text : String = @fs.read_text(manifest) catch { _ => "" }
  let tree_version = @report.moon_mod_version(manifest_text)
  let fail_on = match cfg.fail_on {
    Never => "never"
    Threshold(sev) => @core.severity_name(sev)
  }
  // The daemon knows the root it was asked to scan, so its Markdown report
  // names the same target the CLI's would. It resolves NOTHING -- the client
  // named a tree, and the tree is scanned where it stands -- so there is no
  // version to pin.
  let ctx : @report.ReportContext = {
    target: cfg.root,
    source_root: cfg.root,
    resolved_version: "",
    pinning: @report.LocalPath,
    rule_pack: if cfg.rules_path.length() > 0 {
      cfg.rules_path
    } else {
      "embedded in the artifact"
    },
    taint_mode: @config.taint_mode_name(cfg.taint_mode),
    rule_languages: outcome.rule_languages,
    rule_count: outcome.rule_count,
    rules_sha256: outcome.rules_digest,
    tree_version,
    scanned_by_language: outcome.scanned_by_language,
    gate_fail_on: fail_on,
    gate_min_confidence: @core.confidence_name(cfg.min_confidence),
    gate_findings,
    gate_fired: gated,
    reproduce: "scan " +
    cfg.root +
    " --format markdown --taint " +
    @config.taint_mode_name(cfg.taint_mode) +
    " --fail-on " +
    fail_on +
    " --fail-on-confidence " +
    @core.confidence_name(cfg.min_confidence),
    invocation: "",
    list_skipped: false,
    show_refuted: false,
  }
  // Same canonical order as the CLI, independent of the request's CSV order.
  for fmt in @report.supported_formats() {
    let mut selected = false
    for f in formats {
      if f == fmt {
        selected = true
      }
    }
    if !selected {
      continue
    }
    match @report.reporter_for(fmt) {
      None => ()
      Some(rep) => {
        let payload = ReportPayload::{
          format: fmt,
          text: rep.render(result, ctx),
          file_name: rep.file_name(),
        }
        reports.push(payload)
      }
    }
  }
  DaemonResponse::{
    id,
    ok: true,
    exit_code: if gated {
      1
    } else {
      0
    },
    error: "",
    reports,
    rule_count: outcome.rule_count,
    cache_hits: outcome.cache_hits,
    cache_misses: outcome.cache_misses,
    stats: {
      grammar_loads: @lang.grammar_loads(),
      query_compiles: @queryengine.query_compiles(),
    },
  }
}

///|
pub fn response_json(response : DaemonResponse) -> String {
  @json.to_json(response).stringify()
}

///|
/// A `shutdown` request is the only non-scan command. It is handled by the
/// server loop before `handle_request`, so it never reaches the analyzer.
pub fn is_shutdown(text : String) -> Bool {
  let value = @json.parse(text) catch { _ => return false }
  if value is @json.Object(obj) {
    match obj.get("command") {
      Some(@json.String(s)) => s == "shutdown"
      _ => false
    }
  } else {
    false
  }
}
