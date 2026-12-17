///|
/// Immutable scan configuration. CLI parsing is added in M4; M1 defines the model
/// and defaults so downstream packages can depend on a stable shape.
#derive(Debug, Eq)
pub(all) enum FailOn {
  Never
  Threshold(@core.Severity)
}

///|
/// Taint analysis mode. `Strict` is the default: a hit the analysis refutes
/// (Sanitized / NoSource) is pruned from the findings before the gate, so a
/// default run does not report what the scanner itself refutes. `Report`
/// annotates confidence from the verdict without dropping anything; `Off` is
/// the read-only preview (findings and confidence unchanged), and remains an
/// explicit opt-out.
#derive(Debug, Eq)
pub(all) enum TaintMode {
  Off
  Report
  Strict
}

///|
pub fn parse_taint_mode(s : String) -> TaintMode? {
  match s {
    "off" => Some(Off)
    "report" => Some(Report)
    "strict" => Some(Strict)
    _ => None
  }
}

///|
/// Stable lowercase name, also used to partition the incremental cache.
pub fn taint_mode_name(mode : TaintMode) -> String {
  match mode {
    Off => "off"
    Report => "report"
    Strict => "strict"
  }
}

///|
/// The default upper bound for a single source file (8 MiB).
///
/// The limit lives HERE and not in `source-file` because this package is
/// compiled for every backend and the filesystem half of `source-file` is
/// not: a default that a configuration carries has to be readable wherever
/// the configuration is read.
pub const DEFAULT_MAX_BYTES : Int32 = 8 * 1024 * 1024

///|
pub(all) struct ScanConfig {
  root : String
  langs : Array[String]
  rules_path : String
  formats : Array[String]
  out_dir : String
  fail_on : FailOn
  /// The weakest confidence that can trip the gate. `Low` is the default, so
  /// every finding that meets `--fail-on` gates exactly as before;
  /// `--fail-on-confidence high` (and `--profile ci`) require a strong claim.
  min_confidence : @core.Confidence
  shard_index : Int32
  shard_total : Int32
  ignore_patterns : Array[String]
  max_concurrency : Int32
  incremental : Bool
  rulepack_version : String
  cache_dir : String
  taint_mode : TaintMode
  /// Trust `(size, mtime)` probes instead of hashing file contents before a
  /// cache lookup. Opt-in: mtime is not a content proof, so the default path
  /// keeps reading and hashing every file.
  fast_cache : Bool
  /// The upper bound for ONE source file. A file above it is skipped and
  /// reported as `too-large`; `--max-bytes` raises it, and the default is
  /// `DEFAULT_MAX_BYTES` (8 MiB). It was a constant in the scanner before,
  /// which meant a tree that keeps its test vectors in the source directory
  /// lost them from the scan and nothing on the command line could change
  /// that.
  max_bytes : Int32
  /// Scan test code and fixture trees too. The default is `false`: a path
  /// under a `tests` / `test` / `fixtures` / `__tests__` directory, or a file
  /// named `*_test.*` / `*.test.*` / `*.spec.*`, is skipped as `test-file`
  /// unless `--include-tests` is given. An explicit single-file target is
  /// always scanned. Test probes often open a path taken from argv on purpose,
  /// and a default run that gates on them turns every test suite into a false
  /// alarm.
  include_tests : Bool
  /// An extra taint manifest (sources / sanitizers / sinks) merged over the
  /// active one, so a repository can declare its own guard functions and
  /// trust classes without forking the official `taint.json`. Empty means
  /// none. The path is read by the CLI and its bytes are part of the cache key.
  taint_extra_path : String
}

///|
/// All registered language keys, used as the default language filter.
pub fn all_languages() -> Array[String] {
  [
    "javascript", "typescript", "tsx", "python", "java", "json", "moonbit", "csharp",
    "go", "rust", "php", "c", "cpp",
  ]
}

///|
/// Conservative defaults matching the MVP CLI contract (§6).
pub fn default_config(root : String) -> ScanConfig {
  ScanConfig::{
    root,
    langs: all_languages(),
    rules_path: "rulepacks/official",
    formats: ["console", "markdown"],
    out_dir: "",
    fail_on: Threshold(@core.High),
    min_confidence: @core.Low,
    shard_index: 0,
    shard_total: 1,
    ignore_patterns: [],
    max_concurrency: 0,
    incremental: false,
    rulepack_version: "",
    cache_dir: ".lunashield-cache",
    taint_mode: Strict,
    fast_cache: false,
    max_bytes: DEFAULT_MAX_BYTES,
    include_tests: false,
    taint_extra_path: "",
  }
}

///|
/// Parse `--fail-on` values: never|critical|high|medium|low|info.
pub fn parse_fail_on(s : String) -> FailOn? {
  if s == "never" {
    return Some(Never)
  }
  match @core.severity_from_string(s) {
    Some(sev) => Some(Threshold(sev))
    None => None
  }
}

///|
/// Whether a finding's severity meets the configured gate.
pub fn meets_fail_on(config : ScanConfig, severity : @core.Severity) -> Bool {
  match config.fail_on {
    Never => false
    Threshold(threshold) =>
      @core.severity_rank(severity) >= @core.severity_rank(threshold)
  }
}

///|
/// Rank a confidence: `High` > `Medium` > `Low`.
pub fn confidence_rank(c : @core.Confidence) -> Int32 {
  match c {
    @core.High => 2
    @core.Medium => 1
    @core.Low => 0
  }
}

///|
/// Whether a finding's confidence meets the configured gate.
pub fn meets_min_confidence(
  config : ScanConfig,
  confidence : @core.Confidence,
) -> Bool {
  confidence_rank(confidence) >= confidence_rank(config.min_confidence)
}

///|
/// Whether a shard configuration is valid (0 <= i < n, n >= 1).
pub fn valid_shard(config : ScanConfig) -> Bool {
  config.shard_total >= 1 &&
  config.shard_index >= 0 &&
  config.shard_index < config.shard_total
}

///|
/// Deterministic shard assignment: hash(relative_path) % shard_total == shard_index.
/// Uses FNV-1a over UTF-8 bytes so Linux and Windows agree.
pub fn in_shard(config : ScanConfig, relative_path : String) -> Bool {
  if config.shard_total <= 1 {
    return true
  }
  let mut hash : UInt64 = 14695981039346656037UL
  for b in @utf8.encode(relative_path) {
    hash = (hash ^ b.to_uint64()) * 1099511628211UL
  }
  (hash % config.shard_total.to_uint64()).to_int() == config.shard_index
}
