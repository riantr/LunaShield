///|
/// Finding severity, ordered from most to least severe.
#derive(Debug, Eq)
pub(all) enum Severity {
  Critical
  High
  Medium
  Low
  Info
}

///|
/// Confidence of a finding. AST-only matches are always `High` in the MVP.
#derive(Debug, Eq)
pub(all) enum Confidence {
  High
  Medium
  Low
}

///|
/// A single source location. `line` and `column` are 1-based.
#derive(Debug, Eq)
pub(all) struct SourceLoc {
  path : String
  line : Int32
  column : Int32
  byte_offset : Int32
}

///|
/// A security finding produced by the analyzer.
#derive(Debug, Eq)
pub(all) struct Finding {
  rule_id : String
  severity : Severity
  confidence : Confidence
  cwe : Array[Int32]
  owasp : Array[String]
  primary : SourceLoc
  related : Array[SourceLoc]
  message : String
  snippet : String
  fingerprint : String
  /// Relation to an optional baseline scan. `NotCompared` when no baseline was
  /// supplied, so existing reports stay byte-for-byte unchanged.
  baseline_state : BaselineState
  /// Verdict of the optional taint stage. `NotApplicable` when taint analysis
  /// did not run or the rule is not a taint sink; in `--taint report` /
  /// `strict` this is the verdict that produced `confidence`.
  taint_verdict : TaintVerdict
  /// Stable reason code of the verdict: `confirmed`, `no-source`,
  /// `operator-trust`, `sanitized`, `unresolved-input`, `unmodelled-guard`
  /// or `not-applicable` (empty when the taint stage did not run). An
  /// `unresolved` confidence is either `unresolved-input` (an exported
  /// parameter reaches an untrusted-only sink) or `unmodelled-guard` (a guard
  /// between source and sink is not declared as a sanitizer).
  taint_reason : String
  /// Human-readable derivation of the verdict, including the annotation hint
  /// for an unmodelled guard, e.g. `declare it in taint.json sanitizers
  /// (callee_contains: "program_matches") to clear this flow`.
  taint_detail : String
}

///|
/// A hit the taint analysis refuted. This is the audit record behind
/// `refuted_findings`: in `--taint strict` it describes what was PRUNED; in
/// `--taint report` and in the read-only default preview it describes what
/// would be pruned (`pruned == false` in those modes).
#derive(Debug, Eq)
pub(all) struct RefutedFinding {
  rule_id : String
  severity : Severity
  /// The confidence the hit carries before strict pruning (`low` for a
  /// refuted taint verdict).
  confidence : Confidence
  /// WHO controlled the value that reached the sink: `untrusted`, `operator`
  /// or `none` when no source reached it.
  trust : String
  /// Stable reason code: `no-source`, `operator-trust` or `sanitized`.
  reason : String
  primary : SourceLoc
  message : String
  snippet : String
  fingerprint : String
  detail : String
  /// True when `--taint strict` dropped the hit; false when it is still
  /// reported (or only previewed by the default `off` mode).
  pruned : Bool
}

///|
/// SARIF-compatible baseline relation (P2-S5). Set only when `--baseline` is used.
#derive(Debug, Eq)
pub(all) enum BaselineState {
  NotCompared
  New
  Unchanged
}

///|
/// Verdict of the optional taint stage (P2). Lives in the model because it is
/// carried on every `RawHit`; `libs/taint` only decides the value.
#derive(Debug, Eq)
pub(all) enum TaintVerdict {
  Confirmed
  Sanitized
  NoSource
  /// The engine could neither confirm nor refute the flow: the sink
  /// receives a parameter of an exported function and the file shows no
  /// untrusted source of its own. The caller may pass attacker input, so
  /// `--taint strict` keeps the hit (unlike `Sanitized` / `NoSource`, which
  /// are refuted and pruned).
  Unresolved
  NotApplicable
}

///|
/// Stable lowercase name, used in reports and tests.
pub fn verdict_name(v : TaintVerdict) -> String {
  match v {
    Confirmed => "confirmed"
    Sanitized => "sanitized"
    NoSource => "no-source"
    Unresolved => "unresolved"
    NotApplicable => "not-applicable"
  }
}

///|
/// Parse a lowercase taint verdict name from report or cached JSON. `None` for
/// unknown values so callers can fall back deliberately.
pub fn taint_verdict_from_string(s : String) -> TaintVerdict? {
  match s {
    "confirmed" => Some(Confirmed)
    "sanitized" => Some(Sanitized)
    "no-source" => Some(NoSource)
    "unresolved" => Some(Unresolved)
    "not-applicable" => Some(NotApplicable)
    _ => None
  }
}

///|
/// A rule match that satisfied every predicate, produced by `query-engine` and
/// consumed by `scoring`. Defined here so `scoring` can finish a Finding without
/// depending on the execution layer.
pub(all) struct RawHit {
  rule_id : String
  /// Language key of the file the hit came from (`javascript`, ...), needed by
  /// the taint stage to pick a manifest block.
  language : String
  severity : Severity
  cwe : Array[Int32]
  owasp : Array[String]
  message : String
  primary : SourceLoc
  snippet : String
  captures : Map[String, String]
  /// Taint verdict; `NotApplicable` until the taint stage runs (P2-S4b).
  taint : TaintVerdict
}

///|
/// A hit an inline suppression directive removed from the findings.
///
/// `directive` is the trimmed source line carrying the directive and
/// `reason` is the optional text after `--`. Keeping the raw directive lets a
/// reviewer see a typo that silently changed what was suppressed.
#derive(Debug, Eq)
pub(all) struct SuppressedFinding {
  rule_id : String
  severity : Severity
  primary : SourceLoc
  directive : String
  reason : String
}

///|
/// A recoverable parse-time problem. Does not abort the scan.
#derive(Debug, Eq)
pub(all) struct ParseWarning {
  path : String
  line : Int32
  column : Int32
  message : String
}

///|
/// Counters collected during a scan.
#derive(Debug, Eq)
pub(all) struct ScanStats {
  files_scanned : Int32
  files_skipped : Int32
  bytes_scanned : Int32
  raw_hits : Int32
  duration_ms : Int32
}

///|
/// Complete result of a scan: sorted, deduplicated findings plus diagnostics.
#derive(Debug, Eq)
pub(all) struct ScanResult {
  findings : Array[Finding]
  warnings : Array[ParseWarning]
  skipped_files : Array[String]
  stats : ScanStats
  /// The audit list of hits the taint analysis refuted. Sorted canonically
  /// and deduplicated by `(path, fingerprint)`, like `findings`.
  refuted_findings : Array[RefutedFinding]
  /// Hits removed by an inline `sast-ignore` directive, with the directive
  /// that removed them. A suppressed hit is NOT a finding, but it must not
  /// vanish without a trace: a typo in a directive can hide a finding, so the
  /// record names the rule and the directive.
  suppressed_findings : Array[SuppressedFinding]
  /// Findings an earlier `--baseline` report suppressed. Zero when no
  /// baseline was supplied.
  baseline_suppressed : Int32
}

///|
/// Numeric rank used by the `--fail-on` gate. Larger means more severe.
pub fn severity_rank(s : Severity) -> Int32 {
  match s {
    Critical => 5
    High => 4
    Medium => 3
    Low => 2
    Info => 1
  }
}

///| Parse a lowercase severity string from rule/config JSON.

///|
/// Returns `None` for unknown values so callers can report a precise error.
pub fn severity_from_string(s : String) -> Severity? {
  match s {
    "critical" => Some(Critical)
    "high" => Some(High)
    "medium" => Some(Medium)
    "low" => Some(Low)
    "info" => Some(Info)
    _ => None
  }
}

///|
/// Stable lowercase name used in reports and rule JSON.
pub fn severity_name(s : Severity) -> String {
  match s {
    Critical => "critical"
    High => "high"
    Medium => "medium"
    Low => "low"
    Info => "info"
  }
}

///|
/// Stable lowercase serialization for Severity (report DTO contract).
pub impl @json.ToJson for Severity with fn to_json(self) -> @json.Json {
  @json.Json::string(severity_name(self))
}

///|
/// Parse a lowercase confidence string from config/report/cached JSON.
/// `None` for unknown values so callers can fall back deliberately.
pub fn confidence_from_string(s : String) -> Confidence? {
  match s {
    "high" => Some(High)
    "medium" => Some(Medium)
    "low" => Some(Low)
    _ => None
  }
}

///|
/// Stable lowercase name used in reports and cached entries.
pub fn confidence_name(c : Confidence) -> String {
  match c {
    High => "high"
    Medium => "medium"
    Low => "low"
  }
}

///|
/// Stable lowercase serialization for Confidence.
pub impl @json.ToJson for Confidence with fn to_json(self) -> @json.Json {
  @json.Json::string(confidence_name(self))
}
