// P2-S4a: taint data model and manifest schema (interfaces frozen, analysis stubbed).
//
// Design rule: everything here is *data*. Sources/sanitizers/sinks live in
// `rulepacks/official/taint.json`, never compiled into the engine, so a rule pack
// can be audited and extended without touching MoonBit code.

///|
/// A source the ATTACKER controls: a request, a socket, a file another user
/// wrote. The default, because a source that nobody named is a source the
/// analysis cannot place.
///
/// MEASURED: the path-traversal rule fired 41 times over a 70-tree corpus and
/// all 41 were false positives. Every one of them was a value the person who
/// ran the program had named themselves -- a command-line argument, a config
/// path, a directory the tool was pointed at. The analysis had no way to say
/// so, because it treated "a value that entered a function" as untrusted by
/// definition.
pub const TRUST_UNTRUSTED : String = "untrusted"

///|
/// A source the OPERATOR controls: the command line, the environment.
///
/// The operator is the person who ran the program. Their own path is their
/// own file, and a rule that calls it an attacker's is wrong.
pub const TRUST_OPERATOR : String = "operator"

///|
/// A sink that any source may confirm: the default, and the behaviour every
/// rule had before the trust classes existed.
pub const SINK_ANY : String = "any"

///|
/// A user-controlled value that may enter a function body.
///
/// Matching is deliberately dumb in v0 (node kind + substring on the node text):
/// no regex, no dynamic code, consistent with the fixed-predicate philosophy of
/// the AST rules.
#derive(Debug, Eq, @json.ToJson, @json.FromJson)
pub(all) struct TaintSourceRule {
  /// Logical name used in reports (`http_param`, `argv`, ...).
  name : String
  /// Tree-sitter node kind the source must parse as (`member_expression`, ...).
  node_kind : String
  /// Substring the node text must contain. Empty means "any node of that kind".
  text_contains : String
  /// WHO controls the value: `untrusted` (the default) or `operator`.
  ///
  /// Absent means `untrusted`, so a manifest written before the trust classes
  /// existed reads the same way it always did.
  trust : String?
}

///|
/// A call that neutralizes taint (escaping, strict parsing, quoting).
#derive(Debug, Eq, @json.ToJson, @json.FromJson)
pub(all) struct SanitizerRule {
  /// Logical name used in reports.
  name : String
  /// Substring the callee text must contain (`escapeHtml`, `parseInt`, ...).
  callee_contains : String
}

///|
/// Declares which detection rules are taint sinks, and where in the match the
/// sink argument sits.
#derive(Debug, Eq, @json.ToJson, @json.FromJson)
pub(all) struct SinkRule {
  /// Rule id from `rules.json` (`JS001`, `PY006`, ...).
  rule_id : String
  /// Capture name holding the sink argument. Empty means "primary capture".
  capture : String
  /// WHAT a source has to be for this sink to be confirmed: `any` (the
  /// default) or `untrusted`.
  ///
  /// A path sink is the reason the two classes differ. The value that reaches
  /// `fopen` is a PATH, and the danger is that the path names somebody else's
  /// file; the operator naming their own file is not traversal. The value that
  /// reaches `eval` is a STRING that is executed, and whoever wrote it, it is
  /// executed -- so a code sink takes any source's word for it.
  ///
  /// Absent means `any`, so a manifest written before the trust classes
  /// existed reads the same way it always did.
  trust : String?
}

///|
/// Per-language taint configuration.
#derive(Debug, Eq, @json.ToJson, @json.FromJson)
pub(all) struct LanguageTaint {
  language : String
  sources : Array[TaintSourceRule]
  sanitizers : Array[SanitizerRule]
  sinks : Array[SinkRule]
}

///|
/// The whole manifest, loaded from `taint.json`.
#derive(Debug, Eq, @json.ToJson, @json.FromJson)
pub(all) struct TaintSpec {
  version : String
  languages : Array[LanguageTaint]
}

///|
/// Alias kept for callers that only import `taint`; the enum itself lives in
/// `core-model` because every `RawHit` carries one.
pub fn verdict_name(v : @core.TaintVerdict) -> String {
  @core.verdict_name(v)
}

///|
/// Verdict plus the locations that produced it (used by SARIF `codeFlows` in S5).
pub(all) struct TaintResult {
  verdict : @core.TaintVerdict
  source : @core.SourceLoc?
  sanitizer : @core.SourceLoc?
  /// Human-readable reason, kept stable for tests and future report fields.
  detail : String
}

///|
pub fn no_opinion(detail : String) -> TaintResult {
  { verdict: NotApplicable, source: None, sanitizer: None, detail, }
}
