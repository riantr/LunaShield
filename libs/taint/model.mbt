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
/// A caller-supplied value whose trust the analysis CANNOT decide: the
/// parameter of an exported function in a file that shows no untrusted source
/// of its own. The caller may be an HTTP handler in another file and pass
/// attacker input (untrusted) or be the program's own entry point (operator);
/// the intra-file analysis cannot tell which, so it reports `unresolved`
/// instead of claiming the flow is safe.
pub const TRUST_UNKNOWN : String = "unknown"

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
  /// What the PARAMETER of an exported function is worth: `unknown` (the
  /// default), `operator`, or `untrusted`.
  ///
  /// The engine cannot see a caller in another file, so the safe default is
  /// `unknown`: an exported function's parameter at an untrusted-only sink is
  /// `unresolved` rather than refuted. A repository whose exported helpers are
  /// local-tool entry points (every caller passes a configuration path) can
  /// declare `operator` in `taint.json` or `--taint-extra` to say the trust
  /// boundary is the process itself; `untrusted` says the exported functions
  /// are the attacker-facing boundary.
  exported_param_trust : String?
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
/// Stable reason codes for a taint verdict. The audit list in reports uses
/// these words, so they are part of the report contract rather than prose.
pub const REASON_NOT_APPLICABLE : String = "not-applicable"

///|
pub const REASON_CONFIRMED : String = "confirmed"

///|
pub const REASON_NO_SOURCE : String = "no-source"

///|
pub const REASON_OPERATOR_TRUST : String = "operator-trust"

///|
pub const REASON_SANITIZED : String = "sanitized"

///|
/// Neither confirmed nor refuted: an exported function's parameter reaches a
/// sink that demands an untrusted source, and the file has no untrusted
/// source of its own. Kept by `--taint strict` (confidence `medium`).
pub const REASON_UNRESOLVED : String = "unresolved-input"

///|
/// Neither confirmed nor refuted: a call that checks the sink's value inside
/// the condition of an `if` whose body leaves the function (`if !guard(x) {
/// return }`) sits between the source and the sink, and the manifest does not
/// declare that call as a sanitizer. Kept by `--taint strict` (confidence
/// `medium`), like `unresolved-input`, because the engine cannot tell a real
/// validation from a check that does not clear the flow.
///
/// MEASURED on riantr/LunaPack: `launcher.mbt:638` starts `@process.run(
/// program, ...)` after `if !program_matches(m, program) { ... exit_with(1);
/// return }`, where `program_matches` reads the file back and compares its
/// checksum with the package. The engine called the flow `confirmed`.
pub const REASON_UNMODELLED_GUARD : String = "unmodelled-guard"

///|
/// Trust class when no source reached the sink at all.
pub const TRUST_NONE : String = "none"

///|
/// Verdict plus the locations that produced it (used by SARIF `codeFlows` in S5).
pub(all) struct TaintResult {
  verdict : @core.TaintVerdict
  source : @core.SourceLoc?
  sanitizer : @core.SourceLoc?
  /// Human-readable reason, kept stable for tests and future report fields.
  detail : String
  /// Stable reason code: `not-applicable`, `confirmed`, `no-source`,
  /// `operator-trust`, `sanitized` or `unresolved-input`.
  reason : String
  /// WHO controlled the value that reached the sink: `untrusted`, `operator`,
  /// `unknown` or `none`. The audit list reports it next to the reason.
  trust : String
}

///|
pub fn no_opinion(detail : String) -> TaintResult {
  {
    verdict: NotApplicable,
    source: None,
    sanitizer: None,
    detail,
    reason: REASON_NOT_APPLICABLE,
    trust: TRUST_NONE,
  }
}
