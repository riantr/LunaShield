// The acquisition context of a run: what was asked for, what was actually
// read, and with which rules.
//
// It is a PARAMETER of the reporters and not reporter state, so the same
// reporter renders two different runs without carrying anything between them.
//
// The reporters that can carry this use it; the others ignore it. That is why
// the field is a plain struct and not a part of `ScanResult`: `ScanResult` is
// what the analyzer produced, and the target the user NAMED is not a fact
// about the analysis -- it is a fact about the request.

///|
/// What the run was asked to scan, and what it actually scanned.
pub(all) struct ReportContext {
  /// The target as the user named it: a directory, a module coordinate, or
  /// "(inline sources)" when the sources came from `--source`.
  target : String
  /// Where the code was read from. Empty for an inline scan.
  source_root : String
  /// The rule pack that ran: a path, or "embedded in the artifact".
  rule_pack : String
  /// The taint mode the run used, as its stable name.
  taint_mode : String
  /// The rule id -> language map of the pack that ran. Empty when the caller
  /// does not know it; the report then says "(unknown)" instead of guessing.
  rule_languages : Map[String, String]
  /// The command that reproduces this run.
  reproduce : String
}

///|
/// A context with nothing known about the acquisition.
pub fn empty_context() -> ReportContext {
  {
    target: "(inline sources)",
    source_root: "",
    rule_pack: "embedded in the artifact",
    taint_mode: "off",
    rule_languages: Map([]),
    reproduce: "scan --format markdown --out <dir>",
  }
}

///|
/// The language a rule belongs to, or "(unknown)" when the pack did not say.
pub fn language_of(ctx : ReportContext, rule_id : String) -> String {
  match ctx.rule_languages.get(rule_id) {
    Some(lang) => lang
    None => "(unknown)"
  }
}
