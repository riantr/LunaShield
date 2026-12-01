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

///|
/// The path relative to the working directory, when it is under it.
///
/// The report names the tree it read, and an ABSOLUTE path would make the
/// report differ from machine to machine: two runs of the same scan on two
/// machines would produce different bytes, and the report is supposed to be
/// reproducible. A path that is NOT under the working directory is left alone
/// -- there is no relative form of it that would mean anything.
///
/// THE COMPARISON IS SEPARATOR-INSENSITIVE AND THE RESULT IS POSIX. On Windows
/// the working directory comes back with backslashes (`D:\work`) while the tree
/// fetched under it is joined with forward slashes (`D:\work/.repos/x/1.0`), and
/// a user may type either separator -- so a comparison that wanted one exact
/// spelling would let the absolute prefix through. The relative form comes out
/// with forward slashes, like every other path in the report.
///
/// THE BOUNDARY HAS TO BE A SEPARATOR. `/home/me/proj` is not the parent of
/// `/home/me/project2`: a prefix that merely starts with the same letters is
/// not a path under the working directory, and stripping it would produce a
/// relative path that points somewhere else entirely.
pub fn relativize_path(path : String, cwd : String) -> String {
  if cwd.length() == 0 {
    return path
  }
  let p = path.replace_all(old="\\", new="/")
  let c = cwd.replace_all(old="\\", new="/")
  if p.length() <= c.length() {
    return path
  }
  if !p.has_prefix(c) {
    return path
  }
  let rest = p[c.length():]
  if rest.length() == 0 {
    return path
  }
  if rest.has_prefix("/") {
    return rest[1:].to_owned()
  }
  // The working directory ended in a separator, so the boundary is the
  // separator that is already there and `rest` is the relative path.
  if c.has_suffix("/") {
    return rest.to_owned()
  }
  path
}
