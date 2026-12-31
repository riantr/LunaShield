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
/// The pinning sentence of a target that carries no version: a local tree.
pub const LOCAL_PATH_PINNING : String = "a local path; no version to pin"

///|
/// The pinning sentence of an inline scan: there is no tree and no version.
pub const INLINE_PINNING : String = "inline sources; no version to pin"

///|
/// How the version of the scanned tree was pinned.
///
/// This is a FACT about the run, not a sentence: the CLI says which kind of
/// pinning happened and the reporter says it in words. The split matters
/// because the version is user-supplied text -- it goes through the report's
/// escaping, and the escaping of a whole sentence is not the escaping of a
/// version inside it.
#derive(Debug, Eq)
pub(all) enum Pinning {
  /// The coordinate named its version. Nothing was resolved.
  Explicit
  /// The coordinate said `@latest`, and the run scanned what it resolved to.
  Latest
  /// The coordinate named no version, and the run scanned what it resolved
  /// to.
  Unspecified
  /// A local tree: there is no version to pin.
  LocalPath
  /// Inline sources: there is no tree and no version.
  Inline
}

///|
/// What the run was asked to scan, and what it actually scanned.
pub(all) struct ReportContext {
  /// The target as the user named it: a directory, a module coordinate, or
  /// "(inline sources)" when the sources came from `--source`.
  target : String
  /// Where the code was read from. Empty for an inline scan.
  source_root : String
  /// The version of the tree that was scanned, or "" when the target carries
  /// none -- a local tree, or inline sources.
  resolved_version : String
  /// How that version was pinned.
  pinning : Pinning
  /// The rule pack that ran: a path, or "embedded in the artifact".
  rule_pack : String
  /// The taint mode the run used, as its stable name.
  taint_mode : String
  /// The rule id -> language map of the pack that ran. Empty when the caller
  /// does not know it; the report then says "(unknown)" instead of guessing.
  rule_languages : Map[String, String]
  /// Number of enabled rules in the pack that ran.
  rule_count : Int32
  /// SHA-256 of the rule pack bytes that ran ("" when unknown).
  rules_sha256 : String
  /// Version declared by the scanned tree's `moon.mod`, when it has one. For
  /// a local path this is the only version evidence; `resolved_version` is
  /// reserved for a coordinate's pinned version.
  tree_version : String
  /// Files actually scanned, grouped by language id (largest group first,
  /// then language name).
  scanned_by_language : Array[(String, Int32)]
  /// The `--fail-on` threshold in effect, spelled as the flag spells it.
  gate_fail_on : String
  /// The `--fail-on-confidence` threshold in effect.
  gate_min_confidence : String
  /// How many findings tripped the gate.
  gate_findings : Int32
  /// Whether the gate fired (exit code 1).
  gate_fired : Bool
  /// The command that reproduces this run, with the analysis parameters that
  /// were in effect and the output directory when one was named.
  reproduce : String
  /// The argv this process received, shell-quoted with `--source` payloads
  /// masked. A launcher such as `moonx` that resolved the analyzer coordinate
  /// ran outside this process; this is what the scanner itself was handed.
  invocation : String
  /// `--list-skipped`: include the complete skipped-files list (console and
  /// JSON). Off by default so the report body is not drowned by ignored
  /// dependency/build directories.
  list_skipped : Bool
  /// `--show-refuted`: list every refuted hit in the console output.
  show_refuted : Bool
}

///|
/// A context with nothing known about the acquisition.
pub fn empty_context() -> ReportContext {
  {
    target: "(inline sources)",
    source_root: "",
    resolved_version: "",
    pinning: Inline,
    rule_pack: "embedded in the artifact",
    taint_mode: "off",
    rule_languages: Map([]),
    rule_count: 0,
    rules_sha256: "",
    tree_version: "",
    scanned_by_language: [],
    gate_fail_on: "high",
    gate_min_confidence: "low",
    gate_findings: 0,
    gate_fired: false,
    reproduce: "scan --format markdown --out <dir>",
    invocation: "",
    list_skipped: false,
    show_refuted: false,
  }
}

///|
/// The `version` field of a `moon.mod`, or "" when the text has none.
///
/// A local path has no coordinate version to pin, but its own `moon.mod`
/// often carries the package version the reader needs to identify the tree.
/// The parser is deliberately small and forgiving: leading/trailing spaces,
/// tabs and CRLF are accepted, and a line that is not `version = "..."` is
/// ignored.
pub fn moon_mod_version(text : String) -> String {
  for raw in text.split("\n") {
    let line = raw.trim().to_owned()
    if line.has_prefix("version") {
      let rest = line[7:].trim().to_owned()
      if rest.has_prefix("=") {
        let value = rest[1:].trim().to_owned()
        if value.has_prefix("\"") {
          let body = value[1:].to_owned()
          match body.find("\"") {
            Some(i) => return body[:i].to_owned()
            None => ()
          }
        }
      }
    }
  }
  ""
}

///|
/// The source root as the report prints it.
///
/// A RELATIVE path gets a `./` prefix. The prefix is what tells a reader
/// that the name is a LOCATION and not a name: `src` could be a directory
/// anywhere, and `./src` is the one in front of the reader. An ABSOLUTE path
/// already says where it is, so it is left alone -- and so is a path that
/// already carries the prefix, or that starts with `..`, because
/// `./../x` would be a worse name than `../x`.
pub fn display_root(path : String) -> String {
  if path.length() == 0 {
    return path
  }
  // A POSIX absolute path, a Windows absolute path and a UNC path all name a
  // location already.
  if path.has_prefix("/") || path.has_prefix("\\") {
    return path
  }
  // A Windows drive letter: `C:\src`.
  if path.length() >= 2 && path[1] == ':' {
    return path
  }
  if path.has_prefix("./") || path.has_prefix("../") {
    return path
  }
  "./" + path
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
