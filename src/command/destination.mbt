// WHERE THE MARKDOWN REPORT GOES.
//
// The Markdown report is always a FILE: it carries the Mermaid diagrams, and
// a diagram is worth nothing in a terminal.  With no `--out` it lands in the
// current directory -- and it must never land in the tree that was scanned.
//
// MEASURED (2026-12-12) on `riantr/moonbit_image@0.3.15`: a scan of the
// project root wrote `findings.md` (5 024 B) into that project root, and the
// file had to be deleted by hand afterwards.  Three things are wrong with
// that, and the third is the one the tool's own documentation denies:
//
//   * a scanner that WRITES into the tree it scans has changed the tree, and
//     the scan is no longer a read;
//   * the file is a new, untracked file in the user's repository;
//   * the NEXT scan reads a DIFFERENT tree -- the report is in it -- so the
//     tree's digest moves between two runs of the same code.  The tool
//     documents that two runs produce byte-identical reports, and with the
//     report inside the tree that is not true.
//
// So the report leaves the tree.  It goes to the system's TEMP directory, in
// a directory named after the tree, and STDOUT says where it went and why.
// `--out` still chooses the place, and it is the way to say "put it HERE".
//
// The comparison FOLDS CASE, because the report must not land in the tree,
// and folding case only ever moves the report further away: on a
// case-sensitive filesystem two paths that differ only in case are
// different directories, and the report goes to the temp directory instead
// of into the tree.  That is the safe direction.

///|
/// A path with the separators normalised, the `.` and `..` segments resolved
/// and no trailing separator, so that two spellings of one directory
/// compare equal.
pub fn normalize_path(path : String) -> String {
  // `replace_all`, not `replace`: `String::replace` replaces the FIRST
  // occurrence only (MEASURED: "a/b/c".replace(old="/", new="-") is "a-b/c"),
  // and a path needs every one of them.
  let raw = path.replace_all(old="\\", new="/")
  // A Windows drive letter is a PREFIX, not a segment: `C:` is not a
  // directory name, and splitting it off keeps the `:` out of the segment
  // list.
  let colon : Array[String] = []
  for seg in raw.split(":") {
    colon.push(seg.to_owned())
  }
  let mut prefix = ""
  let mut rest = raw
  if colon.length() == 2 && colon[0].length() == 1 {
    prefix = colon[0] + ":"
    rest = colon[1]
  }
  let absolute = rest.has_prefix("/")
  let parts : Array[String] = []
  for seg in rest.split("/") {
    if seg.length() == 0 || seg == "." {
      continue
    }
    if seg == ".." {
      // A `..` that has a segment to cancel cancels it, and a `..` at the
      // front of a RELATIVE path stays: there is nothing in front of it.
      if parts.length() > 0 && parts[parts.length() - 1] != ".." {
        ignore(parts.remove(parts.length() - 1))
        continue
      }
      parts.push(seg.to_owned())
      continue
    }
    parts.push(seg.to_owned())
  }
  let body = parts.join("/")
  if prefix.length() > 0 {
    prefix + "/" + body
  } else if absolute {
    "/" + body
  } else {
    body
  }
}

///|
/// The ABSOLUTE path of the tree that was scanned.
///
/// The target is whatever the user typed -- `.`, a relative directory, an
/// absolute path -- and the tree it names is where that path points, seen
/// from the working directory.
fn tree_absolute(root : String, cwd : String) -> String {
  if is_absolute(root) {
    normalize_path(root)
  } else {
    normalize_path(path_join(cwd, root))
  }
}

///|
/// Is `dir` the tree `root`, or inside it?
///
/// The separator matters: `/a/bc` is NOT inside `/a/b`, and a plain prefix
/// test says it is.
pub fn dir_within(root : String, dir : String) -> Bool {
  let r = normalize_path(root).to_lower()
  let d = normalize_path(dir).to_lower()
  if r == d {
    return true
  }
  d.has_prefix(r + "/")
}

///|
/// The system's TEMP directory, or "" when the environment names none.
fn temp_dir() -> String {
  let mut out = ""
  for key in ["TMPDIR", "TEMP", "TMP"] {
    if out.length() > 0 {
      continue
    }
    match @env.get_env_var(key) {
      Some(d) => if d.length() > 0 { out = d }
      None => ()
    }
  }
  out
}

///|
/// The last segment of a path -- the directory's own name.
fn base_name(path : String) -> String {
  let mut out = ""
  for part in normalize_path(path).split("/") {
    if part.length() > 0 {
      out = part.to_owned()
    }
  }
  out
}

///|
/// WHERE THE MARKDOWN REPORT GOES.
///
/// The answer is a DIRECTORY, and the flag says whether the report had to
/// leave the tree:
///
///   * `"."` -- the current directory, which is outside the tree;
///   * a directory -- the system's temporary directory, because the current
///     directory IS the tree that was scanned;
///   * `""` -- nowhere to write it that is not the tree, so the caller puts
///     it on stdout.
///
/// An INLINE scan (`--source`) reads no tree, so it has no tree to protect --
/// but it also has no tree to justify writing into the caller's working
/// directory, which is usually their repository root. Its report goes to the
/// temporary directory too (or to stdout when no temp directory exists).
pub fn markdown_report_dir(tree_root : String, cwd : String) -> (String, Bool) {
  if tree_root.length() == 0 {
    let tmp = temp_dir()
    if tmp.length() == 0 {
      return ("", true)
    }
    return (path_join(tmp, "lunashield/inline"), true)
  }
  let tree = tree_absolute(tree_root, cwd)
  if !dir_within(tree, cwd) {
    return (".", false)
  }
  let tmp = temp_dir()
  if tmp.length() == 0 {
    return ("", true)
  }
  let name = base_name(tree)
  let dir = if name.length() > 0 {
    path_join(tmp, "lunashield/" + name)
  } else {
    path_join(tmp, "lunashield")
  }
  (dir, true)
}
