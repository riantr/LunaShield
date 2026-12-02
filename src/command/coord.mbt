// Module COORDINATES, and the difference between a coordinate and a path.
//
// `moonx` hands the program its TARGET as the first argument, and the target
// is usually a coordinate -- `author/module@version` -- that names a module
// in the registry rather than a directory on this disk. The CLI has to tell
// the two apart, and it tells them apart in TWO STEPS:
//
//   1. THE FILESYSTEM FIRST. A directory that is THERE is a directory. A
//      relative path like `w/src` and a coordinate like `riantr/LunaShield`
//      are the same two words to a character check, and only one of them is
//      a directory -- so the directory is asked, not the characters. That
//      check lives in the backend bridge, because it needs a filesystem.
//
//   2. THE CHARACTERS SECOND. A registry name is letters, digits, `-` and
//      `_`, so anything carrying a path character (`:` on Windows, a second
//      `/`, a `.` at the front) is a path and is scanned where it stands.
//      This is what keeps `C:\src`, `/abs/path` and `a/b/c` off the
//      coordinate path even when they do not exist yet.
//
// This file is PURE: it touches no filesystem and spawns no process, so it
// is compiled for every backend. The fetching itself lives in the backend
// bridge, because only two of the four backends can fetch anything.

///|
/// A module coordinate: `<author>/<module>[@<version>]`.
pub(all) struct Coordinate {
  author : String
  /// The module's name -- NOT `module`, which is a reserved word.
  name : String
  /// The version asked for, or "" for "whatever the newest one is".
  version : String
}

///|
/// The outcome of fetching a module.
pub(all) struct FetchResult {
  /// The directory the module landed in, or "" when the fetch failed.
  root : String
  /// The version that was fetched, or "" when it could not be resolved.
  version : String
  ok : Bool
  /// Why it failed, or a one-line summary of what it did.
  note : String
}

///|
/// What the target the user named turned out to be.
///
/// The directory to scan is only HALF of it. A coordinate that had to be
/// fetched also carries the version it resolved to, and HOW that version was
/// pinned is a fact about the run that the report states -- so both live
/// here, next to the decision that produced them, instead of being guessed
/// again from the target string.
pub(all) struct TargetResolution {
  /// The directory to scan.
  root : String
  /// The version of the tree that was scanned, or "" when the target carries
  /// none.
  version : String
  /// How that version was pinned.
  pinning : @report.Pinning
  /// Whether the target was a coordinate that had to be fetched. A path is
  /// scanned where it stands, and the two have to be told apart when the
  /// report writes the command that reproduces the run.
  fetched : Bool
}

///|
/// The resolution of an INLINE scan: no tree was read, and there is no
/// version to pin.
pub fn inline_resolution() -> TargetResolution {
  { root: "", version: "", pinning: @report.Inline, fetched: false, }
}

///|
/// The resolution of a LOCAL TREE: the tree stands where it stands, and there
/// is no version to pin.
pub fn local_resolution(root : String) -> TargetResolution {
  { root, version: "", pinning: @report.LocalPath, fetched: false, }
}

///|
/// The resolution of a coordinate that was fetched.
///
/// `requested` is what the coordinate said: a concrete version, the literal
/// `latest`, or nothing at all. `resolved` is the version of the tree that
/// was actually scanned. The three cases are three different sentences in
/// the report, because they are three different things that happened.
pub fn fetched_resolution(
  root : String,
  requested : String,
  resolved : String,
) -> TargetResolution {
  let pinning = if requested.length() > 0 && requested != "latest" {
    @report.Explicit
  } else if requested == "latest" {
    @report.Latest
  } else {
    @report.Unspecified
  }
  { root, version: resolved, pinning, fetched: true, }
}

///|
/// Whether `c` may appear in an author or a module name.
///
/// The registry's names are letters, digits, `-` and `_`. Everything else is
/// refused, and that refusal is what keeps `C:\src`, `/abs/path` and
/// `./fixtures/x` from being read as coordinates.
fn is_name_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '-' ||
  c == '_'
}

///|
/// Whether `text` is a legal author or module name.
fn is_name(text : StringView) -> Bool {
  if text.length() == 0 {
    return false
  }
  for c in text {
    if !is_name_char(c) {
      return false
    }
  }
  true
}

///|
/// Whether `text` is legal BUILD METADATA: the part after the `+` of a
/// version.
///
/// This is not an exotic shape. The registry publishes every `moonbitlang/core`
/// release with a build hash -- `0.1.20261126+3c0520448` -- so a coordinate
/// that pins a core version looks like this.
fn is_build_metadata(text : StringView) -> Bool {
  if text.length() == 0 {
    return false
  }
  for c in text {
    let legal = (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9') ||
      c == '-' ||
      c == '_' ||
      c == '.'
    if !legal {
      return false
    }
  }
  true
}

///|
/// Whether `text` is a concrete version: `MAJOR.MINOR.PATCH`, with an
/// optional pre-release suffix on the last segment and an optional build
/// metadata after a `+`.
///
/// `0.1` is NOT a version here. The registry parses a version as semver, and
/// a coordinate that the registry would reject is a coordinate this tool
/// should not pretend to understand.
///
/// THE BUILD METADATA IS NOT OPTIONAL IN PRACTICE. `0.1.20261126+3c0520448`
/// is the version every `moonbitlang/core` release carries, and a coordinate
/// that named one was read as a PATH instead of a coordinate -- so the scan
/// found no directory, scanned nothing, and reported a target with no
/// findings. A version the registry serves has to be a version this parses.
fn is_concrete_version(text : String) -> Bool {
  let parts = text.split("+").collect()
  // One `+` at most: semver's build metadata cannot contain another one.
  if parts.length() > 2 {
    return false
  }
  if parts.length() == 2 && !is_build_metadata(parts[1]) {
    return false
  }
  let core = parts[0]
  let segments = core.split(".").collect()
  if segments.length() < 3 {
    return false
  }
  for i in 0..<3 {
    let segment = segments[i]
    // The pre-release suffix hangs off the LAST segment: `0.1.0-rc1` has
    // three numeric segments and a suffix, not four segments.
    let digits = if i == 2 { segment.split("-").collect()[0] } else { segment }
    if digits.length() == 0 {
      return false
    }
    for c in digits {
      if c < '0' || c > '9' {
        return false
      }
    }
  }
  true
}

///|
/// Parse `<author>/<module>[@<version>]`, or `None` when the text is not a
/// coordinate.
///
/// The version may be absent (meaning "whatever the newest one is"), the
/// literal `latest`, or a concrete `MAJOR.MINOR.PATCH`.
pub fn parse_coordinate(text : String) -> Coordinate? {
  let slash = match text.find("/") {
    Some(i) => i
    None => return None
  }
  let tail = text[slash + 1:]
  // Exactly ONE slash: `a/b/c` is a path, not a coordinate.
  if tail.contains("/") {
    return None
  }
  let author = text[:slash]
  let (name, version) = match tail.find("@") {
    Some(i) => (tail[:i].to_owned(), tail[i + 1:].to_owned())
    None => (tail.to_owned(), "")
  }
  if !is_name(author) || !is_name(name) {
    return None
  }
  if version.length() > 0 &&
    version != "latest" &&
    !is_concrete_version(version) {
    return None
  }
  Some({ author: author.to_owned(), name, version, })
}

///|
/// The numeric segments of a version, with the pre-release suffix dropped.
fn version_parts(text : String) -> Array[Int32] {
  let out : Array[Int32] = []
  for segment in text.split(".").collect() {
    let digits = segment.split("-").collect()[0]
    let mut n : Int32 = 0
    let mut any = false
    for c in digits {
      if c < '0' || c > '9' {
        break
      }
      n = n * 10 + (c.to_uint().reinterpret_as_int() - 48)
      any = true
    }
    out.push(if any { n } else { 0 })
  }
  out
}

///|
/// Compare two version strings.
///
/// EVERY segment, not just the first three: a version that says more than
/// the other one says more, and stopping at three made `1.0.0.1` and
/// `1.0.0.2` the same version.
pub fn compare_versions(a : String, b : String) -> Int32 {
  let pa = version_parts(a)
  let pb = version_parts(b)
  let n = if pa.length() > pb.length() { pa.length() } else { pb.length() }
  let mut i = 0
  while i < n {
    let x = if i < pa.length() { pa[i] } else { 0 }
    let y = if i < pb.length() { pb[i] } else { 0 }
    if x < y {
      return -1
    } else if x > y {
      return 1
    }
    i = i + 1
  }
  // The numbers can tie while the versions are still different -- two builds
  // of the same day -- and a comparison that ties is not an ORDER. The
  // tie-break is the byte-wise order of the two strings: it claims nothing
  // about which build was published first, and it only makes the answer the
  // same every time instead of "whichever directory the list handed over
  // first".
  a.lexical_compare(b)
}

///|
/// The version to pin, given the directories the fetch wrote.
///
/// THE DIRECTORY LIST IS THE AUTHORITY. The directories under
/// `.repos/<author>/<module>/` are the versions that were actually fetched,
/// and the newest of them is the one `@latest` resolved to. Nothing is
/// scanned out of the fetch log: the fetch runs QUIET, so there is no log to
/// scan, and a log that is parsed is a log that can be wrong.
pub fn pin_version(versions : Array[String]) -> String {
  let mut best = ""
  for v in versions {
    if best.length() == 0 || compare_versions(v, best) > 0 {
      best = v
    }
  }
  best
}

///|
/// Whether `path` is an absolute path.
///
/// Two shapes, and both of them have to be recognised: a POSIX path starts
/// with `/`, and a Windows path starts with a DRIVE LETTER and a colon.
/// The second one is the one that matters here, because joining a drive
/// path onto a base produces `C:/base/D:/target` -- a path that is not a
/// path, and a filesystem call on it fails with a message that names the
/// syntax and not the mistake.
fn is_absolute(path : StringView) -> Bool {
  if path.length() == 0 {
    return false
  }
  if path[0] == '/' {
    return true
  }
  if path.length() < 2 || path[1] != ':' {
    return false
  }
  let drive = path[0]
  (drive >= 'a' && drive <= 'z') || (drive >= 'A' && drive <= 'Z')
}

///|
/// Join two path segments with the separator every backend accepts.
///
/// `/` works on Windows as well as on POSIX, so there is one separator
/// rather than one per platform, and a path that crosses a platform boundary
/// (a fetched module directory on Windows, a report path on Linux) does not
/// change shape.
///
/// An ABSOLUTE second segment wins outright. Joining `C:/target` onto
/// `C:/base` would produce `C:/base/C:/target`, which is not a path at all.
pub fn path_join(base : String, name : String) -> String {
  if base.length() == 0 {
    return name
  }
  if is_absolute(name) {
    return name
  }
  if base.has_suffix("/") {
    base + name
  } else {
    base + "/" + name
  }
}
