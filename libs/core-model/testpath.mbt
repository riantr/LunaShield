// Whether a root-relative path is test code or fixture material.
//
// Both the discovery layer (which skips these files by default with reason
// `test-file`) and the report layer (which summarises the hits that did come
// from test paths when tests were included) need the SAME answer: a test path
// left out of the summary but skipped by discovery, or the reverse, would make
// the background section disagree with the scan.

///|
fn to_posix_path(p : String) -> String {
  p.replace_all(old="\\", new="/")
}

///|
/// A directory name that marks test code or fixtures.
fn is_test_segment(name : String) -> Bool {
  let lower = name.to_lower()
  lower == "test" ||
  lower == "tests" ||
  lower == "fixtures" ||
  lower == "__tests__" ||
  lower == "testdata"
}

///|
/// A file name that marks test code: `foo_test.ext`, `foo.test.ext`,
/// `foo.spec.ext`, or `test_foo.ext`.
fn is_test_basename(base : String) -> Bool {
  let lower = base.to_lower()
  let stem = match lower.rev_find(".") {
    Some(0) => ""
    Some(i) => lower[:i].to_owned()
    None => lower
  }
  stem.has_suffix("_test") ||
  stem.has_suffix(".test") ||
  stem.has_suffix(".spec") ||
  stem.has_prefix("test_")
}

///|
/// Whether a root-relative path is test code or fixture material: any
/// directory segment named `test` / `tests` / `fixtures` / `__tests__` /
/// `testdata`, or a basename that names a test. The scan root itself is not
/// a segment, so scanning `tests/fixtures` as the root still scans its files.
pub fn is_test_path(rel : String) -> Bool {
  let p = to_posix_path(rel)
  let segs : Array[String] = []
  for seg in p.split("/") {
    segs.push(seg.to_owned())
  }
  if segs.length() == 0 {
    return false
  }
  for i in 0..<segs.length() {
    if i == segs.length() - 1 {
      if is_test_basename(segs[i]) {
        return true
      }
    } else if is_test_segment(segs[i]) {
      return true
    }
  }
  false
}
