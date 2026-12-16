///|
/// WHERE THE MARKDOWN REPORT GOES.
///
/// The report is always a FILE, and with no `--out` it lands in the current
/// directory -- unless the current directory is the tree that was scanned, or
/// inside it.  Then it goes to the system's temporary directory, because a
/// scanner must not write into the tree it scans.
///
/// MEASURED (2026-12-12) on `riantr/moonbit_image@0.3.15`: a scan of the
/// project root wrote `findings.md` (5 024 B) into that project root, and the
/// file had to be deleted by hand.  The next scan then read a DIFFERENT tree
/// -- the report was in it -- so the two runs of the same code were not the
/// same run, which is what the tool's own determinism claim denies.
///
/// The assertions below are PAIRS: the tree case leaves the tree, and the
/// cases around it do not.

///|
test "the destination: a path is normalised before it is compared" {
  assert_eq(@command.normalize_path("C:\\a\\b\\..\\c"), "C:/a/c")
  assert_eq(@command.normalize_path("C:/a/./b/"), "C:/a/b")
  assert_eq(@command.normalize_path("/a/b/../c"), "/a/c")
  assert_eq(@command.normalize_path("a/b/../../c"), "c")
}

///|
test "the destination: a directory inside the tree is inside the tree" {
  assert_true(@command.dir_within("C:/a", "C:/a"))
  assert_true(@command.dir_within("C:/a", "C:/a/b"))
  assert_true(@command.dir_within("C:/a", "C:/a/b/c"))
}

///|
test "the destination: a directory that only shares a PREFIX is not inside the tree" {
  // `/a/bc` is not inside `/a/b`, and a plain prefix test says it is.
  assert_false(@command.dir_within("C:/a/b", "C:/a/bc"))
  assert_false(@command.dir_within("C:/a/b", "C:/a"))
  assert_false(@command.dir_within("C:/a/b", "D:/a/b"))
}

///|
test "the destination: the current directory stays the current directory when the tree is elsewhere" {
  let (dir, moved) = @command.markdown_report_dir("C:/other/project", "C:/work")
  assert_eq(dir, ".")
  assert_false(moved)
}

///|
test "the destination: the report leaves the tree when the current directory IS the tree" {
  let (dir, moved) = @command.markdown_report_dir(".", "C:/work/project")
  assert_true(moved)
  assert_true(dir != ".")
}

///|
test "the destination: the report leaves the tree when the current directory is INSIDE it" {
  let (dir, moved) = @command.markdown_report_dir(
    "C:/work/project", "C:/work/project/src",
  )
  assert_true(moved)
  assert_true(dir != ".")
}

///|
test "the destination: an inline scan writes no report into the caller's cwd" {
  // An inline `--source` run reads no tree, and the caller's cwd is usually a
  // repository root: dropping findings.md there is still a side effect.
  // MEASURED: an inline probe left findings.md in the workspace root.
  let (dir, moved) = @command.markdown_report_dir("", "C:/work/project")
  assert_true(moved)
  assert_true(dir != ".")
}
