///|
test "report context: a path under the working directory is relativized" {
  assert_eq(
    @report.relativize_path(
      "/home/me/proj/.repos/riantr/LunaShield/0.2.1", "/home/me/proj",
    ),
    ".repos/riantr/LunaShield/0.2.1",
  )
}

///|
test "report context: a working directory that already ends in a separator" {
  assert_eq(
    @report.relativize_path("/home/me/proj/.repos/x", "/home/me/proj/"),
    ".repos/x",
  )
}

///|
test "report context: a path outside the working directory is left alone" {
  assert_eq(
    @report.relativize_path("/elsewhere/tree", "/home/me/proj"),
    "/elsewhere/tree",
  )
  assert_eq(@report.relativize_path("src", "/home/me/proj"), "src")
}

///|
test "report context: a path that merely starts with the same letters is not stripped" {
  assert_eq(
    @report.relativize_path("/home/me/project2/src", "/home/me/proj"),
    "/home/me/project2/src",
  )
}

///|
test "report context: the windows separator is a separator too" {
  assert_eq(@report.relativize_path("D:\\work\\src", "D:\\work"), "src")
  assert_eq(
    @report.relativize_path("D:\\work\\.repos\\x\\1.0", "D:\\work\\"),
    ".repos/x/1.0",
  )
}

///|
test "report context: a windows working directory with a posix tree under it" {
  // What the fetch actually produces on Windows: the working directory comes
  // back with backslashes and the tree is joined onto it with forward
  // slashes. A comparison that wanted one exact spelling would leave the
  // absolute prefix in the report.
  assert_eq(
    @report.relativize_path("D:\\work/.repos/riantr/x/1.0", "D:\\work"),
    ".repos/riantr/x/1.0",
  )
}

///|
test "report context: the separator spelling does not decide the match" {
  // The same two paths, spelled two ways: the working directory is what the
  // OS hands back and the target is what the user typed, and the two do not
  // have to agree on the separator.
  assert_eq(@report.relativize_path("D:/work/src", "D:\\work"), "src")
  assert_eq(@report.relativize_path("D:\\work\\src", "D:/work"), "src")
}

///|
test "report context: a working directory with a non-ascii name" {
  assert_eq(
    @report.relativize_path("/home/é/proj/src", "/home/é/proj"),
    "src",
  )
}

///|
test "report context: the working directory itself is left alone" {
  assert_eq(
    @report.relativize_path("/home/me/proj", "/home/me/proj"),
    "/home/me/proj",
  )
  assert_eq(@report.relativize_path("/home/me", "/home/me/proj"), "/home/me")
}

///|
test "report context: an empty working directory changes nothing" {
  assert_eq(@report.relativize_path("/home/me/proj", ""), "/home/me/proj")
}

///|
test "report context: a relative source root gets a ./ prefix" {
  // The prefix is what says the name is a LOCATION: `src` could be a
  // directory anywhere, and `./src` is the one in front of the reader.
  assert_eq(@report.display_root("src"), "./src")
  assert_eq(
    @report.display_root(".repos/riantr/moonbit_markdown/0.1.4"),
    "./.repos/riantr/moonbit_markdown/0.1.4",
  )
}

///|
test "report context: an absolute source root is left alone" {
  assert_eq(@report.display_root("/home/me/proj/src"), "/home/me/proj/src")
  assert_eq(@report.display_root("C:\\work\\src"), "C:\\work\\src")
  assert_eq(
    @report.display_root("\\\\server\\share\\src"),
    "\\\\server\\share\\src",
  )
}

///|
test "report context: a source root that already carries the prefix is left alone" {
  assert_eq(@report.display_root("./src"), "./src")
  assert_eq(@report.display_root("../src"), "../src")
}

///|
test "report context: an empty source root stays empty" {
  assert_eq(@report.display_root(""), "")
}

///|
test "report context: moon.mod version is parsed from a manifest" {
  assert_eq(
    @report.moon_mod_version("name = \"x/foo\"\nversion = \"0.4.15\"\n"),
    "0.4.15",
  )
  // CRLF, tabs and surrounding whitespace are accepted: the manifest may
  // have been checked out on Windows or formatted with another convention.
  assert_eq(
    @report.moon_mod_version("  version\t=\t\"1.2.3-rc1\"\r\n"),
    "1.2.3-rc1",
  )
}

///|
test "report context: a manifest without a usable version yields the empty string" {
  assert_eq(@report.moon_mod_version(""), "")
  assert_eq(@report.moon_mod_version("name = \"x/foo\"\n"), "")
  // A line that starts with `version` but is not an assignment is not one.
  assert_eq(@report.moon_mod_version("versioning = \"1.0.0\"\n"), "")
  // A value that is not a quoted string, or has no closing quote, is not
  // guessed at.
  assert_eq(@report.moon_mod_version("version = 1.0.0\n"), "")
  assert_eq(@report.moon_mod_version("version = \"1.0.0\n"), "")
}
