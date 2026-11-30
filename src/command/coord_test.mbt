///|
test "coordinate: author/module with no version" {
  let c = @command.parse_coordinate("riantr/LunaShield")
  assert_true(c is Some(_))
  let coord = c.unwrap()
  assert_eq(coord.author, "riantr")
  assert_eq(coord.name, "LunaShield")
  assert_eq(coord.version, "")
}

///|
test "coordinate: a concrete version" {
  let c = @command.parse_coordinate("riantr/LunaShield@0.1.0")
  assert_true(c is Some(_))
  assert_eq(c.unwrap().version, "0.1.0")
}

///|
test "coordinate: the literal latest" {
  let c = @command.parse_coordinate("riantr/LunaShield@latest")
  assert_true(c is Some(_))
  assert_eq(c.unwrap().version, "latest")
}

///|
test "coordinate: a pre-release version" {
  let c = @command.parse_coordinate("riantr/LunaShield@0.1.0-rc1")
  assert_true(c is Some(_))
  assert_eq(c.unwrap().version, "0.1.0-rc1")
}

///|
test "coordinate: a Windows path is not a coordinate" {
  // The drive letter, the colon and the backslash are all characters a
  // registry name cannot carry.
  assert_true(@command.parse_coordinate("C:\\src\\app") is None)
}

///|
test "coordinate: a relative path is not a coordinate" {
  assert_true(@command.parse_coordinate("./fixtures/vuln_demo") is None)
}

///|
test "coordinate: an absolute path is not a coordinate" {
  assert_true(@command.parse_coordinate("/usr/local/src") is None)
}

///|
test "coordinate: two slashes are not a coordinate" {
  assert_true(@command.parse_coordinate("a/b/c") is None)
}

///|
test "coordinate: a space is not a coordinate" {
  assert_true(@command.parse_coordinate("riantr/Luna Shield") is None)
}

///|
test "coordinate: an incomplete version is not a coordinate" {
  // The registry parses a version as semver, so `0.1` is not one.
  assert_true(@command.parse_coordinate("riantr/LunaShield@0.1") is None)
}

///|
test "coordinate: an empty segment is not a coordinate" {
  assert_true(@command.parse_coordinate("/LunaShield") is None)
  assert_true(@command.parse_coordinate("riantr/") is None)
}

///|
test "coordinate: a path that looks like a coordinate has the SHAPE of one" {
  // Both segments are legal registry names, so the SHAPE is a coordinate's
  // shape. Whether it is scanned as a directory or fetched as a module is
  // decided by the filesystem, which is a question the backend asks -- see
  // `resolve_target` in the backend bridge.
  let c = @command.parse_coordinate("fixtures/vuln_demo")
  assert_true(c is Some(_))
  assert_eq(c.unwrap().author, "fixtures")
  assert_eq(c.unwrap().name, "vuln_demo")
}

///|
test "versions: every segment counts" {
  // Stopping at three segments made `1.0.0.1` and `1.0.0.2` the same
  // version.
  assert_true(@command.compare_versions("1.0.0.2", "1.0.0.1") > 0)
  assert_true(@command.compare_versions("0.1.4", "0.1.3") > 0)
  assert_true(@command.compare_versions("0.1.4", "0.1.4") == 0)
  assert_true(@command.compare_versions("0.2.0", "0.1.9") > 0)
}

///|
test "versions: the newest directory wins" {
  assert_eq(@command.pin_version(["0.1.3", "0.1.4"]), "0.1.4")
  assert_eq(@command.pin_version(["0.1.4", "0.1.3"]), "0.1.4")
  assert_eq(@command.pin_version(["0.2.0", "0.1.9"]), "0.2.0")
}

///|
test "versions: an empty list pins nothing" {
  assert_eq(@command.pin_version([]), "")
}

///|
test "paths: the separator is one on every platform" {
  assert_eq(@command.path_join("a", "b"), "a/b")
  assert_eq(@command.path_join("a/", "b"), "a/b")
  assert_eq(@command.path_join("", "b"), "b")
}
