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
test "coordinate: a version with the registry's build hash" {
  // MEASURED 2026-11-30: the registry's own `moonbitlang/core` latest is
  // `0.1.20261126+3c0520448`. Every core release carries a build hash, so a
  // coordinate that pins one is the ORDINARY case, not an exotic one.
  let c = @command.parse_coordinate("moonbitlang/core@0.1.20261126+3c0520448")
  assert_true(c is Some(_))
  let coord = c.unwrap()
  assert_eq(coord.author, "moonbitlang")
  assert_eq(coord.name, "core")
  assert_eq(coord.version, "0.1.20261126+3c0520448")
}

///|
test "coordinate: build metadata may carry dots and dashes" {
  assert_true(@command.parse_coordinate("a/b@1.2.3+build.1") is Some(_))
  assert_true(@command.parse_coordinate("a/b@1.2.3+build-1") is Some(_))
}

///|
test "coordinate: an empty build metadata is not a version" {
  assert_true(@command.parse_coordinate("a/b@1.2.3+") is None)
}

///|
test "coordinate: two plus signs are not a version" {
  // semver's build metadata cannot contain a second `+`.
  assert_true(@command.parse_coordinate("a/b@1.2.3+a+b") is None)
}

///|
test "coordinate: a plus sign does not make a path a coordinate" {
  // The build metadata is a VERSION rule. The rules that keep a path a path
  // are the ones about the name, and they are untouched.
  assert_true(@command.parse_coordinate("C:\\src\\app+1") is None)
  assert_true(@command.parse_coordinate("a/b/c+1") is None)
}

///|
test "versions: the build hash does not hide the version" {
  // MEASURED 2026-11-28 on the peer tool: a fetch of `moonbitlang/core` had
  // written three versions and the analyser picked the OLDEST, 24 days
  // older, because the build hash made the third segment unparseable. The
  // hash is dropped and the date segment is compared.
  assert_eq(
    @command.pin_version([
      "0.1.20261102+97801ee1b", "0.1.20261126+3c0520448", "0.1.20261120+124d61d05",
    ]),
    "0.1.20261126+3c0520448",
  )
  assert_true(
    @command.compare_versions(
      "0.1.20261126+3c0520448", "0.1.20261102+97801ee1b",
    ) >
    0,
  )
}

///|
test "versions: two builds of the same day still have an order" {
  // The numbers tie and the versions are still different, so the answer has
  // to be the same every time rather than "whichever the list handed over
  // first".
  assert_true(
    @command.compare_versions("0.1.20261126+3c0520448", "0.1.20261126") != 0,
  )
  assert_true(
    @command.compare_versions("0.1.20261126+3c0520448", "0.1.20261126") ==
    @command.compare_versions("0.1.20261126+3c0520448", "0.1.20261126"),
  )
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

///|
test "resolution: an explicit version was never resolved" {
  let r = @command.fetched_resolution(".repos/a/b/0.1.4", "0.1.4", "0.1.4")
  assert_eq(r.root, ".repos/a/b/0.1.4")
  assert_eq(r.version, "0.1.4")
  assert_eq(r.pinning, @report.Explicit)
  assert_true(r.fetched)
}

///|
test "resolution: @latest was resolved to the tree that was scanned" {
  let r = @command.fetched_resolution(".repos/a/b/0.1.4", "latest", "0.1.4")
  assert_eq(r.version, "0.1.4")
  assert_eq(r.pinning, @report.Latest)
}

///|
test "resolution: a coordinate with no version was resolved too" {
  let r = @command.fetched_resolution(".repos/a/b/0.1.4", "", "0.1.4")
  assert_eq(r.version, "0.1.4")
  assert_eq(r.pinning, @report.Unspecified)
}

///|
test "resolution: a local tree has no version to pin" {
  let r = @command.local_resolution("src")
  assert_eq(r.root, "src")
  assert_eq(r.version, "")
  assert_eq(r.pinning, @report.LocalPath)
  assert_false(r.fetched)
}

///|
test "resolution: an inline scan has no tree and no version" {
  let r = @command.inline_resolution()
  assert_eq(r.root, "")
  assert_eq(r.version, "")
  assert_eq(r.pinning, @report.Inline)
  assert_false(r.fetched)
}
