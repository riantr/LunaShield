///|
test "registry: thirteen languages in registration order" {
  assert_eq(@lang-registry.language_ids(), [
    "javascript", "typescript", "tsx", "python", "java", "json", "moonbit", "csharp",
    "go", "rust", "php", "c", "cpp",
  ])
}

///|
test "registry: extension mapping covers every documented extension" {
  let cases : Array[(String, String)] = [
    ("js", "javascript"),
    ("jsx", "javascript"),
    ("mjs", "javascript"),
    ("cjs", "javascript"),
    ("ts", "typescript"),
    ("tsx", "tsx"),
    ("py", "python"),
    ("java", "java"),
    ("json", "json"),
    ("mbt", "moonbit"),
    ("cs", "csharp"),
    ("go", "go"),
    ("rs", "rust"),
    ("php", "php"),
    ("c", "c"),
    ("h", "c"),
    ("cpp", "cpp"),
    ("cc", "cpp"),
    ("cxx", "cpp"),
    ("hpp", "cpp"),
  ]
  for pair in cases {
    let (ext, want) = pair
    let got = match @lang-registry.spec_by_extension(ext) {
      Some(s) => s.id
      None => "<none>"
    }
    assert_eq(got, want)
  }
}

///|
test "registry: extension normalization accepts dot and uppercase" {
  assert_eq(@lang-registry.extension_of("src/App.TSX"), Some("tsx"))
  assert_eq(@lang-registry.normalize_extension(".TS"), "ts")
  assert_eq(@lang-registry.spec_by_extension(".PY").unwrap().id, "python")
  assert_eq(@lang-registry.spec_by_path("a/b/c.ts").unwrap().id, "typescript")
}

///|
test "registry: dotfiles and extensionless paths do not resolve" {
  assert_eq(@lang-registry.extension_of(".gitignore"), None)
  assert_eq(@lang-registry.extension_of("Makefile"), None)
  assert_eq(@lang-registry.extension_of("src/.env"), None)
  assert_true(@lang-registry.spec_by_path("README") is None)
}

///|
test "registry: TSID/TSX use distinct grammar entry points" {
  let ts = @lang-registry.spec_by_id("typescript").unwrap().language()
  let tsx = @lang-registry.spec_by_id("tsx").unwrap().language()
  // Both grammars must load, and they must be genuinely different builds:
  // jsx_element only exists in the tsx grammar.
  assert_eq(ts.name(), Some("typescript"))
  assert_eq(tsx.name(), Some("tsx"))
  assert_true(ts.field_count() != tsx.field_count())
  assert_eq(ts.id_for_node_kind("jsx_element", true), 0)
  assert_true(tsx.id_for_node_kind("jsx_element", true) > 0)
}

///|
test "registry: every registration can be installed into a parser" {
  for s in @lang-registry.all_language_specs() {
    let parser = @treesitter.Parser::new()
    let installed = try {
      parser.set_language(s.language())
      true
    } catch {
      _ => false
    }
    assert_true(installed)
  }
}

///|
test "registry: all_extensions lists every extension in registration order" {
  assert_eq(@lang-registry.all_extensions(), [
    "js", "jsx", "mjs", "cjs", "ts", "tsx", "py", "java", "json", "mbt", "mbt.md",
    "cs", "go", "rs", "php", "c", "h", "cpp", "cc", "cxx", "hpp", "hh", "hxx",
  ])
}

///|
test "registry: literate .mbt.md resolves to moonbit, plain .md does not" {
  assert_eq(@lang-registry.extension_of("docs/README.mbt.md"), Some("mbt.md"))
  assert_eq(
    @lang-registry.spec_by_path("docs/README.mbt.md").unwrap().id,
    "moonbit",
  )
  assert_eq(@lang-registry.spec_by_path("README.MBT.MD").unwrap().id, "moonbit")
  assert_eq(@lang-registry.extension_of("README.md"), Some("md"))
  assert_true(@lang-registry.spec_by_path("README.md") is None)
  assert_eq(@lang-registry.extension_of(".mbt.md"), Some("md"))
  assert_true(@lang-registry.spec_by_path(".mbt.md") is None)
}
