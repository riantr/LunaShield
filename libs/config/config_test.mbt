/// M1: ScanConfig model, defaults, gate threshold, deterministic sharding.

///|
test "default config matches MVP CLI contract" {
  let c = @config.default_config("/tmp/project")
  assert_eq(c.root, "/tmp/project")
  assert_eq(c.langs.length(), 13)
  assert_true(c.langs.contains("moonbit"))
  assert_true(c.langs.contains("csharp"))
  assert_true(c.langs.contains("go"))
  assert_true(c.langs.contains("rust"))
  assert_true(c.langs.contains("php"))
  assert_eq(c.rules_path, "rulepacks/official")
  assert_eq(c.formats, ["console", "markdown"])
  assert_eq(c.shard_index, 0)
  assert_eq(c.shard_total, 1)
  assert_eq(c.incremental, false)
  assert_true(@config.valid_shard(c))
}

///|
test "fail-on parsing and threshold gate" {
  assert_eq(@config.parse_fail_on("never"), Some(@config.Never))
  match @config.parse_fail_on("high") {
    Some(@config.Threshold(sev)) => assert_eq(sev, @core.High)
    _ => abort("expected high threshold")
  }
  assert_eq(@config.parse_fail_on("bogus"), None)

  let c = @config.default_config("x")
  assert_true(@config.meets_fail_on(c, @core.Critical))
  assert_true(@config.meets_fail_on(c, @core.High))
  assert_false(@config.meets_fail_on(c, @core.Medium))
  let never = @config.ScanConfig::{ ..c, fail_on: @config.Never, }
  assert_false(@config.meets_fail_on(never, @core.Critical))
}

///|
test "taint mode: parsing, stable names and default off" {
  // Strict is the default since the QA round: a default run prunes what the
  // analysis itself refutes; `off` stays available as the read-only preview.
  assert_eq(@config.default_config("x").taint_mode, @config.Strict)
  assert_false(@config.default_config("x").include_tests)
  assert_eq(@config.default_config("x").taint_extra_path, "")
  assert_eq(@config.parse_taint_mode("off"), Some(@config.Off))
  assert_eq(@config.parse_taint_mode("report"), Some(@config.Report))
  assert_eq(@config.parse_taint_mode("strict"), Some(@config.Strict))
  assert_true(@config.parse_taint_mode("STRICT") is None)
  assert_true(@config.parse_taint_mode("") is None)
  assert_eq(@config.taint_mode_name(@config.Off), "off")
  assert_eq(@config.taint_mode_name(@config.Report), "report")
  assert_eq(@config.taint_mode_name(@config.Strict), "strict")
}

///|
test "shard assignment is deterministic and partitions paths" {
  let c0 = @config.ScanConfig::{
    ..@config.default_config("x"),
    shard_total: 3,
    shard_index: 0,
  }
  let c1 = @config.ScanConfig::{ ..c0, shard_index: 1, }
  let c2 = @config.ScanConfig::{ ..c0, shard_index: 2, }
  let paths = [
    "a.js", "b.py", "src/c.ts", "deep/dir/e.java", "z.json", "m/a.mbt", "s/a.cs",
    "g/a.go", "r/a.rs", "p/a.php",
  ]
  for p in paths {
    let hit = [
      @config.in_shard(c0, p),
      @config.in_shard(c1, p),
      @config.in_shard(c2, p),
    ]
    let mut count = 0
    for h in hit {
      if h {
        count += 1
      }
    }
    assert_eq(count, 1)
    // repeat for determinism
    assert_eq(@config.in_shard(c0, p), @config.in_shard(c0, p))
  }
  // single shard accepts everything
  assert_true(@config.in_shard(@config.default_config("x"), "any/path.js"))
}

///|
test "defaults: fast cache is off so content is always hashed" {
  let cfg = @config.default_config(".")
  assert_true(!cfg.fast_cache)
  assert_true(!cfg.incremental)
  assert_eq(@config.taint_mode_name(cfg.taint_mode), "strict")
}

///|
test "defaults: the per-file size limit is in the configuration" {
  // It used to be a constant in the scanner, which meant a tree that keeps
  // its test vectors in the source directory lost them from the scan and
  // nothing on the command line could change that.
  let cfg = @config.default_config(".")
  assert_eq(cfg.max_bytes, @config.DEFAULT_MAX_BYTES)
  assert_eq(cfg.max_bytes, 8388608)
  // The limit is a SETTING: raising it is a copy of the configuration, not
  // a rebuild of the scanner.
  let raised = @config.ScanConfig::{ ..cfg, max_bytes: 64 * 1024 * 1024, }
  assert_eq(raised.max_bytes, 67108864)
  assert_eq(cfg.max_bytes, 8388608)
}
