// The ASYNCHRONOUS entry point of the CLI.
//
// It is compiled for `native`, `wasm` and `js`. The `wasm-gc` backend gets
// `run_sync.mbt` instead, because the core has no `run_async_main` there --
// see the header of `scan.mbt`.
//
// This is the entry point that can reach the filesystem, so it is the one
// that reads a named rule pack, walks a directory, and writes report files.

///|
/// Load the rule pack the run will use.
///
/// An empty `rules_path` means the pack EMBEDDED in the artifact: the
/// published WASM module runs where the pack's files are not on disk, so the
/// default pack is the copy inside the artifact. A named pack is read from
/// disk, which needs a filesystem.
async fn load_pack(rules_path : String) -> @orchestrator.RulePack {
  if rules_path.length() == 0 {
    return @orchestrator.embedded_rule_pack()
  }
  guard HAS_FILESYSTEM else {
    fail(
      "--rules needs a filesystem; this backend has none, and the embedded " +
      "rule pack is the only pack it can use",
    )
  }
  let path = @orchestrator.rules_file(rules_path)
  match read_text_file(path) {
    Some(text) => @orchestrator.parse_rule_pack(text, path)
    None => fail("cannot read rules file: \{path}")
  }
}

///|
/// Load the taint manifest the run will use. See `load_pack` for what an
/// empty path means.
async fn load_taint(
  rules_path : String,
  rule_ids : Array[String],
  mode : @config.TaintMode,
) -> @orchestrator.TaintSetup {
  if rules_path.length() == 0 {
    return @orchestrator.embedded_taint_setup(rule_ids, mode)
  }
  guard HAS_FILESYSTEM else {
    fail(
      "--taint needs a filesystem; this backend has none, and the embedded " +
      "taint manifest is the only one it can use",
    )
  }
  let path = @orchestrator.taint_file(rules_path)
  @orchestrator.parse_taint_setup(read_text_file(path), path, rule_ids, mode)
}

///|
/// Run the scan the request asks for.
///
/// Two paths, and the difference is the filesystem:
///
///   * SOURCES GIVEN DIRECTLY (`--source`). No directory to walk, and the
///     rules come from the artifact itself.
///   * A DIRECTORY OR A COORDINATE. A coordinate is fetched first and the
///     directory it lands in is walked; a directory is walked where it
///     stands. Either way it needs a filesystem.
///
/// The second value is the directory that was actually read, which is empty
/// for an inline scan. The report names it, and it is not the same as the
/// target the user typed when the target was a coordinate. The third value
/// is what the target turned out to be -- the tree, its version, and how
/// that version was pinned.
async fn run_scan(
  opts : Opts,
  cwd : String,
) -> (@orchestrator.ScanOutcome, String, TargetResolution) {
  if opts.sources.length() > 0 {
    if opts.rules_path.length() == 0 {
      return (scan_inline(opts), "", inline_resolution())
    }
    let pack = load_pack(opts.rules_path)
    let taint = load_taint(
      opts.rules_path,
      pack.rules.map(fn(r) { r.id }),
      opts.config.taint_mode,
    )
    let outcome = @orchestrator.scan_sources(
      opts.config,
      pack.rules,
      taint.spec,
      opts.sources,
    )
    (outcome, "", inline_resolution())
  } else {
    guard HAS_FILESYSTEM else {
      fail(
        "this backend has no filesystem, so a directory cannot be scanned; " +
        "pass the sources with --source",
      )
    }
    // `moonx` passes the TARGET as argv[1], and the target is usually a
    // coordinate. The fetch ran in the CURRENT directory, which is where the
    // caller's project root is and therefore where `.repos` belongs.
    let resolution = resolve_target(opts.config.root, cwd)
    let outcome = scan_tree({ ..opts.config, root: resolution.root, })
    // The report names the tree it read. A coordinate is fetched into an
    // ABSOLUTE path under the working directory, and an absolute path in the
    // report would make it differ from machine to machine.
    (outcome, @report.relativize_path(resolution.root, cwd), resolution)
  }
}

///|
/// Write the reports: to files when `--out` named a directory, to STDOUT
/// otherwise.
///
/// The MARKDOWN report is the exception: it is always a FILE. It carries the
/// Mermaid diagrams, and a diagram is worth nothing in a terminal, so with no
/// `--out` it lands in the current directory and STDOUT says where.
async fn emit(
  opts : Opts,
  outcome : @orchestrator.ScanOutcome,
  ctx : @report.ReportContext,
) -> Unit {
  for entry in render(opts, outcome, ctx) {
    match entry.file_name {
      None => println(entry.text)
      Some(name) =>
        if opts.out_dir.length() > 0 {
          let _ = write_report_file(opts.out_dir, name, entry.text + "\n")
        } else if entry.format == "markdown" {
          let path = write_report_file(".", name, entry.text + "\n")
          if path.length() > 0 {
            println("report: " + path)
          }
        } else {
          println(entry.text)
        }
    }
  }
}

///|
/// Run the CLI with the user's `args`.
///
/// `args` does NOT include the program's own name: `cli_args` removed it,
/// and the number of elements it had to remove depends on the backend.
///
/// The target coordinate arrives here as the FIRST argument, because that is
/// where `moonx` puts it.
pub async fn run(args : Array[String]) -> Unit {
  let opts = parse_args(args)
  // The fetch runs in the CURRENT directory, which is where the caller's
  // project root is and therefore where `.repos` belongs. It is also what
  // the report's paths are made relative to.
  let cwd = match @env.current_dir() {
    Some(dir) => dir
    None => "."
  }
  let (outcome, source_root, resolution) = run_scan(opts, cwd) catch {
    @orchestrator.ScanError(message~) => {
      println("error: \{message}")
      @env.exit(2)
    }
    e => {
      println("error: scan failed: \{e}")
      @env.exit(3)
    }
  }
  let mut result = outcome.result
  if opts.baseline_path.length() > 0 {
    guard HAS_FILESYSTEM else {
      fail("--baseline needs a filesystem; this backend has none")
    }
    let text = match read_text_file(opts.baseline_path) {
      Some(t) => t
      None => fail("baseline report not found: \{opts.baseline_path}")
    }
    let known = match @core.parse_baseline_fingerprints(text) {
      Some(fingerprints) => fingerprints
      None =>
        fail("baseline is not a LunaShield JSON report: \{opts.baseline_path}")
    }
    result = @core.keep_new(@core.mark_baseline(result, known))
  }
  let ctx = report_context(
    opts,
    source_root,
    outcome.rule_languages,
    resolution,
    cwd,
  )
  emit(opts, { ..outcome, result, }, ctx)
  if gated(opts, result) {
    @env.exit(1)
  }
  @env.exit(0)
}
