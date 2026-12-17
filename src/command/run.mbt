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
  extra_text : String?,
  extra_origin : String,
) -> @orchestrator.TaintSetup {
  let base = if rules_path.length() == 0 {
    @orchestrator.embedded_taint_setup(rule_ids, mode)
  } else {
    guard HAS_FILESYSTEM else {
      fail(
        "--taint needs a filesystem; this backend has none, and the embedded " +
        "taint manifest is the only one it can use",
      )
    }
    let path = @orchestrator.taint_file(rules_path)
    @orchestrator.parse_taint_setup(read_text_file(path), path, rule_ids, mode)
  }
  @orchestrator.add_taint_extra(base, rule_ids, mode, extra_text, extra_origin)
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
  let extra_origin = opts.config.taint_extra_path
  // Read the extra taint manifest `--taint-extra` names. A missing path is
  // an argument error, not an ignored option: the caller explicitly asked
  // for the decisions in that file to be applied.
  let extra_text : String? = if extra_origin.length() == 0 {
    None
  } else {
    guard HAS_FILESYSTEM else {
      fail("--taint-extra needs a filesystem; this backend has none")
    }
    match read_text_file(extra_origin) {
      Some(text) => Some(text)
      None => fail("cannot read taint extra file: \{extra_origin}")
    }
  }
  if opts.sources.length() > 0 {
    if opts.rules_path.length() == 0 {
      return (
        scan_inline(opts, extra_text, extra_origin),
        "",
        inline_resolution(),
      )
    }
    let pack = load_pack(opts.rules_path)
    let taint = load_taint(
      opts.rules_path,
      pack.rules.map(fn(r) { r.id }),
      opts.config.taint_mode,
      extra_text,
      extra_origin,
    )
    let outcome = @orchestrator.scan_sources(
      opts.config,
      pack.rules,
      @orchestrator.taint_spec_for_scan(taint),
      opts.sources,
      rules_digest=pack.digest,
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
///
/// AND IT NEVER LANDS IN THE TREE THAT WAS SCANNED.  The current directory
/// is very often that tree, and a scanner that writes into the tree it
/// scans has changed the tree -- and the next scan reads a different one, so
/// the two runs are not the same run any more.  MEASURED (2026-12-12) on
/// `riantr/moonbit_image@0.3.15`: a scan of the project root wrote
/// `findings.md` (5 024 B) into that project root.  The report therefore goes
/// to the system's TEMP directory when the current directory is inside the
/// tree, and STDOUT says where it went and why.
async fn emit(
  opts : Opts,
  outcome : @orchestrator.ScanOutcome,
  ctx : @report.ReportContext,
  tree_root : String,
  cwd : String,
) -> Unit {
  for entry in render(opts, outcome, ctx) {
    match entry.file_name {
      None => println(entry.text)
      Some(name) =>
        if opts.out_dir.length() > 0 {
          // The path is PRINTED, as it is when markdown lands in the current
          // directory without `--out`: a run that only wrote files would
          // otherwise end at `warnings: 0` and leave the caller to go
          // looking for the directory it named.
          let path = write_report_file(opts.out_dir, name, entry.text + "\n")
          if path.length() > 0 {
            println("report: " + path)
          }
        } else if entry.format == "markdown" {
          let (dir, moved) = markdown_report_dir(tree_root, cwd)
          if dir.length() == 0 {
            // Nowhere to write it that is not the tree (or the caller's cwd):
            // STDOUT carries it.
            println(entry.text)
            println(
              "note: no temporary directory is available, so the report went " +
              "to stdout; pass --out <dir> to choose the place",
            )
          } else {
            let path = write_report_file(dir, name, entry.text + "\n")
            if path.length() > 0 {
              println("report: " + path)
              if moved {
                if tree_root.length() == 0 {
                  println(
                    "note: the report was written to the temporary directory " +
                    "instead of the current directory; pass --out <dir> to choose the place",
                  )
                } else {
                  println(
                    "note: the report was not written into the scanned tree; " +
                    "pass --out <dir> to choose the place",
                  )
                }
              }
            }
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
  if opts.self_check {
    run_self_check()
    return
  }
  // The fetch runs in the CURRENT directory, which is where the caller's
  // project root is and therefore where `.repos` belongs. It is also what
  // the report's paths are made relative to.
  let cwd = match @env.current_dir() {
    Some(dir) => dir
    None => "."
  }
  let (outcome, source_root, resolution) = run_scan(opts, cwd) catch {
    @orchestrator.ScanError(message~) => {
      println("error: \{message} -> exit 2")
      @env.exit(2)
    }
    e => {
      println("error: scan failed: \{e} -> exit 3")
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
  // Read the version declared by the scanned tree's `moon.mod`, when
  // present. A missing or unreadable manifest is not an error: it just means
  // there is no tree version to report.
  let tree_version = if resolution.root.length() > 0 {
    let mod_root = resolution.root
    let mod_path = if mod_root.has_suffix("/") || mod_root.has_suffix("\\") {
      mod_root + "moon.mod"
    } else {
      mod_root + "/moon.mod"
    }
    match read_text_file(mod_path) {
      Some(text) => @report.moon_mod_version(text)
      None => ""
    }
  } else {
    ""
  }
  let gate_findings = gated_count(opts, result)
  let gate_fired = gated(opts, result)
  let ctx = report_context(
    opts, outcome, source_root, resolution, cwd, tree_version, gate_findings, gate_fired,
  )
  emit(opts, { ..outcome, result, }, ctx, resolution.root, cwd)
  if opts.write_baseline_path.length() > 0 {
    guard HAS_FILESYSTEM else {
      fail("--write-baseline needs a filesystem; this backend has none")
    }
    let text = @report.render_json_ctx(result, ctx) + "\n"
    let path = write_text_at(opts.write_baseline_path, text)
    if path.length() > 0 {
      println("baseline: " + path)
    }
  }
  if gate_fired {
    // The exit code alone says "something failed", not "the gate failed":
    // in a CI log `exit 1` from the gate and from a crash look the same.
    // The line names the gate, its threshold and how many findings tripped
    // it. It is printed only when stdout is not carrying a machine format
    // (console is one of the formats, or every file already went to --out),
    // so `--format json` on stdout stays parseable JSON.
    if opts.out_dir.length() > 0 || opts.config.formats.contains("console") {
      println(gate_message(opts, result))
    }
    @env.exit(1)
  }
  @env.exit(0)
}
