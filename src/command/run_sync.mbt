// The SYNCHRONOUS entry point of the CLI.
//
// It is compiled for `wasm-gc` ONLY, and the reason is upstream:
// `run_async_main` -- the entry point the compiler emits for an
// `async fn main` that awaits -- exists in `moonbitlang/core/async` for
// `native`, `js` and `wasm`, and NOT for `wasm-gc`. A backend that cannot
// host an awaiting entry point gets a synchronous one.
//
// What it can do: parse the same arguments, scan the sources it is handed
// with `--source`, using the rule pack EMBEDDED in the artifact, and print
// the report. What it cannot do: read a file, walk a directory, or write a
// report file -- there is no filesystem on this backend, and the CLI says so
// instead of failing to exist.
//
// Its exit codes are therefore a SUBSET of the CLI's: 0 clean, 1 findings at
// or above --fail-on, 2 config/rule error. Exit code 3 -- the unrecoverable
// scan error -- belongs to the backends that read from disk, because an IO
// error is the thing it reports.

///|
/// Run the CLI with the user's `args` on a backend that cannot host an
/// awaiting entry point.
///
/// `args` does NOT include the program's own name: `cli_args` removed it,
/// and the number of elements it had to remove depends on the backend.
pub fn run_sync(args : Array[String]) -> Unit {
  let opts = parse_args(args)
  if opts.self_check {
    run_self_check()
    return
  }
  guard opts.sources.length() > 0 else {
    // A coordinate needs a fetch, and a fetch needs a process; a directory
    // needs a filesystem. This backend has neither, so the only thing it
    // can scan is what it was handed.
    if parse_coordinate(opts.config.root) is Some(_) {
      println(
        "error: this backend has no filesystem or process access, so a " +
        "module coordinate cannot be fetched; pass the sources with --source -> exit 2",
      )
      @env.exit(2)
    }
    println(
      "error: this backend has no filesystem, so a directory cannot be " +
      "scanned; pass the sources with --source -> exit 2",
    )
    @env.exit(2)
  }
  guard opts.rules_path.length() == 0 else {
    println(
      "error: --rules needs a filesystem; this backend has none, and the " +
      "embedded rule pack is the only pack it can use -> exit 2",
    )
    @env.exit(2)
  }
  guard opts.out_dir.length() == 0 else {
    println("error: --out needs a filesystem; this backend has none -> exit 2")
    @env.exit(2)
  }
  guard opts.baseline_path.length() == 0 else {
    println(
      "error: --baseline needs a filesystem; this backend has none -> exit 2",
    )
    @env.exit(2)
  }
  guard opts.write_baseline_path.length() == 0 else {
    println(
      "error: --write-baseline needs a filesystem; this backend has none -> exit 2",
    )
    @env.exit(2)
  }
  guard opts.config.taint_extra_path.length() == 0 else {
    println(
      "error: --taint-extra needs a filesystem; this backend has none -> exit 2",
    )
    @env.exit(2)
  }
  // ONE failure can reach this backend, and it is `ScanError`. The other
  // backends also catch the IO errors that reading files and walking
  // directories produce -- that is what their exit code 3 is for -- and this
  // backend has no filesystem, so there is no second error to catch. A
  // catch-all arm here would be dead code, and the compiler says so.
  let outcome = scan_inline(opts, None, "") catch {
    @orchestrator.ScanError(message~) => {
      println("error: \{message} -> exit 2")
      @env.exit(2)
    }
  }
  // This backend has no filesystem, so there is no directory to report and the
  // Markdown report goes to STDOUT like every other format here. There is no
  // working directory either, so the paths in the report stay as they were
  // given.
  let gate_findings = gated_count(opts, outcome.result)
  let gate_fired = gated(opts, outcome.result)
  let ctx = report_context(
    opts,
    outcome,
    "",
    inline_resolution(),
    "",
    "",
    gate_findings,
    gate_fired,
  )
  for entry in render(opts, outcome, ctx) {
    println(entry.text)
  }
  if gate_fired {
    if opts.config.formats.contains("console") {
      println(gate_message(opts, outcome.result))
    }
    @env.exit(1)
  }
  @env.exit(0)
}
