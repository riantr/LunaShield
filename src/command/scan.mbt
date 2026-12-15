// The LunaShield CLI implementation, as a LIBRARY.
//
// Exit codes: 0 clean, 1 findings at or above --fail-on, 2 config/rule/
// argument error, 3 unrecoverable scan error.
//
// It is a library and not a `main` package because the module has TWO
// entry points -- `apps/scan` (the published CLI coordinate) and the
// module's ROOT package (the one `moonx` resolves) -- and two main
// packages cannot import each other. Both forward to `run`.
//
// THE BACKEND SPLIT, IN THREE PARTS.
//
//   * THIS FILE is the shared core and it is SYNCHRONOUS, so it is compiled
//     for every backend. It parses the arguments, scans the sources it is
//     handed, and renders the reports.
//
//   * `run.mbt` is the asynchronous entry point: it reads files, writes
//     files, and walks directories. It is compiled for `native`, `wasm` and
//     `js`.
//
//   * `run_sync.mbt` is the synchronous entry point, and it is compiled for
//     `wasm-gc` ONLY. The reason is upstream: `run_async_main` -- the entry
//     point the compiler emits for an `async fn main` that awaits -- exists
//     in `moonbitlang/core/async` for `native`, `js` and `wasm`, and NOT for
//     `wasm-gc`. A backend that cannot host an awaiting entry point gets a
//     synchronous one, and that entry point can still scan the sources it is
//     given and print the report.
//
// `backend.mbt` and `backend_stub.mbt` hold the three filesystem operations
// the asynchronous path needs, for the backends that have a filesystem and
// for the one that does not.

///|
fn usage() -> String {
  "usage: scan [<target>] [options]\n" +
  "  <target>            a module coordinate (author/module[@version]) or a\n" +
  "                      path: the tree to scan. It may also be given as\n" +
  "                      --dir <dir>\n" +
  "  analyze             an optional leading verb. `scan analyze <target>` is\n" +
  "                      the same as `scan <target>`; a target named\n" +
  "                      `analyze` is written `./analyze`\n" +
  "  --lang <csv>          languages to scan (default: all)\n" +
  "  --rules <path>        rule pack directory or rules.json\n" +
  "                        (default: the rule pack embedded in the artifact)\n" +
  "  --source <path>=<txt> scan an inline source; repeatable. A source given\n" +
  "                        this way needs no filesystem, so it works on every\n" +
  "                        backend\n" +
  "  --format <csv>        console,json,junit,sarif,html,markdown\n" +
  "                        (default: console,markdown; the markdown report is\n" +
  "                        always written as a FILE, never to stdout)\n" +
  "  --out <dir>           write reports into dir instead of stdout\n" +
  "  --fail-on <severity>  critical|high|medium|low|info|never (default: high)\n" +
  "  --shard <i>/<n>       scan only shard i of n\n" +
  "  --ignore <pattern>    extra ignore pattern (repeatable)\n" +
  "  --exclude <dir>       a directory to skip; the other spelling of --ignore\n" +
  "  --max-concurrency <n> per-file concurrency (default: 4)\n" +
  "  --max-bytes <n>       per-file size limit in bytes; a file above it is\n" +
  "                        skipped as too-large (default: 8388608, 8 MiB)\n" +
  "  --incremental         reuse per-file results from --cache-dir\n" +
  "  --cache-dir <dir>     cache location (default: .lunashield-cache)\n" +
  "  --fast-cache          trust (size, mtime) and skip reading unchanged files\n" +
  "                        (implies --incremental; opt-in, mtime is not a content proof)\n" +
  "  --taint <mode>        off|report|strict taint analysis (default: off)\n" +
  "  --baseline <path>     JSON report from an earlier scan; report only new findings\n"
}

///|
fn[T] fail(message : String) -> T {
  println("error: \{message} -> exit 2")
  @env.exit(2)
}

///|
fn split_csv(s : String) -> Array[String] {
  let out : Array[String] = []
  for raw in s.split(",") {
    let item = raw.trim().to_owned()
    if item.length() > 0 {
      out.push(item)
    }
  }
  out
}

///|
/// Minimal non-negative decimal parser (the stdlib strconv package is empty in
/// this toolchain build, so we own the three lines instead).
fn parse_uint(s : StringView) -> Int32? {
  guard s.length() > 0 else { return None }
  let mut n = 0
  for c in s {
    guard c >= '0' && c <= '9' else { return None }
    // ASCII '0' is 48; Char has no arithmetic, so subtract the code point.
    n = n * 10 + (c.to_uint().reinterpret_as_int() - 48)
  }
  Some(n)
}

///|
/// Parse a byte count: a positive integer that FITS an Int32.
///
/// The stdlib strconv package is empty in this toolchain build, so the
/// parser is the three lines above -- but the RANGE matters here in a way
/// it does not matter for a concurrency count. The limit is compared with
/// a file size, so a value that does not fit would WRAP: `parse_uint`
/// would hand back a number that is not the number the user wrote, and a
/// limit of `-1` makes every file too large while a limit of `0` makes
/// every file small enough. A value that does not fit is an argument
/// error, not a wrapped number.
fn parse_byte_limit(s : StringView) -> Int32? {
  guard s.length() > 0 else { return None }
  let mut n : Int64 = 0
  for c in s {
    guard c >= '0' && c <= '9' else { return None }
    n = n * 10 + (c.to_uint().reinterpret_as_int() - 48).to_int64()
    guard n <= 2147483647 else { return None }
  }
  if n >= 1 {
    Some(n.to_int())
  } else {
    None
  }
}

///|
fn parse_shard(s : String) -> (Int32, Int32)? {
  let parts = match s.find("/") {
    Some(i) => [s[:i].to_owned(), s[i + 1:].to_owned()]
    None => return None
  }
  let index = match parse_uint(parts[0].trim()) {
    Some(n) => n
    None => return None
  }
  let total = match parse_uint(parts[1].trim()) {
    Some(n) => n
    None => return None
  }
  guard total >= 1 && index < total else { return None }
  Some((index, total))
}

///|
fn arg_or_fail(args : Array[String], i : Int32) -> String {
  if i + 1 >= args.length() {
    fail("option \{args[i]} needs a value")
  }
  args[i + 1]
}

///|
fn one_of(value : String, allowed : Array[String]) -> Bool {
  for a in allowed {
    if a == value {
      return true
    }
  }
  false
}

///|
/// Parse an inline source: `<path>=<content>`.
///
/// The split is on the FIRST `=`, so a source that contains `=` in its text
/// keeps it.
fn parse_source(spec : String) -> @orchestrator.Source {
  match spec.find("=") {
    Some(i) =>
      @orchestrator.Source::{
        path: spec[:i].to_owned(),
        text: spec[i + 1:].to_owned(),
      }
    None => fail("--source needs <path>=<content>")
  }
}

///|
/// What the command line asked for.
pub(all) struct Opts {
  config : @config.ScanConfig
  out_dir : String
  baseline_path : String
  /// The named rule pack, or "" for the pack EMBEDDED in the artifact.
  rules_path : String
  sources : Array[@orchestrator.Source]
}

///|
/// The optional leading VERB of the command line.
const VERB_ANALYZE : String = "analyze"

///|
/// Drop the optional leading VERB.
///
/// `analyze` reads like a command, and a command that costs nothing is worth
/// having: `scan analyze <target>` is the same as `scan <target>`.
///
/// It is a VERB only when a TARGET follows it, and two rules say so:
///
///   * a following OPTION is not a target, so `scan analyze --format json`
///     keeps `analyze` as the target -- the invocation that worked before
///     the verb existed keeps working;
///   * a target that is really named `analyze` is written `./analyze`,
///     because a bare `analyze` in the target slot is the verb.
///
/// The rule is LEXICAL on purpose: it reads the same on all four backends,
/// and it does not depend on a filesystem that two of them do not have.
pub fn strip_verb(args : Array[String]) -> Array[String] {
  if args.length() > 1 && args[0] == VERB_ANALYZE && !args[1].has_prefix("-") {
    let out : Array[String] = []
    for i in 1..<args.length() {
      out.push(args[i])
    }
    return out
  }
  args
}

///|
/// Parse the command line.
///
/// `args` is the USER'S arguments -- the program's own name has already
/// been removed by `cli_args`, because the number of elements in front of
/// them depends on the backend (`process.argv` on JavaScript carries the
/// interpreter and the script as well).
///
/// This is shared by both entry points, and it never touches the filesystem:
/// a backend with no filesystem parses the same arguments and then refuses
/// the ones it cannot honour.
fn parse_args(raw : Array[String]) -> Opts {
  let args = strip_verb(raw)
  let mut root = ""
  let mut dir_target = ""
  let mut cfg = @config.default_config(".")
  let mut out_dir = ""
  let mut baseline_path = ""
  let mut rules_path = ""
  let sources : Array[@orchestrator.Source] = []
  let ignore_patterns : Array[String] = []
  let mut i = 0
  while i < args.length() {
    let arg = args[i]
    if arg == "--help" || arg == "-h" {
      println(usage())
      @env.exit(0)
    } else if arg == "--dir" {
      // The older spelling of the target slot. It is the same slot and the
      // same rules -- a coordinate or a path -- so it is kept.
      let value = arg_or_fail(args, i)
      dir_target = value
      i += 2
    } else if arg == "--lang" {
      let value = arg_or_fail(args, i)
      let langs = split_csv(value)
      guard langs.length() > 0 else {
        fail("--lang needs at least one language")
      }
      cfg = { ..cfg, langs, }
      i += 2
    } else if arg == "--rules" {
      let value = arg_or_fail(args, i)
      rules_path = value
      i += 2
    } else if arg == "--source" {
      let value = arg_or_fail(args, i)
      sources.push(parse_source(value))
      i += 2
    } else if arg == "--format" {
      let value = arg_or_fail(args, i)
      let formats = split_csv(value)
      guard formats.length() > 0 else {
        fail("--format needs at least one format")
      }
      for f in formats {
        guard @report.reporter_for(f) is Some(_) else {
          fail(
            "unknown format '\{f}', expected \{@report.supported_formats().join(",")}",
          )
        }
      }
      cfg = { ..cfg, formats, }
      i += 2
    } else if arg == "--out" {
      let value = arg_or_fail(args, i)
      out_dir = value
      i += 2
    } else if arg == "--fail-on" {
      let value = arg_or_fail(args, i)
      let parsed = match @config.parse_fail_on(value) {
        Some(f) => f
        None =>
          fail(
            "unknown severity '\{value}', expected critical|high|medium|low|info|never",
          )
      }
      cfg = { ..cfg, fail_on: parsed, }
      i += 2
    } else if arg == "--shard" {
      let value = arg_or_fail(args, i)
      let shard = match parse_shard(value) {
        Some(s) => s
        None =>
          fail("invalid shard '\{value}', expected <i>/<n> with 0 <= i < n")
      }
      cfg = { ..cfg, shard_index: shard.0, shard_total: shard.1, }
      i += 2
    } else if arg == "--ignore" {
      let value = arg_or_fail(args, i)
      ignore_patterns.push(value)
      i += 2
    } else if arg == "--exclude" {
      // The other spelling of --ignore. It names a directory, and the
      // matcher takes a directory name as a rule, so the two are the same
      // thing under two names.
      let value = arg_or_fail(args, i)
      ignore_patterns.push(value)
      i += 2
    } else if arg == "--fast-cache" {
      // Fast cache is an incremental-mode switch; enabling it alone is a
      // configuration error the user cannot debug, so imply --incremental.
      cfg = { ..cfg, incremental: true, fast_cache: true, }
      i += 1
    } else if arg == "--incremental" {
      cfg = { ..cfg, incremental: true, }
      i += 1
    } else if arg == "--cache-dir" {
      let value = arg_or_fail(args, i)
      cfg = { ..cfg, cache_dir: value, }
      i += 2
    } else if arg == "--baseline" {
      let value = arg_or_fail(args, i)
      baseline_path = value
      i += 2
    } else if arg == "--taint" {
      let value = arg_or_fail(args, i)
      let mode = match @config.parse_taint_mode(value) {
        Some(m) => m
        None =>
          fail("unknown taint mode '\{value}', expected off|report|strict")
      }
      cfg = { ..cfg, taint_mode: mode, }
      i += 2
    } else if arg == "--max-concurrency" {
      let value = arg_or_fail(args, i)
      let n = match parse_uint(value.trim()) {
        Some(n) => n
        None => fail("--max-concurrency needs a positive integer")
      }
      guard n >= 1 else { fail("--max-concurrency needs a positive integer") }
      cfg = { ..cfg, max_concurrency: n, }
      i += 2
    } else if arg == "--max-bytes" {
      let value = arg_or_fail(args, i)
      let n = match parse_byte_limit(value.trim()) {
        Some(n) => n
        None => fail("--max-bytes needs a positive integer")
      }
      cfg = { ..cfg, max_bytes: n, }
      i += 2
    } else if arg.has_prefix("--") {
      fail("unknown option '\{arg}'")
    } else {
      guard root.length() == 0 else {
        fail("unexpected extra argument '\{arg}'")
      }
      root = arg
      i += 1
    }
  }
  // The target slot has TWO spellings and exactly one value. Two of them
  // are an error rather than a silent winner: a caller who wrote both meant
  // two different trees, and picking one of them for them is a guess.
  if dir_target.length() > 0 {
    guard root.length() == 0 else {
      fail("a target and --dir cannot be combined")
    }
    root = dir_target
  }
  if sources.length() > 0 {
    guard root.length() == 0 else {
      fail("a target directory and --source cannot be combined")
    }
  } else {
    guard root.length() > 0 else {
      println(usage())
      println("error: missing scan target -> exit 2")
      @env.exit(2)
    }
  }
  cfg = { ..cfg, root, rules_path, ignore_patterns, }
  { config: cfg, out_dir, baseline_path, rules_path, sources, }
}

///|
/// Scan the sources the caller handed over, with the pack EMBEDDED in the
/// artifact.
///
/// This is the path that needs no filesystem at all, and it is the same
/// analysis the directory path runs: the same rules, the same queries, the
/// same taint verdicts and the same report.
fn scan_inline(
  opts : Opts,
) -> @orchestrator.ScanOutcome raise @orchestrator.ScanError {
  let pack = @orchestrator.embedded_rule_pack()
  let taint = @orchestrator.embedded_taint_setup(
    pack.rules.map(fn(r) { r.id }),
    opts.config.taint_mode,
  )
  @orchestrator.scan_sources(opts.config, pack.rules, taint.spec, opts.sources)
}

///|
/// One rendered report, on its way out.
pub(all) struct ReportEntry {
  format : String
  file_name : String?
  text : String
}

///|
/// The reports to emit, in the canonical order from `supported_formats`.
///
/// Never in user CSV order: mixed `--format` invocations must stay
/// byte-stable. The file name is `None` for the formats that go to STDOUT.
fn render(
  opts : Opts,
  outcome : @orchestrator.ScanOutcome,
  ctx : @report.ReportContext,
) -> Array[ReportEntry] {
  let out : Array[ReportEntry] = []
  for fmt in @report.supported_formats() {
    if !one_of(fmt, opts.config.formats) {
      continue
    }
    match @report.reporter_for(fmt) {
      None => ()
      Some(rep) => {
        let text = rep.render(outcome.result, ctx)
        match rep.file_name() {
          None => {
            out.push({ format: fmt, file_name: None, text, })
            if opts.config.incremental && fmt == "console" {
              out.push({
                format: fmt,
                file_name: None,
                text: "cache: \{outcome.cache_hits} hit, \{outcome.cache_misses} miss",
              })
            }
          }
          Some(name) => out.push({ format: fmt, file_name: Some(name), text, })
        }
      }
    }
  }
  out
}

///|
/// Whether two language lists are the same list.
fn same_langs(a : Array[String], b : Array[String]) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i in 0..<a.length() {
    if a[i] != b[i] {
      return false
    }
  }
  true
}

///|
/// The analysis parameters that were in effect, as command-line flags.
///
/// ONLY THE ONES THAT DEVIATE FROM THE DEFAULT appear. A reproduce command
/// that repeats the defaults is noise, and a command that carries the flags
/// which changed the result is the one that reproduces it -- the same rule
/// LunaFlow uses for its own `--funnel`.
///
/// The paths are relativized against the working directory, because the
/// report must not carry an absolute path: the same scan on two machines has
/// to produce the same bytes.
fn effective_params(opts : Opts, cwd : String) -> String {
  let parts : Array[String] = []
  if !same_langs(opts.config.langs, @config.all_languages()) {
    parts.push("--lang " + opts.config.langs.join(","))
  }
  if opts.config.taint_mode != @config.Off {
    parts.push("--taint " + @config.taint_mode_name(opts.config.taint_mode))
  }
  if opts.config.shard_total > 1 {
    parts.push(
      "--shard " +
      opts.config.shard_index.to_string() +
      "/" +
      opts.config.shard_total.to_string(),
    )
  }
  if opts.rules_path.length() > 0 {
    parts.push("--rules " + @report.relativize_path(opts.rules_path, cwd))
  }
  if opts.baseline_path.length() > 0 {
    parts.push("--baseline " + @report.relativize_path(opts.baseline_path, cwd))
  }
  if parts.length() == 0 {
    return ""
  }
  " " + parts.join(" ")
}

///|
/// The context the Markdown report carries: what was asked for, what was
/// actually read, and with which rules.
fn report_context(
  opts : Opts,
  source_root : String,
  rule_languages : Map[String, String],
  resolution : TargetResolution,
  cwd : String,
) -> @report.ReportContext {
  let target = if opts.config.root.length() > 0 {
    opts.config.root
  } else {
    "(inline sources)"
  }
  let pack = if opts.rules_path.length() > 0 {
    @report.relativize_path(opts.rules_path, cwd)
  } else {
    "embedded in the artifact"
  }
  let params = effective_params(opts, cwd)
  // A coordinate is fetched by the scanner itself, so the command that
  // reproduces the run is the published one; a directory is reproduced by the
  // CLI directly.
  let reproduce = if resolution.fetched {
    "moonx riantr/LunaShield@latest " + opts.config.root + params
  } else if opts.config.root.length() > 0 {
    "scan " + opts.config.root + params + " --format markdown --out <dir>"
  } else {
    "scan --source <path>=<source>" + params + " --format markdown --out <dir>"
  }
  {
    target,
    source_root,
    resolved_version: resolution.version,
    pinning: resolution.pinning,
    rule_pack: pack,
    taint_mode: @config.taint_mode_name(opts.config.taint_mode),
    rule_languages,
    reproduce,
  }
}

///|
/// Whether the run must exit with the gate code (1).
fn gated(opts : Opts, result : @core.ScanResult) -> Bool {
  for f in result.findings {
    if @config.meets_fail_on(opts.config, f.severity) {
      return true
    }
  }
  false
}

///|
/// How many findings trip the gate, for the line that says so.
fn gated_count(opts : Opts, result : @core.ScanResult) -> Int32 {
  let mut n = 0
  for f in result.findings {
    if @config.meets_fail_on(opts.config, f.severity) {
      n += 1
    }
  }
  n
}

///|
/// The threshold `--fail-on` named, spelled the way the option spells it.
fn fail_on_name(opts : Opts) -> String {
  match opts.config.fail_on {
    Never => "never"
    Threshold(sev) => @core.severity_name(sev)
  }
}

///|
/// The line that says WHICH gate tripped, for a CI log that only shows the
/// exit code: `gate: 3 findings >= high (--fail-on high) -> exit 1`.
/// Built from the same `meets_fail_on` predicate as `gated`, so the line
/// cannot name a threshold the exit code did not use.
fn gate_message(opts : Opts, result : @core.ScanResult) -> String {
  let n = gated_count(opts, result)
  let noun = if n == 1 { "finding" } else { "findings" }
  let threshold = fail_on_name(opts)
  "gate: " +
  n.to_string() +
  " " +
  noun +
  " >= " +
  threshold +
  " (--fail-on " +
  threshold +
  ") -> exit 1"
}
