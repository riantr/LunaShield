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
  "  --fail-on-confidence <level> high|medium|low: only findings at or above\n" +
  "                        this confidence trip the gate (default: low)\n" +
  "  --profile <name>      ci: require high confidence for the gate\n" +
  "                        (--fail-on-confidence high); taint stays as chosen\n" +
  "                        (default strict)\n" +
  "  --list-skipped        list every skipped file (console/JSON; JSON stores\n" +
  "                        skipped counts only by default)\n" +
  "  --show-refuted        list the findings the taint analysis refuted\n" +
  "  --shard <i>/<n>       scan only shard i of n\n" +
  "  --ignore <pattern>    extra operator ignore pattern (repeatable); matches\n" +
  "                        are skipped as excluded-by-operator\n" +
  "  --exclude <dir>       directory to skip (repeatable; the other spelling of\n" +
  "                        --ignore); pruned and recorded as excluded-by-operator\n" +
  "  --max-concurrency <n> per-file concurrency (default: 4)\n" +
  "  --max-bytes <n>       per-file size limit in bytes; a file above it is\n" +
  "                        skipped as too-large (default: 8388608, 8 MiB)\n" +
  "  --incremental         reuse per-file results from --cache-dir\n" +
  "  --cache-dir <dir>     cache location (default: .lunashield-cache)\n" +
  "  --fast-cache          trust (size, mtime) and skip reading unchanged files\n" +
  "                        (implies --incremental; opt-in, mtime is not a content proof)\n" +
  "  --taint <mode>        off|report|strict taint analysis (default: strict)\n" +
  "                        strict prunes hits the analysis refutes (sanitized /\n" +
  "                        no-source); report annotates confidence only; off is\n" +
  "                        the read-only preview (findings unchanged)\n" +
  "  --taint-extra <path>  extra taint manifest merged over the active one\n" +
  "                        (adds sources / sanitizers / sinks; repo-declared\n" +
  "                        guards and trust classes)\n" +
  "  --include-tests       scan test code and fixture trees too (default: paths\n" +
  "                        under tests/test/fixtures/__tests__, *_test.*,\n" +
  "                        *.test.*, *.spec.* are skipped as test-file; an\n" +
  "                        explicit single-file target is always scanned)\n" +
  "  --baseline <path>     JSON report from an earlier scan; report only new findings\n" +
  "  --write-baseline <path> write this run's JSON report to <path>; usable as\n" +
  "                        --baseline on a later run\n" +
  "  --self-check          run planted positive/negative controls against the\n" +
  "                        embedded pack and exit; needs no target or filesystem\n" +
  "  (source-tree gates: bash scripts/verify.sh; python scripts/gen_rulepack.py --check)\n"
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
  /// `--list-skipped`: emit the complete skipped-files list.
  list_skipped : Bool
  /// `--show-refuted`: list refuted hits in the console output.
  show_refuted : Bool
  /// `--self-check`: run planted positive/negative controls and exit.
  self_check : Bool
  /// `--write-baseline <path>`: write this run's JSON report to `<path>`.
  write_baseline_path : String
  /// The raw argv this process received (with `--source` payloads masked when
  /// rendered), recorded for the report's invocation section.
  raw_args : Array[String]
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
  let mut write_baseline_path = ""
  let mut rules_path = ""
  let mut profile_ci = false
  let mut confidence_explicit = false
  let mut list_skipped = false
  let mut show_refuted = false
  let mut self_check = false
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
    } else if arg == "--fail-on-confidence" {
      let value = arg_or_fail(args, i)
      let level = match @core.confidence_from_string(value) {
        Some(c) => c
        None => fail("unknown confidence '\{value}', expected high|medium|low")
      }
      cfg = { ..cfg, min_confidence: level, }
      confidence_explicit = true
      i += 2
    } else if arg == "--profile" {
      let value = arg_or_fail(args, i)
      guard value == "ci" else {
        fail("unknown profile '\{value}', expected ci")
      }
      profile_ci = true
      i += 2
    } else if arg == "--list-skipped" {
      list_skipped = true
      i += 1
    } else if arg == "--show-refuted" {
      show_refuted = true
      i += 1
    } else if arg == "--self-check" {
      self_check = true
      i += 1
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
    } else if arg == "--write-baseline" {
      let value = arg_or_fail(args, i)
      write_baseline_path = value
      i += 2
    } else if arg == "--include-tests" {
      cfg = { ..cfg, include_tests: true, }
      i += 1
    } else if arg == "--taint-extra" {
      let value = arg_or_fail(args, i)
      cfg = { ..cfg, taint_extra_path: value, }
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
  // `--profile ci` selects a gate that requires high confidence. It does NOT
  // weaken the taint mode: the default is already strict (refuted hits are
  // pruned), and an explicit --taint wins regardless of flag order.
  if profile_ci {
    if !confidence_explicit {
      cfg = { ..cfg, min_confidence: @core.High, }
    }
  }
  if self_check {
    guard root.length() == 0 &&
      dir_target.length() == 0 &&
      sources.length() == 0 else {
      fail("--self-check cannot be combined with a target or --source")
    }
    guard rules_path.length() == 0 else {
      fail(
        "--self-check uses the embedded rule pack; --rules cannot be combined with it",
      )
    }
    cfg = { ..cfg, root: "", rules_path: "", ignore_patterns, }
    return {
      config: cfg,
      out_dir,
      baseline_path,
      rules_path,
      sources,
      list_skipped,
      show_refuted,
      self_check,
      write_baseline_path,
      raw_args: raw,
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
  {
    config: cfg,
    out_dir,
    baseline_path,
    rules_path,
    sources,
    list_skipped,
    show_refuted,
    self_check,
    write_baseline_path,
    raw_args: raw,
  }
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
  extra_text : String?,
  extra_origin : String,
) -> @orchestrator.ScanOutcome raise @orchestrator.ScanError {
  let pack = @orchestrator.embedded_rule_pack()
  let rule_ids = pack.rules.map(fn(r) { r.id })
  let base = @orchestrator.embedded_taint_setup(
    rule_ids,
    opts.config.taint_mode,
  )
  let taint = @orchestrator.add_taint_extra(
    base,
    rule_ids,
    opts.config.taint_mode,
    extra_text,
    extra_origin,
  )
  @orchestrator.scan_sources(
    opts.config,
    pack.rules,
    @orchestrator.taint_spec_for_scan(taint),
    opts.sources,
    rules_digest=pack.digest,
  )
}

///|
/// One planted control for `--self-check`: a small source and the rule id it
/// must produce (or `""` when the source must produce no finding at all).
priv struct SelfCheckCase {
  path : String
  text : String
  expected : String
}

///|
/// The planted controls. They run through the SAME `scan_sources` pipeline
/// (embedded pack, real query engine, real taint-off scoring) as a normal
/// scan, so a zero-finding run has a control that proves the pipeline fired.
fn self_check_cases() -> Array[SelfCheckCase] {
  [
    { path: "probe.js", text: "eval(userInput);\n", expected: "JS001", },
    { path: "probe_eval.py", text: "eval(user_input)\n", expected: "PY001", },
    {
      path: "probe_system.py",
      text: "os.system(user_input)\n",
      expected: "PY012",
    },
    {
      path: "probe.mbt",
      text: "fn main {\n  @process.run(cmd, args)\n}\n",
      expected: "MB001",
    },
    { path: "probe.c", text: "system(user_input);\n", expected: "C001", },
    { path: "probe_safe.js", text: "const x = 1;\n", expected: "", },
  ]
}

///|
/// Run the planted positive/negative controls against the embedded rule pack.
///
/// Returns the report text and whether any control failed. A failed control
/// is an INTERNAL failure (exit 3 from the CLI), never the findings exit code
/// (1): exit 1 means "findings at or above the threshold", not "the scanner
/// could not prove it works".
pub fn self_check_report() -> (String, Bool) {
  let pack = @orchestrator.embedded_rule_pack() catch {
    @orchestrator.ScanError(message~) =>
      return ("self-check: FAILED -- embedded rule pack: \{message}", true)
  }
  let cases = self_check_cases()
  let sources : Array[@orchestrator.Source] = []
  for c in cases {
    sources.push({ path: c.path, text: c.text, })
  }
  let outcome = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
    rules_digest=pack.digest,
  )
  let failures : Array[String] = []
  let mut pos_total = 0
  let mut pos_fired = 0
  let mut neg_total = 0
  let mut neg_silent = 0
  for c in cases {
    if c.expected.length() > 0 {
      pos_total += 1
      let mut fired = false
      for f in outcome.result.findings {
        if f.primary.path == c.path && f.rule_id == c.expected {
          fired = true
        }
      }
      if fired {
        pos_fired += 1
      } else {
        failures.push("positive \{c.path} did not fire \{c.expected}")
      }
    } else {
      neg_total += 1
      let mut fired_any = false
      for f in outcome.result.findings {
        if f.primary.path == c.path {
          fired_any = true
          failures.push("negative \{c.path} fired \{f.rule_id}")
        }
      }
      if !fired_any {
        neg_silent += 1
      }
    }
  }
  let scope = "scope: \{outcome.result.stats.files_scanned} files scanned, \{outcome.result.stats.bytes_scanned} bytes, \{pack.rules.length()} rules enabled, taint off"
  if failures.length() == 0 {
    (
      "self-check: \{pos_fired}/\{pos_total} positive controls fired, \{neg_silent}/\{neg_total} negative controls silent\n" +
      scope,
      false,
    )
  } else {
    ("self-check: FAILED\n" + failures.join("\n") + "\n" + scope, true)
  }
}

///|
/// Print the self-check report and exit 0 when every control fired, 3 when
/// one failed (a runtime/internal failure, distinct from the gate's exit 1).
fn run_self_check() -> Unit {
  let (text, failed) = self_check_report()
  println(text)
  if failed {
    println("error: self-check failed -> exit 3")
    @env.exit(3)
  }
  @env.exit(0)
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
/// Quote one command-line argument for the report's invocation / reproduction
/// lines when it carries whitespace or shell metacharacters.
fn shell_quote(arg : String) -> String {
  let mut needs = false
  for c in arg {
    if c == ' ' ||
      c == '\t' ||
      c == '\n' ||
      c == '"' ||
      c == '\'' ||
      c == ';' ||
      c == '&' ||
      c == '|' ||
      c == '<' ||
      c == '>' ||
      c == '(' ||
      c == ')' ||
      c == '$' ||
      c == '`' {
      needs = true
    }
  }
  if !needs && arg.length() > 0 {
    return arg
  }
  let parts : Array[String] = []
  for c in arg {
    if c == '"' {
      parts.push("\\\"")
    } else {
      parts.push("\{c}")
    }
  }
  "\"" + parts.join("") + "\""
}

///|
/// Mask the payload of `--source <path>=<content>`: the report keeps the path
/// and replaces the inline source text with `<source>`.
fn mask_source_arg(value : String) -> String {
  match value.find("=") {
    Some(i) => value[:i].to_owned() + "=<source>"
    None => "<source>"
  }
}

///|
/// The argv the scanner received, shell-quoted, with `--source` payloads
/// masked so the report stays bounded and deterministic.
fn invocation_string(raw : Array[String], cwd : String) -> String {
  let parts : Array[String] = []
  let mut i = 0
  while i < raw.length() {
    let arg = raw[i]
    if arg == "--source" {
      parts.push(arg)
      if i + 1 < raw.length() {
        parts.push(
          shell_quote(@report.relativize_path(mask_source_arg(raw[i + 1]), cwd)),
        )
        i += 2
        continue
      }
      i += 1
      continue
    }
    parts.push(shell_quote(@report.relativize_path(arg, cwd)))
    i += 1
  }
  parts.join(" ")
}

///|
/// The analysis parameters that were in effect, as command-line flags.
///
/// The gate and taint mode are ALWAYS spelled out, because those defaults are
/// part of what the command reproduced (`--taint strict --fail-on high
/// --fail-on-confidence low`). The rest appear only when they deviate from
/// the default: a command that carries the flags which changed the result is
/// the one that reproduces it.
///
/// The paths are relativized against the working directory, because the
/// report must not carry an absolute path: the same scan on two machines has
/// to produce the same bytes.
fn effective_params(opts : Opts, cwd : String) -> String {
  let parts : Array[String] = []
  parts.push("--taint " + @config.taint_mode_name(opts.config.taint_mode))
  parts.push("--fail-on " + fail_on_name(opts))
  parts.push(
    "--fail-on-confidence " + @core.confidence_name(opts.config.min_confidence),
  )
  if !same_langs(opts.config.langs, @config.all_languages()) {
    parts.push("--lang " + opts.config.langs.join(","))
  }
  if opts.config.taint_extra_path.length() > 0 {
    parts.push(
      "--taint-extra " +
      shell_quote(@report.relativize_path(opts.config.taint_extra_path, cwd)),
    )
  }
  if opts.config.include_tests {
    parts.push("--include-tests")
  }
  if opts.list_skipped {
    parts.push("--list-skipped")
  }
  if opts.show_refuted {
    parts.push("--show-refuted")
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
    parts.push(
      "--rules " + shell_quote(@report.relativize_path(opts.rules_path, cwd)),
    )
  }
  if opts.baseline_path.length() > 0 {
    parts.push(
      "--baseline " +
      shell_quote(@report.relativize_path(opts.baseline_path, cwd)),
    )
  }
  for pattern in opts.config.ignore_patterns {
    parts.push("--ignore " + shell_quote(pattern))
  }
  if opts.config.max_bytes != @config.DEFAULT_MAX_BYTES {
    parts.push("--max-bytes " + opts.config.max_bytes.to_string())
  }
  " " + parts.join(" ")
}

///|
/// The context the Markdown report carries: what was asked for, what was
/// actually read, and with which rules.
fn report_context(
  opts : Opts,
  outcome : @orchestrator.ScanOutcome,
  source_root : String,
  resolution : TargetResolution,
  cwd : String,
  tree_version : String,
  gate_findings : Int32,
  gate_fired : Bool,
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
  // `--out` is part of the command only when the run named one; without it
  // the report's §10 note states where the Markdown file lands by default.
  let out_part = if opts.out_dir.length() > 0 {
    " --out " + shell_quote(@report.relativize_path(opts.out_dir, cwd))
  } else {
    ""
  }
  // A coordinate is fetched by the scanner itself, so the command that
  // reproduces the run is the published one; a directory is reproduced by the
  // CLI directly.
  let reproduce = if resolution.fetched {
    "moonx riantr/LunaShield@\{@report.ANALYZER_VERSION} " +
    shell_quote(opts.config.root) +
    " --format markdown" +
    out_part +
    params
  } else if opts.config.root.length() > 0 {
    "scan " +
    shell_quote(@report.relativize_path(opts.config.root, cwd)) +
    " --format markdown" +
    out_part +
    params
  } else {
    "scan --source <path>=<source> --format markdown" + out_part + params
  }
  {
    target,
    source_root,
    resolved_version: resolution.version,
    pinning: resolution.pinning,
    rule_pack: pack,
    taint_mode: @config.taint_mode_name(opts.config.taint_mode),
    rule_languages: outcome.rule_languages,
    rule_count: outcome.rule_count,
    rules_sha256: outcome.rules_digest,
    tree_version,
    scanned_by_language: outcome.scanned_by_language,
    gate_fail_on: fail_on_name(opts),
    gate_min_confidence: @core.confidence_name(opts.config.min_confidence),
    gate_findings,
    gate_fired,
    reproduce,
    invocation: invocation_string(opts.raw_args, cwd),
    list_skipped: opts.list_skipped,
    show_refuted: opts.show_refuted,
  }
}

///|
/// Whether the run must exit with the gate code (1).
fn gated(opts : Opts, result : @core.ScanResult) -> Bool {
  for f in result.findings {
    if @config.meets_fail_on(opts.config, f.severity) &&
      @config.meets_min_confidence(opts.config, f.confidence) {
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
    if @config.meets_fail_on(opts.config, f.severity) &&
      @config.meets_min_confidence(opts.config, f.confidence) {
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
  // The gated findings are broken down by taint verdict, so a CI log shows
  // whether the gate fired on confirmed flows or on unverified ones (the
  // latter can be cleared by --fail-on-confidence high or by declaring a
  // sanitizer in taint.json / --taint-extra).
  let mut confirmed = 0
  let mut refuted_gated = 0
  let mut unverified = 0
  // A finding whose verdict is `not-applicable` (the rule is not a taint
  // sink, or taint did not run) is counted in `unverified` above, but its
  // CONFIDENCE is still `high` -- so `--profile ci` would NOT clear it. The
  // hint below therefore reads the confidence, not the verdict bucket.
  let mut high_confidence = 0
  for f in result.findings {
    if @config.meets_fail_on(opts.config, f.severity) &&
      @config.meets_min_confidence(opts.config, f.confidence) {
      if f.confidence == @core.High {
        high_confidence += 1
      }
      match f.taint_verdict {
        @core.Confirmed => confirmed += 1
        @core.Sanitized => refuted_gated += 1
        @core.NoSource => refuted_gated += 1
        @core.Unresolved => unverified += 1
        @core.NotApplicable => unverified += 1
      }
    }
  }
  let mut breakdown = "; " +
    confirmed.to_string() +
    " confirmed + " +
    unverified.to_string() +
    " unverified"
  if refuted_gated > 0 {
    breakdown = breakdown + " + " + refuted_gated.to_string() + " refuted"
  }
  let mut refuted = 0
  for r in result.refuted_findings {
    if !r.pruned {
      refuted += 1
    }
  }
  let refuted_note = if refuted > 0 {
    "; " +
    refuted.to_string() +
    " refuted (severity unchanged -- use --taint strict to prune)"
  } else {
    ""
  }
  let base = if opts.config.min_confidence == @core.Low {
    "gate: " +
    n.to_string() +
    " " +
    noun +
    " >= " +
    threshold +
    " (--fail-on " +
    threshold +
    breakdown +
    refuted_note +
    ") -> exit 1"
  } else {
    let confidence = @core.confidence_name(opts.config.min_confidence)
    "gate: " +
    n.to_string() +
    " " +
    noun +
    " >= " +
    threshold +
    " with confidence >= " +
    confidence +
    " (--fail-on " +
    threshold +
    " --fail-on-confidence " +
    confidence +
    breakdown +
    refuted_note +
    ") -> exit 1"
  }
  // Only claim `--profile ci` clears the gate when it actually would: every
  // gated finding is below high confidence, so requiring high confidence
  // leaves zero findings to gate on.
  if n > 0 && high_confidence == 0 {
    let verb = if n == 1 { "is" } else { "are" }
    return base +
      "\nhint: 0 of " +
      n.to_string() +
      " gated " +
      noun +
      " " +
      verb +
      " high confidence; rerun with --profile ci (--fail-on-confidence high) to gate on high-confidence findings only"
  }
  base
}
