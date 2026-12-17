// The FILESYSTEM half of the scanner: discover -> read -> scan -> cache.
//
// This file is compiled for `native` and `wasm` ONLY, because
// `moonbitlang/core/async/fs` exists on those two backends alone -- the
// toolchain declares every file of that package as `["native", "wasm"]`, and
// on `wasm-gc` and `js` it compiles to an empty stub.
//
// The pure half -- the part that actually decides what is a finding -- is in
// `scan.mbt` and runs on every backend.
//
// All ordering happens at the end, so task completion order can never leak
// into the report.

///|
/// The concurrency the scan actually uses.
///
/// It lives HERE and not in `scan.mbt` because it is only used here, and
/// `scan.mbt` is compiled for EVERY backend: a helper that only the
/// filesystem half uses would be reported as an unused function on the two
/// backends where the filesystem half does not compile.
fn effective_concurrency(requested : Int32) -> Int32 {
  if requested > 0 {
    requested
  } else {
    4
  }
}

///|
/// Everything `scan_one` needs to consult the incremental cache.
priv struct CacheCtx {
  dir : String
  rules_digest : String
  taint_digest : String
  analyzer_version : String
  /// Trust `(size, mtime)` probes and skip reading unchanged files.
  fast_cache : Bool
}

///|
/// Load and validate a rule pack. Accepts either a `rules.json` file or a
/// directory containing one.
///
/// An empty path means the pack EMBEDDED in the artifact -- the default, and
/// the only pack the published WASM module can use.
pub async fn load_rule_pack(rules_path : String) -> RulePack {
  if rules_path.length() == 0 {
    return embedded_rule_pack()
  }
  let path = rules_file(rules_path)
  let text = @fs.read_text(path) catch {
    _ => raise ScanError(message="cannot read rules file: \{path}")
  }
  parse_rule_pack(text, path)
}

///|
/// Enabled rules only, for callers that do not need the cache digest.
pub async fn load_rules(rules_path : String) -> Array[@rule.Rule] {
  load_rule_pack(rules_path).rules
}

///|
/// Load the optional taint manifest from disk. A missing file is a no-op — the
/// safe default that keeps pre-S4b behaviour — while a malformed or
/// inconsistent one is a setup error when the user explicitly asked for
/// taint analysis.
async fn load_taint(
  rules_path : String,
  rule_ids : Array[String],
  mode : @config.TaintMode,
  extra_path : String,
) -> TaintSetup {
  let extra_text : String? = if extra_path.length() > 0 {
    Some(
      @fs.read_text(extra_path) catch {
        _ =>
          raise ScanError(message="cannot read taint extra file: \{extra_path}")
      },
    )
  } else {
    None
  }
  let base = if rules_path.length() == 0 {
    embedded_taint_setup(rule_ids, mode)
  } else {
    let path = taint_file(rules_path)
    // A missing manifest is a no-op and so is an unreadable one: the safe
    // default that keeps pre-S4b behaviour. Only a manifest that is present
    // and malformed is an error.
    let text : String? = Some(@fs.read_text(path)) catch { _ => None }
    parse_taint_setup(text, path, rule_ids, mode)
  }
  add_taint_extra(base, rule_ids, mode, extra_text, extra_path)
}

///|
/// Union of the extensions of the requested languages.
fn extensions_for(langs : Array[String]) -> Array[String] {
  let out : Array[String] = []
  for id in langs {
    match @lang.spec_by_id(id) {
      Some(spec) =>
        for e in spec.extensions {
          out.push(e)
        }
      None => ()
    }
  }
  out
}

///|
/// Join the scan root with a root-relative path for IO. Reports always use the
/// relative form, so this is the only place absolute-ish paths may appear.
fn fs_path(root : String, rel : String) -> String {
  if root == "" || root == "." {
    return rel
  }
  let mut base = root
  while base.length() > 1 && base.rev_find("/") == Some(base.length() - 1) {
    base = base[:base.length() - 1].to_owned()
  }
  base + "/" + rel
}

///|
/// Replay a cached result without reading the file body.
///
/// Returns `None` on any miss (no probe, stale entry, oversized file, stat
/// failure) so the caller falls back to the strict path — which also produces
/// the correct Skip reason for files this path declines to handle.
async fn fast_cached_scan(
  root : String,
  path : String,
  max_bytes : Int32,
  ctx : CacheCtx,
) -> FileScan? {
  let abs = fs_path(root, path)
  let size = @fs.file_size(abs) catch { _ => return None }
  if size > max_bytes.to_int64() {
    return None
  }
  // The core async runtime returns a Timestamp, not the (sec, nsec) pair the
  // standalone runtime returned; the two accessors keep the pair's shape.
  let stamp = @fs.mtime(abs) catch { _ => return None }
  let mtime_sec = stamp.sec()
  let mtime_nsec = stamp.nsec()
  let probe = match
    @cache.load_probe(ctx.dir, path, size, mtime_sec, mtime_nsec) {
    Some(p) => p
    None => return None
  }
  let entry = match
    @cache.load(
      ctx.dir,
      probe.entry_key,
      path,
      probe.content_hash,
      ctx.rules_digest,
      ctx.taint_digest,
      ctx.analyzer_version,
    ) {
    Some(e) => e
    None => return None
  }
  Some({
    findings: entry.findings.map(@cache.from_cached),
    raw_hits: entry.raw_hits,
    warnings: entry.warnings.map(@cache.warning_from_cached),
    refuted: entry.refuted_findings.map(@cache.refuted_from_cached),
    suppressed: entry.suppressed_findings.map(@cache.suppressed_from_cached),
    skipped: None,
    bytes: entry.bytes,
    cache_hit: true,
    language: match @lang.spec_by_path(path) {
      Some(s) => s.id
      None => ""
    },
  })
}

///|
/// Full pipeline for one file: read, parse, run rules, drop suppressed hits,
/// then (optionally) persist or reuse a cache entry.
async fn scan_one(
  root : String,
  path : String,
  rules : Array[@rule.Rule],
  max_bytes : Int32,
  cache : CacheCtx?,
  taint_spec : @taint.TaintSpec?,
  taint_mode : @config.TaintMode,
) -> FileScan {
  match cache {
    Some(ctx) =>
      if ctx.fast_cache {
        match fast_cached_scan(root, path, max_bytes, ctx) {
          Some(fs) => return fs
          None => ()
        }
      }
    None => ()
  }
  match @source-file.read_source(fs_path(root, path), max_bytes) {
    @source-file.Skip(reason) =>
      {
        findings: [],
        raw_hits: 0,
        warnings: [],
        refuted: [],
        suppressed: [],
        skipped: Some("\{path} (\{@source-file.skip_reason_name(reason)})"),
        bytes: 0,
        cache_hit: false,
        language: "",
      }
    @source-file.Text(text) => {
      let spec = match @lang.spec_by_path(path) {
        Some(s) => s
        None =>
          return {
            findings: [],
            raw_hits: 0,
            warnings: [],
            refuted: [],
            suppressed: [],
            skipped: Some("\{path} (unregistered-language)"),
            bytes: 0,
            cache_hit: false,
            language: "",
          }
      }
      let bytes = @source-file.byte_len(text)
      let ctx = match cache {
        Some(c) => c
        None => {
          let fs = analyze(
            path, spec, text, rules, bytes, taint_spec, taint_mode,
          )
          return fs
        }
      }
      // Cache lookups still read the file (the key is content-addressed); what
      // they skip is parsing and Query execution, which dominate CPU time.
      let content_hash = @source-file.sha256_hex(text)
      let key = @cache.entry_key(
        path,
        content_hash,
        ctx.rules_digest,
        ctx.taint_digest,
        ctx.analyzer_version,
      )
      match
        @cache.load(
          ctx.dir,
          key,
          path,
          content_hash,
          ctx.rules_digest,
          ctx.taint_digest,
          ctx.analyzer_version,
        ) {
        Some(entry) =>
          {
            findings: entry.findings.map(@cache.from_cached),
            raw_hits: entry.raw_hits,
            warnings: entry.warnings.map(@cache.warning_from_cached),
            refuted: entry.refuted_findings.map(@cache.refuted_from_cached),
            suppressed: entry.suppressed_findings.map(
              @cache.suppressed_from_cached,
            ),
            skipped: None,
            bytes: entry.bytes,
            cache_hit: true,
            language: spec.id,
          }
        None => {
          let fs = analyze(
            path, spec, text, rules, bytes, taint_spec, taint_mode,
          )
          @cache.save(
            ctx.dir,
            @cache.make_entry(
              path,
              content_hash,
              ctx.rules_digest,
              ctx.taint_digest,
              ctx.analyzer_version,
              fs.bytes,
              fs.raw_hits,
              fs.findings,
              fs.refuted,
              fs.suppressed,
              fs.warnings,
            ),
          )
          // Record the probe so a later --fast-cache run can skip reading this
          // file. Only written when the fast path is on, so the default cache
          // layout is unchanged.
          if ctx.fast_cache {
            let size = @fs.file_size(fs_path(root, path)) catch {
              _ => return fs
            }
            let stamp = @fs.mtime(fs_path(root, path)) catch { _ => return fs }
            let mtime_sec = stamp.sec()
            let mtime_nsec = stamp.nsec()
            @cache.save_probe(ctx.dir, {
              path,
              size,
              mtime_sec,
              mtime_nsec,
              content_hash,
              entry_key: key,
            })
          }
          fs
        }
      }
    }
  }
}

///|
/// Whether `path` is a regular file (or a symlink to one). A target that is a
/// file is scanned as itself instead of being handed to the directory walker,
/// where `readdir` failed and the whole target became one `unreadable` skip.
async fn is_file_target(path : String) -> Bool {
  let kind = @fs.kind(path) catch { _ => @fs.FileKind::Unknown }
  match kind {
    @fs.FileKind::Regular => true
    @fs.FileKind::SymLink => true
    _ => false
  }
}

///|
/// Split a target path into its parent directory and its base name. Used for
/// a single-file target so the file keeps its own name in the report while
/// `fs_path` still reads the right location.
fn split_file_target(path : String) -> (String, String) {
  let mut sep : Int32 = -1
  match path.rev_find("/") {
    Some(i) => sep = i
    None => ()
  }
  match path.rev_find("\\") {
    Some(i) => if i > sep { sep = i }
    None => ()
  }
  if sep < 0 {
    ("", path)
  } else {
    (path[:sep].to_owned(), path[sep + 1:].to_owned())
  }
}

///|
/// Run a full scan. Files are discovered once, filtered by shard and language,
/// then processed concurrently with a semaphore cap. Aggregation is sorted, so
/// the output is identical across runs and across thread schedules.
///
/// `analyzer_version` participates in the cache key so a new build never reuses
/// results produced by different logic.
pub async fn scan(
  config : @config.ScanConfig,
  analyzer_version? : String,
) -> ScanOutcome {
  let pack = load_rule_pack(config.rules_path)
  let rules = pack.rules
  if rules.length() == 0 {
    raise ScanError(
      message="no enabled rules in \{rules_file(config.rules_path)}",
    )
  }
  let analyzer = match analyzer_version {
    Some(v) => v
    None => "0.4.17"
  }
  let taint = load_taint(
    config.rules_path,
    rules.map(fn(r) { r.id }),
    config.taint_mode,
    config.taint_extra_path,
  )
  let cache : CacheCtx? = if config.incremental {
    Some({
      dir: config.cache_dir,
      rules_digest: pack.digest,
      taint_digest: taint.digest,
      analyzer_version: analyzer,
      fast_cache: config.fast_cache,
    })
  } else {
    None
  }
  let extensions = extensions_for(config.langs)
  // A target that is a FILE is scanned as itself. It is not walked: walking a
  // file made `readdir` fail, which produced `0 scanned, 1 skipped
  // (unreadable)` and exit 0 -- indistinguishable from a clean file. A file
  // whose language is not registered (or not selected by --lang) is refused
  // with an argument error instead of being silently skipped.
  let single_file_target = is_file_target(config.root)
  let (io_root, files, skipped) : (String, Array[String], Array[String]) = if single_file_target {
    let (parent, base) = split_file_target(config.root)
    match @lang.spec_by_path(base) {
      None =>
        raise ScanError(
          message="target is a file with no registered language: " + config.root,
        )
      Some(spec) =>
        if !config.langs.contains(spec.id) {
          raise ScanError(
            message="target file is \{spec.id}, which --lang does not select: " +
              config.root,
          )
        }
    }
    let selected : Array[String] = []
    if @config.in_shard(config, base) {
      selected.push(base)
    }
    (parent, selected, [])
  } else {
    let discovered = @source-file.discover(
      config.root,
      extensions,
      [".gitignore", ".sastignore"],
      extra_patterns=config.ignore_patterns,
      include_tests=config.include_tests,
    )
    let selected : Array[String] = []
    for path in discovered.files {
      if @config.in_shard(config, path) {
        selected.push(path)
      }
    }
    let skip_entries : Array[String] = []
    for s in discovered.skipped {
      skip_entries.push(
        "\{s.path} (\{@source-file.skip_reason_name(s.reason)})",
      )
    }
    (config.root, selected, skip_entries)
  }

  // `off` has no active spec; a valid manifest still yields a preview spec so
  // the refuted audit list and the console note match the other modes.
  let scan_spec = taint_spec_for_scan(taint)
  let results : Array[FileScan] = []
  let sem = @semaphore.Semaphore(effective_concurrency(config.max_concurrency))
  @async.with_task_group <| group => {
    for path in files {
      group.spawn_bg(() => {
        sem.acquire()
        defer sem.release()
        let fs = scan_one(
          io_root,
          path,
          rules,
          config.max_bytes,
          cache,
          scan_spec,
          config.taint_mode,
        )
        results.push(fs)
      })
    }
  }

  let has_cache = match cache {
    Some(_) => true
    None => false
  }
  // A target the user named explicitly must not come back as "clean" because
  // its only file was skipped (binary, invalid UTF-8, unreadable, too large):
  // `0 scanned, 1 skipped, exit 0` is indistinguishable from a clean file. A
  // single-file target that could not be analysed is refused instead.
  if single_file_target {
    for fs in results {
      match fs.skipped {
        Some(reason) =>
          raise ScanError(
            message="target file could not be analysed: \{reason}",
          )
        None => ()
      }
    }
  }
  aggregate(
    results,
    skipped,
    rules.length(),
    has_cache,
    language_map(rules),
    pack.digest,
  )
}
