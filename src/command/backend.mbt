///|
/// The backend bridge, on the backends that HAVE a filesystem.
///
/// `moonbitlang/core/async/fs` exists on `native` and `wasm` only, so the
/// three filesystem operations the CLI needs -- read a file, write a report,
/// scan a directory tree -- are declared here and implemented in the stub
/// for the other two backends.
///
/// The split is per FILE and not per package, so the CLI itself is compiled
/// for every backend: on `wasm-gc` and `js` it runs, and it says what it
/// cannot do instead of failing to exist.
pub const HAS_FILESYSTEM : Bool = true

///|
/// Read a file's text. `None` when the file does not exist.
pub async fn read_text_file(path : String) -> String? {
  let text = @fs.read_text(path) catch { _ => return None }
  Some(text)
}

///|
/// Write a report file into `dir`, creating the directory if needed.
///
/// Returns the path that was written, so the caller can say WHERE the report
/// landed instead of assuming.
pub async fn write_report_file(
  dir : String,
  name : String,
  content : String,
) -> String {
  @fs.mkdir(dir, recursive=true, allow_existing=true)
  let path = dir + "/" + name
  @fs.write_text(path, content)
  path
}

///|
/// Write `content` to an explicit file path, creating the parent directory
/// when needed. Used by `--write-baseline <path>`; returns the path written.
pub async fn write_text_at(path : String, content : String) -> String {
  let mut sep : Int32 = -1
  match path.rev_find("/") {
    Some(i) => sep = i
    None => ()
  }
  match path.rev_find("\\") {
    Some(i) => if i > sep { sep = i }
    None => ()
  }
  if sep > 0 {
    let dir = path[:sep].to_owned()
    @fs.mkdir(dir, recursive=true, allow_existing=true)
  }
  @fs.write_text(path, content)
  path
}

///|
/// Scan a directory tree on disk.
pub async fn scan_tree(
  config : @config.ScanConfig,
) -> @orchestrator.ScanOutcome {
  @orchestrator.scan(config)
}

///|
/// Fetch a module through `moon fetch` and report where it landed.
///
/// THE FETCH'S OUTPUT IS NOT CAPTURED, and that is a decision rather than a
/// limitation. The redirection API of `moonbitlang/core/async/process` changed
/// shape between the core versions the toolchain ships -- MEASURED, core
/// 0.10.19 -> 0.10.20, `run`'s `stdout~` went from `&ProcessOutput` to
/// `ProcessOutput` -- so a call that captures the output compiles against ONE
/// core version and not the other, and the toolchain, not this module, decides
/// which core is in play.
///
/// The version comes from the FILESYSTEM, which is the authority anyway: the
/// directories the fetch wrote are the thing that is actually scanned, and
/// nothing has to be parsed out of free-form log text to find them.
///
/// The fetch runs QUIET, so it prints nothing on success, and it inherits the
/// parent's streams, so its error message -- the useful part -- reaches the
/// user directly.
pub async fn fetch_module(coord : Coordinate, cwd : String) -> FetchResult {
  let spec = coord.author + "/" + coord.name
  let pinned = coord.version.length() > 0 && coord.version != "latest"
  let request = if pinned { spec + "@" + coord.version } else { spec }
  let result = @process.run(
    "moon",
    ["fetch", request, "--no-update", "--quiet"],
    inherit_env=true,
    cwd~,
    no_console_window=true,
  )
  let code = result.exit_code
  let base = path_join(
    path_join(path_join(cwd, ".repos"), coord.author),
    coord.name,
  )
  let versions = @fs.readdir(base, sort=true) catch { _ => [] }
  let mut version = if pinned { coord.version } else { "" }
  if version.length() == 0 {
    version = pin_version(versions)
  }
  let root = if version.length() == 0 { base } else { path_join(base, version) }
  let ok = code == 0 && version.length() > 0 && @fs.exists(root)
  let note = if ok {
    "fetched " + request + " -> " + root
  } else {
    "`moon fetch " +
    request +
    "` exited with code " +
    code.to_string() +
    "; no version directory under " +
    base
  }
  { root, version, ok, note, }
}

///|
/// Resolve the TARGET the command line named into a directory to scan.
///
/// A coordinate is fetched; a path is itself.
///
/// THE ORDER MATTERS, AND THE FILESYSTEM DECIDES IT. A coordinate and a
/// relative path can be the same two words: `w/src` and
/// `riantr/LunaShield` are both two segments that a registry name accepts,
/// and no rule about characters can tell them apart. The filesystem can --
/// a directory that is THERE is a directory, and only a name that is not
/// there can be a module the registry has yet to hand over.
///
/// So the existence check comes FIRST, and the character rules come second,
/// and the character rules do the job the existence check cannot: they keep
/// `C:\src` and `a/b/c` off the coordinate path entirely.
///
/// AND WHAT IS NEITHER IS AN ERROR. A target that is not a directory that
/// exists and not a coordinate the parser understands cannot be scanned, and
/// a scan of nothing reports a clean bill of health for a target that was
/// never read -- which is the worst thing a security scanner can say. So it
/// fails with an argument error instead, and the message names what was not
/// found.
pub async fn resolve_target(root : String, cwd : String) -> TargetResolution {
  if @fs.exists(path_join(cwd, root)) {
    return local_resolution(root)
  }
  match parse_coordinate(root) {
    None => fail("no such directory, and not a module coordinate: " + root)
    Some(coord) => {
      let fetched = fetch_module(coord, cwd)
      if !fetched.ok {
        fail("cannot fetch " + root + ": " + fetched.note)
      }
      fetched_resolution(fetched.root, coord.version, fetched.version)
    }
  }
}
