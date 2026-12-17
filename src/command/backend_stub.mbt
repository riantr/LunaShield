///|
/// The backend bridge, on the backends that do NOT have a filesystem.
///
/// `wasm-gc` and `js` have no `moonbitlang/core/async/fs`, so there is no
/// directory to walk and no file to read. The CLI still EXISTS on these
/// backends: it scans the sources it is handed directly, through `--source`,
/// and it says plainly when an option needs a filesystem it does not have.
///
/// THE FUNCTIONS HERE ARE SYNCHRONOUS, and that is not an accident. They
/// await nothing -- there is nothing to await without a filesystem -- and an
/// `async` annotation on a function that never awaits is a warning the
/// toolchain is right to raise: MEASURED, `moon check --target js` reported
/// five `unused_async` warnings for this file.
///
/// The names and the signatures match `backend.mbt` exactly, so the caller
/// does not know which backend it is on.
pub const HAS_FILESYSTEM : Bool = false

///|
/// There is no filesystem, so there is no file to read.
pub fn read_text_file(path : String) -> String? {
  let _ = path
  None
}

///|
/// There is no filesystem, so the report goes to STDOUT instead of a file.
/// The content is unchanged, so the report is the same report.
///
/// The returned path is EMPTY: nothing was written, and the caller must not
/// claim a file exists.
pub fn write_report_file(
  dir : String,
  name : String,
  content : String,
) -> String {
  let _ = dir
  let _ = name
  println(content)
  ""
}

///|
/// There is no filesystem, so nothing is written. The CLI refuses
/// `--write-baseline` before reaching this; the empty return does not claim a
/// file exists.
pub fn write_text_at(path : String, content : String) -> String {
  let _ = path
  let _ = content
  ""
}

///|
/// There is no directory to walk. The caller is expected to have checked
/// `HAS_FILESYSTEM` first and to have refused the request with a clear
/// message; this is the backstop.
pub fn scan_tree(
  config : @config.ScanConfig,
) -> @orchestrator.ScanOutcome raise @orchestrator.ScanError {
  let _ = config
  raise @orchestrator.scan_error(
    "this backend has no filesystem; scan sources given with --source",
  )
}

///|
/// There is no process and no filesystem, so nothing can be fetched.
///
/// The parameters are here so the signature is the SAME on every backend.
/// This one has nothing to use them for, and the compiler said so when they
/// were left unused: `Unused variable 'coord'`.
pub fn fetch_module(coord : Coordinate, cwd : String) -> FetchResult {
  let _ = coord
  let _ = cwd
  {
    root: "",
    version: "",
    ok: false,
    note: "this backend has no filesystem or process access",
  }
}

///|
/// There is no process and no filesystem, so a coordinate cannot be resolved.
pub fn resolve_target(root : String, cwd : String) -> TargetResolution {
  let _ = cwd
  match parse_coordinate(root) {
    None => local_resolution(root)
    Some(_) =>
      fail(
        "this backend has no filesystem or process access, so a module " +
        "coordinate cannot be fetched; scan a local directory or pass the " +
        "sources with --source",
      )
  }
}
