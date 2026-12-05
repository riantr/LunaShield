///|
/// Result of reading one source file.
pub(all) enum ReadOutcome {
  Text(String)
  Skip(SkipReason)
}

///|
/// Default upper bound for a single source file (8 MiB).
///
/// The NUMBER is `@config.DEFAULT_MAX_BYTES`: this package publishes the
/// constant under its own name, and `config` is where it is defined, so the
/// two cannot drift apart. The dependency runs from here to `config` and not
/// the other way round -- `config` is compiled for every backend and this
/// package's filesystem half is not.
pub const DEFAULT_MAX_BYTES : Int32 = @config.DEFAULT_MAX_BYTES

///|
fn has_nul_byte(bytes : Bytes) -> Bool {
  for b in bytes.iter() {
    if b.to_int() == 0 {
      return true
    }
  }
  false
}

///|
/// Read a file as UTF-8 text, classifying the failure modes that must not abort
/// a scan: oversized files, binaries (NUL byte), and invalid UTF-8.
///
/// This is the FILESYSTEM half of the package. It is compiled for `native`
/// and `wasm` only, because `moonbitlang/core/async/fs` exists on those two
/// backends alone -- the toolchain declares every file of that package as
/// `["native", "wasm"]`. The pure half lives in `text.mbt` and is available
/// everywhere.
pub async fn read_source(path : String, max_bytes : Int32) -> ReadOutcome {
  let size = @fs.file_size(path) catch { _ => return Skip(Unreadable) }
  if size > max_bytes.to_int64() {
    return Skip(TooLarge)
  }
  let bytes = @fs.read_binary(path) catch { _ => return Skip(Unreadable) }
  if bytes.length() > max_bytes {
    return Skip(TooLarge)
  }
  if has_nul_byte(bytes) {
    return Skip(Binary)
  }
  let text = @utf8.decode(bytes) catch { _ => return Skip(InvalidUtf8) }
  Text(text)
}
