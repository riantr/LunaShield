///|
/// SHA-256 of the UTF-8 encoding of `text`, lowercase hex. Used as the cache key
/// and as the content half of the finding fingerprint.
///
/// PURE: no filesystem and no process, so it is available on EVERY backend.
/// The filesystem-backed half of this package lives in `read.mbt` and
/// `discover.mbt`, which are compiled for `native` and `wasm` only.
pub fn sha256_hex(text : String) -> String {
  @bithash.hex_encode(@bithash.sha256_raw(@utf8.encode(text)))
}

///|
/// UTF-8 byte length of `text`.
pub fn byte_len(text : String) -> Int32 {
  @utf8.encode(text).length()
}

///|
/// Byte offsets of the first character of each line. `starts[0]` is always 0.
pub fn line_starts(source : Bytes) -> Array[Int32] {
  let starts = [0]
  let mut i : Int32 = 0
  let n = source.length()
  while i < n {
    let byte = source.get(i).unwrap()
    if byte.to_int() == 10 {
      starts.push(i + 1)
    }
    i += 1
  }
  starts
}

///|
/// Map a UTF-8 byte offset to a 1-based line/column. Columns are byte-based,
/// matching tree-sitter's `Point.column`, so warnings and findings agree.
pub fn loc_at_offset(
  path : String,
  source : Bytes,
  offset : Int32,
) -> @core.SourceLoc {
  let starts = line_starts(source)
  let mut lo = 0
  let mut hi = starts.length() - 1
  while lo < hi {
    let mid = (lo + hi + 1) / 2
    if starts[mid] <= offset {
      lo = mid
    } else {
      hi = mid - 1
    }
  }
  { path, line: lo + 1, column: offset - starts[lo] + 1, byte_offset: offset, }
}
