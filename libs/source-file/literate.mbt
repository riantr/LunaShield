// MoonBit literate files (`.mbt.md`).
//
// A literate file is Markdown with fenced code blocks, and the MoonBit
// toolchain compiles only SOME fences. MEASURED against this toolchain
// (moon 0.1.20261117, 2026-12-15) with an unbound identifier inside the
// fence: `mbt check` and `moonbit check` fail the check (they are compiled),
// while `mbt`, `mbt test`, `moonbit`, `moonbit test`, `mbt nocheck` and
// `moonbit nocheck` pass with exit 0 (they are display-only).
//
// `literate_moonbit` keeps every live block's lines VERBATIM and replaces
// every other byte with a space -- same byte length, same line breaks -- so
// tree-sitter sees the same program the compiler sees, and a finding still
// points at the line and column it has in the file on disk.

///|
fn is_fence_space(c : Char) -> Bool {
  c == ' ' || c == '\t' || c == '\r'
}

///|
/// Whether the UTF-16 code unit at `i` is the character `c`.
///
/// A non-BMP character is two surrogate halves, and `UInt16::to_char` returns
/// None for either half -- an `unwrap` there aborts the whole scan on a file
/// that merely MENTIONS an emoji (the moonbitlang/core READMEs do). A surrogate
/// half is not any of the characters these readers test for, so it reads as
/// "not `c`" instead of panicking.
fn unit_is(s : String, i : Int32, c : Char) -> Bool {
  match s[i].to_char() {
    Some(ch) => ch == c
    None => false
  }
}

///|
/// `is_fence_space` for the code unit at `i`; a surrogate half is not space.
fn unit_is_fence_space(s : String, i : Int32) -> Bool {
  match s[i].to_char() {
    Some(c) => is_fence_space(c)
    None => false
  }
}

///|
/// Whether the info string of a fence names MoonBit code the toolchain
/// compiles: the first word is `mbt` or `moonbit` AND a later word is
/// `check`. Everything else (`mbt`, `mbt test`, `mbt nocheck`, ...) is
/// display-only and is NOT scanned, matching the compiler's own behaviour.
fn fence_info_is_live(info : String) -> Bool {
  let words : Array[String] = []
  let n = info.length()
  let mut i = 0
  while i < n {
    while i < n && unit_is_fence_space(info, i) {
      i = i + 1
    }
    let start = i
    while i < n && !unit_is_fence_space(info, i) {
      i = i + 1
    }
    if i > start {
      words.push(info[start:i].to_owned())
    }
  }
  if words.length() < 2 {
    return false
  }
  let lang = words[0]
  if lang != "mbt" && lang != "moonbit" {
    return false
  }
  let mut j = 1
  while j < words.length() {
    if words[j] == "check" {
      return true
    }
    j = j + 1
  }
  false
}

///|
/// The opening fence of a line, if any: up to three leading spaces, then at
/// least three backticks or tildes, then the info string. Returns
/// `(fence char, fence length, live)`.
fn opening_fence(line : String) -> (Char, Int32, Bool)? {
  let n = line.length()
  let mut i = 0
  while i < n && i < 4 && unit_is(line, i, ' ') {
    i = i + 1
  }
  if i > 3 || i >= n {
    return None
  }
  let ch = match line[i].to_char() {
    Some(c) => c
    None => return None
  }
  if ch != '`' && ch != '~' {
    return None
  }
  let mut count = 0
  while i < n && unit_is(line, i, ch) {
    count = count + 1
    i = i + 1
  }
  if count < 3 {
    return None
  }
  let info = line[i:].to_owned()
  // A backtick fence's info string cannot contain a backtick (CommonMark):
  // such a line is inline code inside a paragraph, not a fence.
  if ch == '`' && info.contains("`") {
    return None
  }
  Some((ch, count, fence_info_is_live(info)))
}

///|
/// Whether a line closes the open fence: up to three leading spaces, at
/// least as many of the same fence character, then nothing but whitespace.
fn closing_fence(line : String, ch : Char, open_len : Int32) -> Bool {
  let n = line.length()
  let mut i = 0
  while i < n && i < 4 && unit_is(line, i, ' ') {
    i = i + 1
  }
  if i > 3 {
    return false
  }
  let mut count = 0
  while i < n && unit_is(line, i, ch) {
    count = count + 1
    i = i + 1
  }
  if count < open_len {
    return false
  }
  while i < n {
    if !unit_is_fence_space(line, i) {
      return false
    }
    i = i + 1
  }
  true
}

///|
/// Append spaces with the same UTF-8 byte length as `line`, so every line
/// keeps its byte length and byte offsets stay those of the file on disk.
fn write_blank_line(out : StringBuilder, line : String) -> Unit {
  let n = @utf8.encode(line).length()
  let mut i = 0
  while i < n {
    out.write_string(" ")
    i = i + 1
  }
}

///|
/// The MoonBit source a `.mbt.md` file stands for: every line inside a live
/// fence (`mbt check` / `moonbit check`) is kept verbatim, and every other
/// byte -- Markdown prose, fence delimiters, display-only fences -- is
/// replaced by a space of the same UTF-8 byte length. Line count and byte
/// offsets are preserved, so a finding's line, column and byte offset are
/// the ones the original file has.
pub fn literate_moonbit(text : String) -> String {
  let out = StringBuilder()
  let n = text.length()
  let mut i = 0
  let mut in_fence = false
  let mut fence_ch : Char = '`'
  let mut fence_len = 0
  let mut live = false
  while i < n {
    let mut j = i
    while j < n && !unit_is(text, j, '\n') {
      j = j + 1
    }
    let line = text[i:j].to_owned()
    if in_fence {
      if closing_fence(line, fence_ch, fence_len) {
        in_fence = false
        live = false
        write_blank_line(out, line)
      } else if live {
        out.write_string(line)
      } else {
        write_blank_line(out, line)
      }
    } else {
      match opening_fence(line) {
        Some((ch, len, is_live)) => {
          in_fence = true
          fence_ch = ch
          fence_len = len
          live = is_live
          write_blank_line(out, line)
        }
        None => write_blank_line(out, line)
      }
    }
    if j < n {
      out.write_string("\n")
      i = j + 1
    } else {
      i = n
    }
  }
  out.to_string()
}
