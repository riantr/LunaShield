///|
/// Line number (1-based) of `needle` in `text`, or 0 when it is absent.
fn literate_line_of(text : String, needle : String) -> Int32 {
  match text.find(needle) {
    None => 0
    Some(pos) => {
      let mut line = 1
      let mut i = 0
      while i < pos {
        if text[i].to_char() is Some('\n') {
          line = line + 1
        }
        i = i + 1
      }
      line
    }
  }
}

///|
/// A Markdown document with one fence of the given tag around `code`.
fn literate_doc(tag : String, code : String) -> String {
  "# Title\n\n```" + tag + "\n" + code + "\n```\n\nDone.\n"
}

///|
test "literate: only mbt check and moonbit check fences are kept" {
  let code = "fn probe(x : String) {\n  @fs.read_file(x)\n}"
  let live = ["mbt check", "moonbit check"]
  for tag in live {
    let text = literate_doc(tag, code)
    let out = @source-file.literate_moonbit(text)
    assert_true(out.contains("@fs.read_file(x)"))
    assert_true(out.contains("fn probe(x : String) {"))
    assert_true(!out.contains("Title"))
    assert_true(!out.contains("Done."))
    assert_true(!out.contains("```"))
    // Same byte length and same line numbers: line and column still point
    // at the original file.
    assert_eq(@utf8.encode(out).length(), @utf8.encode(text).length())
    assert_eq(
      literate_line_of(out, "@fs.read_file"),
      literate_line_of(text, "@fs.read_file"),
    )
  }
  let empty = [
    "mbt", "mbt test", "mbt nocheck", "moonbit", "moonbit test", "moonbit nocheck",
  ]
  for tag in empty {
    let text = literate_doc(tag, code)
    let out = @source-file.literate_moonbit(text)
    assert_true(!out.contains("@fs.read_file"))
    assert_eq(@utf8.encode(out).length(), @utf8.encode(text).length())
    assert_eq(literate_line_of(out, "Done."), 0)
  }
}

///|
test "literate: prose outside fences is blanked even with non-ASCII text" {
  let text = "标题 — prose with ünïcode\n```mbt check\nfn f(x : String) -> Unit { ignore(x) }\n```\n"
  let out = @source-file.literate_moonbit(text)
  assert_true(out.contains("fn f(x : String) -> Unit { ignore(x) }"))
  assert_true(!out.contains("prose"))
  assert_eq(@utf8.encode(out).length(), @utf8.encode(text).length())
}

///|
test "literate: a fence inside a longer display fence is not a fence" {
  let text = "````md\n```mbt check\nfn hidden() -> Unit { ignore(1) }\n```\n````\n"
  let out = @source-file.literate_moonbit(text)
  assert_true(!out.contains("hidden"))
  assert_eq(@utf8.encode(out).length(), @utf8.encode(text).length())
}

///|
test "literate: CRLF keeps its byte length and line count" {
  let text = "# T\r\n\r\n```mbt check\r\nfn f(x : String) {\r\n  @fs.read_text(x)\r\n}\r\n```\r\n"
  let out = @source-file.literate_moonbit(text)
  assert_true(out.contains("@fs.read_text(x)"))
  assert_eq(@utf8.encode(out).length(), @utf8.encode(text).length())
  assert_eq(
    literate_line_of(out, "@fs.read_text"),
    literate_line_of(text, "@fs.read_text"),
  )
}

///|
test "literate: tilde fence and four-space indentation" {
  let tilde = "~~~moonbit check\nfn f(x : String) { @fs.read_file(x) }\n~~~\n"
  let out = @source-file.literate_moonbit(tilde)
  assert_true(out.contains("@fs.read_file(x)"))
  // Four leading spaces is an indented code block, not a fence.
  let indented = "    ```mbt check\nfn g(x : String) { @fs.read_file(x) }\n    ```\n"
  let out2 = @source-file.literate_moonbit(indented)
  assert_true(!out2.contains("read_file"))
}

///|
test "literate: a non-BMP character does not abort the reader" {
  // A non-BMP character is two UTF-16 surrogate halves; `UInt16::to_char`
  // returns None for either half. MEASURED on the moonbitlang/core READMEs
  // (`.ref/core/string/README.mbt.md` carries 🌍): before this was handled,
  // scanning a tree with such a `.mbt.md` aborted with
  // "RuntimeError: unreachable" in `Option::unwrap[Char]`.
  let text = "# T 🌍\n\n```mbt check 🌍\nfn f(x : String) -> String { x + \"🌍\" }\n```\n\n```mbt 🌍\nfn hidden() -> Unit { ignore(\"🌍\") }\n```\n\nDone 🌍.\n"
  let out = @source-file.literate_moonbit(text)
  assert_true(out.contains("fn f(x : String) -> String { x + \"🌍\" }"))
  assert_true(!out.contains("hidden"))
  assert_eq(@utf8.encode(out).length(), @utf8.encode(text).length())
  assert_eq(literate_line_of(out, "x +"), literate_line_of(text, "x +"))
  // The fence line itself opening with a non-BMP character is prose, not a
  // fence: the leading char is neither a space, a backtick nor a tilde.
  let lead = "🌍```mbt check\nfn hidden() -> Unit { ignore(1) }\n```\n"
  let out2 = @source-file.literate_moonbit(lead)
  assert_true(!out2.contains("hidden"))
  assert_eq(@utf8.encode(out2).length(), @utf8.encode(lead).length())
}
