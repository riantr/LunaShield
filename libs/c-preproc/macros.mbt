///|
/// The C preprocessor's macro table, and the substitution that turns a macro
/// invocation into the text it stands for.
///
/// This is the SEMANTICS of the C preprocessor, and it is the only place in
/// this repository where those semantics live: the text expander in
/// `preproc.mbt` and the front end's own reader both use these pieces, so a
/// rule about how a macro expands cannot be true in one place and false in
/// another.
///
/// THE SUBSTITUTION IS LITERAL-AWARE
/// ---------------------------------
/// A parameter name inside a string literal is TEXT, not a parameter:
/// `#define STR(x) "x"` expands to the two characters `x` in quotes, and a
/// naive textual substitution would produce `"hello"` instead -- which is a
/// different program.
///
/// THE PASTE OPERATOR JOINS TOKENS
/// -------------------------------
/// `##` joins the token on its left with the token on its right into ONE
/// token: `#define U32C(v) (v##U)` turns `0xFFFFFFFF` into `0xFFFFFFFFU`.
/// Leaving the `##` in the output gives `0xFFFFFFFF##U`, which is not a
/// number at all.
///
/// MEASURED on riantr/moonbit_openssh@0.2.4: `verify_c/chacha.c` has
/// `#define U32C(v) (v##U)` and every `PLUS(a,b)` in it goes through that, so
/// the whole file failed to parse with "Expected ')', got ';' at line 140".

///|
/// One macro, as the preprocessor sees it.
priv struct MacroDef {
  params : Array[String]
  has_params : Bool
  body : String
}

///|
/// One piece of a macro body: literal text, a reference to a parameter, the
/// stringize operator applied to a parameter, or the paste operator.
priv enum MacroPiece {
  Text(String)
  Param(String)
  Stringize(String)
  Paste
}

///|
/// The name of the variadic parameter, which C spells `__VA_ARGS__`.
const VA_ARGS : String = "__VA_ARGS__"

///|
/// The character at the UTF-16 code unit `i`, or U+FFFD when that code unit
/// is a surrogate half. A non-BMP character is TWO code units and
/// `UInt16::to_char` returns None for either half; U+FFFD is none of the
/// ASCII characters the preprocessor tests for, so a predicate that only
/// asks "is this ASCII x?" falls through instead of aborting the whole scan.
/// MEASURED before this was handled: a C file whose comment carries an emoji
/// aborted in `Option::unwrap[Char]` at `strip_cr`.
fn unit_char(s : String, i : Int32) -> Char {
  match s[i].to_char() {
    Some(c) => c
    None => '\u{FFFD}'
  }
}

///|
/// The character starting at `i` and how many UTF-16 code units it takes:
/// 1 for a BMP character, 2 for a non-BMP one (a surrogate pair), and
/// U+FFFD with width 1 for an unpaired surrogate. A reader that COPIES text
/// uses this -- and advances by the width -- because slicing one surrogate
/// half (`s[i:i+1]`) is empty in MoonBit, so copying code unit by code unit
/// would silently drop the character.
fn char_step(s : String, i : Int32) -> (Char, Int32) {
  match s[i].to_char() {
    Some(c) => (c, 1)
    None => {
      let hi = s[i].to_int()
      if hi <= 0xDBFF && i + 1 < s.length() {
        let lo = s[i + 1].to_int()
        if lo >= 0xDC00 && lo <= 0xDFFF {
          let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
          match cp.to_char() {
            Some(c) => return (c, 2)
            None => ()
          }
        }
      }
      ('\u{FFFD}', 1)
    }
  }
}

///|
fn is_ident_start(c : Char) -> Bool {
  c is ('a'..<='z' | 'A'..<='Z' | '_' | '$')
}

///|
fn is_digit(c : Char) -> Bool {
  c is ('0'..<='9')
}

///|
fn is_ident_char(c : Char) -> Bool {
  is_ident_start(c) || is_digit(c)
}

///|
/// The identifier that starts at `start`, and the index after it.
fn take_ident(s : String, start : Int32) -> (String, Int32) {
  let mut i = start
  while i < s.length() && is_ident_char(unit_char(s, i)) {
    i = i + 1
  }
  (s[start:i].to_owned(), i)
}

///|
/// The string or character literal that starts at `start`, copied verbatim,
/// and the index after it.
///
/// A backslash escapes the next character, so an escaped quote does not end
/// the literal.
fn take_literal(s : String, start : Int32) -> (String, Int32) {
  let quote = unit_char(s, start)
  let mut i = start + 1
  // A BUILDER, and not a string: the literal is copied one character at a
  // time, and appending to a string copies it.
  let out = StringBuilder()
  out.write_string(quote.to_string())
  while i < s.length() {
    let (c, w) = char_step(s, i)
    if c == '\\' && i + 1 < s.length() {
      out.write_string(c.to_string())
      let (esc, ew) = char_step(s, i + 1)
      out.write_string(esc.to_string())
      i = i + 1 + ew
      continue
    }
    out.write_string(c.to_string())
    i = i + w
    if c == quote {
      break
    }
  }
  (out.to_string(), i)
}

///|
/// Cut a macro body into its pieces.
///
/// A parameter name becomes a `Param` piece, a `#` in front of one becomes a
/// `Stringize` piece, a `##` becomes a `Paste` piece, and everything else --
/// including every string and character literal -- is text.
fn scan_macro_body(body : String, params : Array[String]) -> Array[MacroPiece] {
  let pieces : Array[MacroPiece] = []
  // The text is collected in CHUNKS and joined when a piece ends: the body
  // is walked one character at a time, and appending to a string copies it.
  // The body is scanned once per INVOCATION, so a quadratic body scan is
  // quadratic per use.
  let mut chunks : Array[String] = []
  let mut i = 0
  while i < body.length() {
    let (c, w) = char_step(body, i)
    if c == '"' || c == '\'' {
      let (lit, next) = take_literal(body, i)
      chunks.push(lit)
      i = next
      continue
    }
    if c == '#' && i + 1 < body.length() && unit_char(body, i + 1) == '#' {
      // The paste operator joins the two sides of it into ONE token, so it is
      // a piece of its own: the text around it belongs to the left and the
      // right of the paste, and only the two TOKENS next to the `##` are
      // joined. Keeping it inside the text would leave `##` in the output,
      // and `0xFFFFFFFF##U` is not a number.
      if chunks.length() > 0 {
        pieces.push(Text(chunks.join("")))
        chunks = []
      }
      pieces.push(Paste)
      i = i + 2
      continue
    }
    if c == '#' {
      // Stringize: `#param` is the argument, as a string literal.
      if i + 1 < body.length() && is_ident_start(unit_char(body, i + 1)) {
        let (name, next) = take_ident(body, i + 1)
        if params.contains(name) {
          if chunks.length() > 0 {
            pieces.push(Text(chunks.join("")))
            chunks = []
          }
          pieces.push(Stringize(name))
          i = next
          continue
        }
      }
      chunks.push("#")
      i = i + 1
      continue
    }
    if is_ident_start(c) {
      let (name, next) = take_ident(body, i)
      if params.contains(name) {
        if chunks.length() > 0 {
          pieces.push(Text(chunks.join("")))
          chunks = []
        }
        pieces.push(Param(name))
        i = next
        continue
      }
      chunks.push(name)
      i = next
      continue
    }
    chunks.push(c.to_string())
    i = i + w
  }
  if chunks.length() > 0 {
    pieces.push(Text(chunks.join("")))
  }
  pieces
}

///|
/// The text of the argument for `name`, or the empty string when the
/// invocation did not supply one.
fn arg_text(def : MacroDef, args : Array[String], name : String) -> String {
  let n = def.params.length()
  let mut index = -1
  let mut i = 0
  while i < n {
    if def.params[i] == name {
      index = i
      i = n
    } else {
      i = i + 1
    }
  }
  if index >= 0 && index < args.length() {
    return args[index]
  }
  ""
}

///|
/// The text a stringized argument takes inside a string literal.
fn quote_arg(text : String) -> String {
  let mut out = "\""
  for c in text {
    if c == '"' || c == '\\' {
      out = out + "\\"
    }
    out = out + c.to_string()
  }
  out + "\""
}

///|
/// The text a macro invocation stands for.
///
/// The parameter names are replaced by the arguments, the `#` operator turns
/// an argument into a string literal, and the `##` operator joins the token
/// on its left with the token on its right into one token.
fn expand_macro_text(def : MacroDef, args : Array[String]) -> String {
  let pieces = scan_macro_body(def.body, def.params)
  let mut out = ""
  // The paste operator joins the token on its LEFT with the token on its
  // RIGHT, so the right side is held back until the left one is known.
  let mut pending_paste = false
  for piece in pieces {
    match piece {
      Text(t) =>
        if pending_paste {
          out = paste_right(out, t)
          pending_paste = false
        } else {
          out = out + t
        }
      Param(name) => {
        let arg = arg_text(def, args, name)
        if pending_paste {
          out = paste_right(out, arg)
          pending_paste = false
        } else {
          out = out + arg
        }
      }
      Stringize(name) => {
        let quoted = quote_arg(arg_text(def, args, name))
        if pending_paste {
          out = paste_right(out, quoted)
          pending_paste = false
        } else {
          out = out + quoted
        }
      }
      Paste => pending_paste = true
    }
  }
  out
}

///|
/// Join the token on the left of a paste with the token on its right.
///
/// The left side is the LAST token of `out` and the right side is the FIRST
/// token of `right`, and the two become one token. When there is no token on
/// the left -- the text ends with a bracket, say -- there is nothing to join,
/// and the right side is simply appended: C leaves that case undefined, and
/// inventing a join here would be worse than not joining at all.
fn paste_right(out : String, right : String) -> String {
  let (left_tok, head) = split_last_token(out)
  let (right_tok, tail) = split_first_token(right)
  if left_tok.length() == 0 {
    return out + right
  }
  head + left_tok + right_tok + tail
}

///|
/// The last token of `s` -- the run of identifier characters at its end -- and
/// everything before it.
fn split_last_token(s : String) -> (String, String) {
  let mut start = s.length()
  while start > 0 && is_ident_char(unit_char(s, start - 1)) {
    start = start - 1
  }
  if start == s.length() {
    return ("", s)
  }
  (s[start:s.length()].to_owned(), s[0:start].to_owned())
}

///|
/// The first token of `s` and everything after it.
///
/// A token is a run of identifier characters -- a name or a number -- and a
/// single character when the text starts with something else.
fn split_first_token(s : String) -> (String, String) {
  let mut i = 0
  while i < s.length() && (s[i] == ' ' || s[i] == '\t') {
    i = i + 1
  }
  let start = i
  while i < s.length() && is_ident_char(unit_char(s, i)) {
    i = i + 1
  }
  if i == start && i < s.length() {
    i = i + 1
  }
  (s[start:i].to_owned(), s[i:s.length()].to_owned())
}

///|
/// The arguments of an invocation, with the variadic tail joined.
///
/// `#define F(fmt, ...)` called as `F("x", a, b)` has two arguments: the
/// first, and the rest joined by commas -- which is what `__VA_ARGS__` means.
fn collect_macro_args(def : MacroDef, raw : Array[String]) -> Array[String] {
  let n = def.params.length()
  if n == 0 || def.params[n - 1] != VA_ARGS {
    return raw
  }
  let out : Array[String] = []
  let named = n - 1
  for i in 0..<named {
    if i < raw.length() {
      out.push(raw[i])
    } else {
      out.push("")
    }
  }
  let mut variadic = ""
  for i in named..<raw.length() {
    if variadic.length() > 0 {
      variadic = variadic + ", "
    }
    variadic = variadic + raw[i]
  }
  out.push(variadic)
  out
}
