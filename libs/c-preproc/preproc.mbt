///|
/// The C preprocessor, run on the TEXT.
///
/// It expands the macro invocations and removes the directives, and it keeps
/// the LINE COUNT of the file: the expansion goes on the invocation's own
/// line, and the lines a directive or a continuation occupied are emptied
/// rather than removed.
///
/// The line count is the invariant. A report that says "line 189" has to
/// mean line 189 of the file the user has, and a preprocessor that shifted
/// every line below the first macro would make every finding in the file
/// point at the wrong place.
///
/// WHAT IT REMOVES
/// ----------------
///   * the `#define` and `#undef` directives -- a macro definition is not
///     code, and the front ends read directives as directives;
///   * the body of a `#if 0` block -- the preprocessor never compiles it, and
///     the vendored tree-sitter C grammar parses it as live code, which is
///     how `verify_c/bsd-sha2.h`'s `__BEGIN_DECLS` ended up reported as a
///     syntax error.
///
/// WHAT IT EXPANDS
/// ---------------
///   * object-like macros: `#define N 4`;
///   * function-like macros: `#define F(i) body`, invoked as `F(0)`;
///   * the `#` operator: `#define STR(x) #x` turns the argument into a
///     string literal;
///   * the `##` operator: `#define U32C(v) (v##U)` joins the two sides into
///     one token;
///   * the variadic tail: `#define LOG(fmt, ...)` gives `__VA_ARGS__` the
///     rest of the arguments.
///
/// The recursion stops: a macro that stands for itself is expanded once and
/// then left alone, because a scanner that loops forever reports nothing.
///
/// MEASURED on riantr/moonbit_openssh@0.2.4: with this in front of the two C
/// front ends, all 68 C-family files of that tree are read with ZERO
/// warnings -- before it, 5 of them failed to parse at all and the other 63
/// carried syntax errors.

///|
/// One open conditional: whether a branch of it has been taken, and whether
/// the branch the cursor is in is live code.
priv struct CondFrame {
  taken : Bool
  live : Bool
}

///|
/// The C source, with its macros expanded and its directives removed.
///
/// The result has the same number of LINES as the input, and the same
/// line endings.
pub fn preprocess(source : String) -> String {
  let lines : Array[String] = []
  for l in source.split("\n") {
    lines.push(l.to_owned())
  }
  let out : Array[String] = []
  let macros : Map[String, MacroDef] = Map([])
  let frames : Array[CondFrame] = []
  let mut i = 0
  // The CODE between two directives is expanded as ONE text, and not line by
  // line: a macro invocation may SPAN lines --
  //
  //     BE_64_TO_8(&context->buffer[SHA512_SHORT_BLOCK_LENGTH],
  //         context->bitcount[1]);
  //
  // -- and a line-by-line expansion reads the first line as an invocation
  // whose argument list never closes, which expands to nonsense. MEASURED on
  // riantr/moonbit_openssh@0.2.4: `verify_c/sha2.c` reported 21 parse
  // warnings for exactly that reason.
  let mut run : Array[String] = []
  let mut run_phys = 0
  while i < lines.length() {
    let (text, next) = gather_logical(lines, i)
    if is_directive(text) {
      flush_run(run, out, macros, run_phys)
      run = []
      run_phys = 0
      handle_directive(text, macros, frames, cond_dead(frames))
      blank(lines, out, i, next)
    } else if cond_dead(frames) {
      flush_run(run, out, macros, run_phys)
      run = []
      run_phys = 0
      blank(lines, out, i, next)
    } else {
      run.push(gather_code(lines, i))
      run_phys += next - i
    }
    i = next
  }
  flush_run(run, out, macros, run_phys)
  normalize_calling_conventions(out.join("\n"))
}

///|
/// Blank the calling-convention macros MSVC-style headers put in declarations,
/// so both C front ends can read them.
///
/// `BOOL(WINAPI *fn)(...)`, `HRESULT STDMETHODCALLTYPE obj_query(...)` and
/// `DWORD __stdcall run(...)` are ordinary C once the calling-convention
/// keyword is gone: it says how the compiler passes arguments, not what the
/// program does. The platform C preprocessor is not run here and the SDK
/// headers are not read, so the macros are never expanded to `__stdcall` when
/// the file does not define them; they arrive as plain identifiers, and the
/// vendored grammars reject a declaration that has two type-ish tokens in a
/// row. MEASURED on riantr/LunaPack: 65 parse warnings across 11 C files,
/// every one of them a `WINAPI` / `STDMETHODCALLTYPE` / `CALLBACK` position.
///
/// Each token is replaced by SPACES OF THE SAME LENGTH, so the line count,
/// the column of every following token and every byte offset stay those of
/// the file on disk -- the rule that says a finding points at the line the
/// developer has to look at applies to columns too. Tokens inside strings,
/// character literals and comments are left alone, and no macro name is
/// expanded inside a comment.
fn normalize_calling_conventions(text : String) -> String {
  let out = StringBuilder()
  let mut i = 0
  while i < text.length() {
    let (c, w) = char_step(text, i)
    if c == '/' && i + 1 < text.length() {
      let nxt = unit_char(text, i + 1)
      if nxt == '*' {
        out.write_string("/*")
        let mut j = i + 2
        let mut closed = false
        while j < text.length() {
          let (c2, w2) = char_step(text, j)
          if c2 == '*' && j + 1 < text.length() && unit_char(text, j + 1) == '/' {
            out.write_string("*/")
            j = j + 2
            closed = true
            break
          }
          out.write_string(c2.to_string())
          j = j + w2
        }
        i = j
        if !closed {
          // unterminated comment: the rest is copied, nothing to blank
          return out.to_string()
        }
        continue
      }
      if nxt == '/' {
        let mut j = i
        while j < text.length() {
          let (c2, w2) = char_step(text, j)
          if c2 == '\n' {
            break
          }
          out.write_string(c2.to_string())
          j = j + w2
        }
        i = j
        continue
      }
    }
    if c == '"' || c == '\'' {
      let (lit, next) = take_literal(text, i)
      out.write_string(lit)
      i = next
      continue
    }
    if is_ident_start(c) {
      let (name, next) = take_ident(text, i)
      if is_calling_convention(name) {
        let mut k = 0
        while k < name.length() {
          out.write_string(" ")
          k = k + 1
        }
      } else {
        out.write_string(name)
      }
      i = next
      continue
    }
    out.write_string(c.to_string())
    i = i + w
  }
  out.to_string()
}

///|
/// Whether `name` is a calling-convention spelling that carries no analysable
/// meaning of its own.
fn is_calling_convention(name : String) -> Bool {
  match name {
    "__stdcall"
    | "__cdecl"
    | "__fastcall"
    | "__thiscall"
    | "__vectorcall"
    | "WINAPI"
    | "WINAPIV"
    | "APIENTRY"
    | "CALLBACK"
    | "NTAPI"
    | "PASCAL"
    | "STDMETHODCALLTYPE"
    | "STDMETHODVCALLTYPE"
    | "STDAPICALLTYPE" => true
    _ => false
  }
}

///|
/// Expand a run of code and emit it, one line per line of the run.
///
/// The expansion keeps the number of LINES: an invocation that spanned
/// several lines is replaced by its expansion and by as many empty lines as
/// it occupied, so the code that followed it stays on the line it was on.
fn flush_run(
  run : Array[String],
  out : Array[String],
  macros : Map[String, MacroDef],
  physical : Int32,
) -> Unit {
  if run.length() == 0 {
    return
  }
  let expanded = expand_text(run.join("\n"), macros, [])
  let parts : Array[String] = []
  for p in expanded.split("\n") {
    parts.push(p.to_owned())
  }
  if parts.length() != physical {
    // The line count is the invariant, and it is kept by construction: the
    // expansion of an invocation adds back the newlines the invocation
    // spanned. A mismatch would mean the invariant is broken, and emitting
    // the ORIGINAL lines keeps the file readable instead of losing code.
    for l in run {
      out.push(l)
    }
    return
  }
  for p in parts {
    out.push(p)
  }
}

///|
/// Empty every physical line in `[from, to)`, keeping its line ending.
fn blank(
  lines : Array[String],
  out : Array[String],
  from : Int32,
  to : Int32,
) -> Unit {
  let mut k = from
  while k < to && k < lines.length() {
    out.push(line_ending(lines[k]))
    k = k + 1
  }
}

///|
/// The line ending of `line`: "\r" for a CRLF file, "" for an LF one.
fn line_ending(line : String) -> String {
  if line.length() > 0 && unit_char(line, line.length() - 1) == '\r' {
    "\r"
  } else {
    ""
  }
}

///|
/// The line without its line ending.
fn strip_cr(line : String) -> String {
  if line.length() > 0 && unit_char(line, line.length() - 1) == '\r' {
    line[0:line.length() - 1].to_owned()
  } else {
    line
  }
}

///|
/// Does the line end with a backslash, and so CONTINUE onto the next one?
fn ends_with_backslash(content : String) -> Bool {
  if content.length() == 0 {
    return false
  }
  let last = unit_char(content, content.length() - 1)
  last == '\\'
}

///|
/// The logical line that starts at `start`, and the index after it.
///
/// A line that ends with a backslash CONTINUES onto the next one, and the
/// continuation lines belong to the directive or the code of the first one.
/// The backslash and the line ending are not part of the text: C removes
/// them, and a macro body that kept its backslashes would not expand.
fn gather_logical(lines : Array[String], start : Int32) -> (String, Int32) {
  let parts : Array[String] = []
  let mut k = start
  let mut more = true
  while more && k < lines.length() {
    let content = strip_cr(lines[k])
    if ends_with_backslash(content) && k + 1 < lines.length() {
      parts.push(content[0:content.length() - 1].to_owned())
      k = k + 1
    } else {
      parts.push(content)
      k = k + 1
      more = false
    }
  }
  (parts.join(""), k)
}

///|
/// The CODE of the logical line that starts at `start`.
///
/// A line that ends with a backslash CONTINUES onto the next one, and C
/// removes the backslash -- but the line ending STAYS, because the line
/// count of the file is the invariant this whole package keeps: the code
/// that follows an invocation has to stay on the line it was on.
fn gather_code(lines : Array[String], start : Int32) -> String {
  let parts : Array[String] = []
  let mut k = start
  let mut more = true
  while more && k < lines.length() {
    parts.push(code_line(lines[k]))
    if ends_with_backslash(strip_cr(lines[k])) && k + 1 < lines.length() {
      k = k + 1
    } else {
      k = k + 1
      more = false
    }
  }
  parts.join("\n")
}

///|
/// The line with its line ending kept and the continuation backslash removed.
fn code_line(line : String) -> String {
  let n = line.length()
  if n > 0 && unit_char(line, n - 1) == '\r' {
    if n > 1 && unit_char(line, n - 2) == '\\' {
      return line[0:n - 2].to_owned() + "\r"
    }
    return line
  }
  if n > 0 && unit_char(line, n - 1) == '\\' {
    return line[0:n - 1].to_owned()
  }
  line
}

///|
/// Is this line a directive?
fn is_directive(text : String) -> Bool {
  let t = text.trim_start()
  t.length() > 0 && t[0].to_char() is Some('#')
}

///|
/// Is the cursor in code that is not compiled?
fn cond_dead(frames : Array[CondFrame]) -> Bool {
  for f in frames {
    if !f.live {
      return true
    }
  }
  false
}

///|
/// Act on one directive.
fn handle_directive(
  text : String,
  macros : Map[String, MacroDef],
  frames : Array[CondFrame],
  dead : Bool,
) -> Unit {
  let t = text.trim_start()
  let rest = t[1:].to_owned()
  let (name, after) = take_ident(rest, 0)
  let tail = rest[after:].to_owned()
  match name {
    "define" =>
      // A `#define` inside a block that is not compiled is not a definition:
      // the preprocessor never sees it, so the macro does not exist.
      if !dead {
        define_macro(tail, macros)
      }
    "undef" => if !dead { undef_macro(tail, macros) }
    "if" => {
      let live = eval_condition(tail, macros)
      frames.push(CondFrame::{ taken: live, live, })
    }
    "ifdef" => {
      let live = named_is_defined(tail, macros)
      frames.push(CondFrame::{ taken: live, live, })
    }
    "ifndef" => {
      let live = !named_is_defined(tail, macros)
      frames.push(CondFrame::{ taken: live, live, })
    }
    "elif" =>
      if frames.length() > 0 {
        let last = frames.length() - 1
        let f = frames[last]
        if f.taken {
          // a previous branch was taken, so this one is not compiled
          frames[last] = CondFrame::{ taken: true, live: false, }
        } else {
          let live = eval_condition(tail, macros)
          frames[last] = CondFrame::{ taken: live, live, }
        }
      }
    "else" =>
      if frames.length() > 0 {
        let last = frames.length() - 1
        let f = frames[last]
        if f.taken {
          frames[last] = CondFrame::{ taken: true, live: false, }
        } else {
          frames[last] = CondFrame::{ taken: true, live: true, }
        }
      }
    "endif" =>
      if frames.length() > 0 {
        let _ = frames.remove(frames.length() - 1)
      }
    _ => ()
  }
}

///|
/// Read the `#define` and put the macro it declares into the table.
fn define_macro(tail : String, macros : Map[String, MacroDef]) -> Unit {
  let t = skip_spaces(tail, 0)
  let (name, after) = take_ident(tail, t)
  if name.length() == 0 {
    return
  }
  let mut params : Array[String] = []
  let mut has_params = false
  let mut body_start = after
  // A function-like macro is one whose '(' follows the name with NO space
  // between them: that is what tells `F(x)` from `F (x)`, which is an
  // object-like macro whose body is `(x)`.
  if after < tail.length() && unit_char(tail, after) == '(' {
    has_params = true
    let (ps, end) = read_params(tail, after)
    params = ps
    body_start = end
  }
  let body = strip_line_comment(tail[body_start:tail.length()].to_owned())
    .trim()
    .to_owned()
  macros[name] = MacroDef::{ params, has_params, body, }
}

///|
/// Read the `#undef` and take the macro out of the table.
fn undef_macro(tail : String, macros : Map[String, MacroDef]) -> Unit {
  let t = skip_spaces(tail, 0)
  let (name, _) = take_ident(tail, t)
  if name.length() > 0 {
    let _ = macros.remove(name)
  }
}

///|
/// The parameter list of a function-like macro, starting at the '('.
fn read_params(text : String, start : Int32) -> (Array[String], Int32) {
  let params : Array[String] = []
  let mut current = ""
  let mut depth = 0
  // The '(' that opens the list is already behind us: the depth counts the
  // brackets INSIDE the list, so the ')' that closes it is the one at depth
  // zero.
  let mut i = start + 1
  while i < text.length() {
    let (c, w) = char_step(text, i)
    if c == ')' && depth == 0 {
      i = i + w
      break
    }
    if c == ',' && depth == 0 {
      params.push(current.trim().to_owned())
      current = ""
      i = i + w
      continue
    }
    if c == '(' {
      depth = depth + 1
    } else if c == ')' {
      depth = depth - 1
    }
    current = current + c.to_string()
    i = i + w
  }
  if current.trim().to_owned().length() > 0 {
    params.push(current.trim().to_owned())
  }
  // A variadic macro is written `...` in the parameter list, and the body
  // spells the tail `__VA_ARGS__`. The two are the same parameter.
  if params.length() > 0 && params[params.length() - 1] == "..." {
    params[params.length() - 1] = VA_ARGS
  }
  (params, i)
}

///|
/// The index of the first character at or after `from` that is not a space
/// or a tab.
fn skip_spaces(text : String, from : Int32) -> Int32 {
  let mut i = from
  while i < text.length() {
    let c = unit_char(text, i)
    if c == ' ' || c == '\t' {
      i = i + 1
    } else {
      break
    }
  }
  i
}

///|
/// Is the name in a `#ifdef` or a `#ifndef` a macro this file defines?
fn named_is_defined(tail : String, macros : Map[String, MacroDef]) -> Bool {
  let t = skip_spaces(tail, 0)
  let (name, _) = take_ident(tail, t)
  name.length() > 0 && macros.contains(name)
}

///|
/// The value of an `#if` condition.
///
/// The only condition that can be decided here is the one that is written
/// out: `0` is false and a non-zero number is true. A condition this
/// preprocessor cannot evaluate is assumed TRUE, because a scanner that
/// skips code it cannot judge reports less than the file holds -- and the
/// report says nothing about what it skipped.
fn eval_condition(tail : String, macros : Map[String, MacroDef]) -> Bool {
  let c = strip_line_comment(tail).trim().to_owned()
  if c.length() == 0 {
    return true
  }
  if c == "0" {
    return false
  }
  if c.has_prefix("defined") {
    // `defined(X)` and `defined X`
    let rest = c[7:c.length()].to_owned().trim().to_owned()
    let inner = if rest.has_prefix("(") {
      rest[1:rest.length() - 1].to_owned().trim().to_owned()
    } else {
      rest
    }
    let (name, _) = take_ident(inner, 0)
    return name.length() > 0 && macros.contains(name)
  }
  if is_digit(unit_char(c, 0)) {
    return c != "0"
  }
  true
}

///|
/// Remove a `//` comment from the end of a piece of text.
///
/// A macro body is joined into ONE line, and a `//` comment in it would
/// comment out the rest of the expansion -- including the code that follows
/// the invocation. The comment is dropped instead.
///
/// A `//` inside a string or a character literal is not a comment.
fn strip_line_comment(text : String) -> String {
  let mut out = ""
  let mut i = 0
  while i < text.length() {
    let (c, w) = char_step(text, i)
    if c == '"' || c == '\'' {
      let (lit, next) = take_literal(text, i)
      out = out + lit
      i = next
      continue
    }
    if c == '/' && i + 1 < text.length() && unit_char(text, i + 1) == '/' {
      break
    }
    out = out + c.to_string()
    i = i + w
  }
  out
}

///|
/// The text with every macro invocation in it replaced by what it stands
/// for.
///
/// `hidden` holds the macros that are being expanded right now: a macro is
/// not expanded inside its own expansion, which is how `#define A A` stops
/// instead of looping forever.
fn expand_text(
  text : String,
  macros : Map[String, MacroDef],
  hidden : Array[String],
) -> String {
  // A BUILDER, and not a string: the text is walked one character at a time,
  // and appending to a string copies it. On a 200 KB C file that is 200 000
  // copies of a growing string -- the preprocessor was quadratic, and the
  // scan of one tree took minutes instead of seconds.
  let out = StringBuilder()
  let mut i = 0
  while i < text.length() {
    let (c, w) = char_step(text, i)
    // A COMMENT IS NOT CODE. An apostrophe in prose ("the runtime's own seam")
    // used to open a character literal that ran to the next apostrophe or to
    // the end of the file, so every macro after it was left unexpanded -- the
    // text was copied verbatim instead of replaced by what it stands for.
    // MEASURED on riantr/LunaPack `runtime/tests/com_host.c`: `LIBID_TEXT`
    // was defined at line 54 and still arrived at line 80 as an identifier.
    // Comments are therefore copied verbatim, without expanding inside them,
    // and the newlines they carry are kept (the line count is the invariant).
    if c == '/' && i + 1 < text.length() {
      let nxt = unit_char(text, i + 1)
      if nxt == '*' {
        out.write_string("/*")
        let mut j = i + 2
        let mut closed = false
        while j < text.length() {
          let (c2, w2) = char_step(text, j)
          if c2 == '*' && j + 1 < text.length() && unit_char(text, j + 1) == '/' {
            out.write_string("*/")
            j = j + 2
            closed = true
            break
          }
          out.write_string(c2.to_string())
          j = j + w2
        }
        i = j
        if !closed {
          return out.to_string()
        }
        continue
      }
      if nxt == '/' {
        let mut j = i
        while j < text.length() {
          let (c2, w2) = char_step(text, j)
          if c2 == '\n' {
            break
          }
          out.write_string(c2.to_string())
          j = j + w2
        }
        i = j
        continue
      }
    }
    if c == '"' || c == '\'' {
      let (lit, next) = take_literal(text, i)
      out.write_string(lit)
      i = next
      continue
    }
    if is_ident_start(c) {
      let (name, next) = take_ident(text, i)
      let def = match macros.get(name) {
        Some(d) => d
        None => {
          out.write_string(name)
          i = next
          continue
        }
      }
      if hidden.contains(name) {
        out.write_string(name)
        i = next
        continue
      }
      if def.has_params {
        // A function-like macro is an INVOCATION only when a '(' follows it.
        let k = skip_spaces(text, next)
        if k < text.length() && unit_char(text, k) == '(' {
          let (raw, after) = read_arguments(text, k)
          let args = collect_macro_args(def, raw)
          let body = expand_macro_text(def, args)
          out.write_string(expand_text(body, macros, hidden + [name]))
          // The invocation may have SPANNED lines, and the lines it occupied
          // are given back as empty lines: the line count of the file is the
          // invariant, and the code that followed the invocation has to stay
          // on the line it was on.
          let mut n = 0
          let mut p = next
          while p < after {
            if text[p] == '\n' {
              n = n + 1
            }
            p = p + 1
          }
          let mut c = 0
          while c < n {
            out.write_string("\n")
            c = c + 1
          }
          i = after
          continue
        }
        out.write_string(name)
        i = next
        continue
      }
      out.write_string(expand_text(def.body, macros, hidden + [name]))
      i = next
      continue
    }
    out.write_string(c.to_string())
    i = i + w
  }
  out.to_string()
}

///|
/// The arguments of an invocation, starting at the '('.
///
/// A comma inside a string or a character literal, or inside a nested
/// bracket, does not end an argument: `F("a,b")` is one argument.
fn read_arguments(text : String, start : Int32) -> (Array[String], Int32) {
  let args : Array[String] = []
  let mut current = ""
  let mut depth = 0
  let mut i = start
  while i < text.length() {
    let (c, w) = char_step(text, i)
    if c == '"' || c == '\'' {
      let (lit, next) = take_literal(text, i)
      current = current + lit
      i = next
      continue
    }
    if c == '(' || c == '[' || c == '{' {
      depth = depth + 1
      if depth > 1 {
        current = current + c.to_string()
      }
      i = i + 1
      continue
    }
    if c == ')' {
      depth = depth - 1
      if depth == 0 {
        i = i + 1
        break
      }
      current = current + c.to_string()
      i = i + 1
      continue
    }
    if c == ']' || c == '}' {
      depth = depth - 1
      current = current + c.to_string()
      i = i + 1
      continue
    }
    if c == ',' && depth == 1 {
      args.push(current.trim().to_owned())
      current = ""
      i = i + w
      continue
    }
    current = current + c.to_string()
    i = i + w
  }
  if current.trim().to_owned().length() > 0 || args.length() > 0 {
    args.push(current.trim().to_owned())
  }
  (args, i)
}
