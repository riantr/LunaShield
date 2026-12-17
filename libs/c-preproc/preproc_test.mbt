///|
/// The macro expansion, measured.
///
/// THE SHAPE THAT FAILED
/// ----------------------
/// Before the expansion, a macro that stands for a STATEMENT was read as an
/// unknown identifier followed by a parenthesised list, and the whole file
/// failed to parse. MEASURED on riantr/moonbit_openssh@0.2.4: 5 of the 68
/// C-family files failed that way -- `triple_check/c/ed25519.c` with
/// "Expected ';', got identifier 'F' at line 36", the three ChaCha files
/// with "Expected ';', got identifier 'QUARTERROUND'". They were the C
/// reference implementations, the C leg of that repository's triple-blind
/// verification.
///
/// A macro that stands for an EXPRESSION was never a problem: the parser
/// reads `IDENT(args)` as a call, and an unknown identifier there is an
/// opaque type, so the file parses and the call is simply not analysed.

///|
/// The preprocessed source.
fn pp(source : String) -> String {
  @c-preproc.preprocess(source)
}

///|
/// How many lines the text has.
fn line_count(text : String) -> Int32 {
  text.split("\n").count()
}

///|
/// The text of the line the cursor is on, counted from 1.
fn line_at(text : String, n : Int32) -> String {
  let mut i = 0
  for l in text.split("\n") {
    if i == n - 1 {
      return l.to_owned()
    }
    i = i + 1
  }
  ""
}

///|
/// A macro that stands for a STATEMENT is replaced by the body.
test "c-preproc: a macro that expands to a statement is replaced by its body" {
  let source = "#define F(i) differentbits |= x[i] ^ y[i];\nvoid f(void) { F(0) F(1) }\n"
  let out = pp(source)
  assert_true(out.contains("differentbits |= x[0] ^ y[0];"))
  assert_true(out.contains("differentbits |= x[1] ^ y[1];"))
  assert_false(out.contains("F(0)"))
}

///|
/// The macro BODY is analysed, not just the call site.
///
/// This is the difference between making a file parse and making it
/// MEANINGFUL. A front end that skipped the body would parse the file and
/// analyse nothing inside it.
test "c-preproc: the macro body is analysed" {
  let source = "#define ALLOC(n) int *p = malloc(n);\nvoid f(void) { ALLOC(4) }\n"
  let out = pp(source)
  assert_true(out.contains("int *p = malloc(4);"))
  assert_false(out.contains("ALLOC(4)"))
}

///|
/// An object-like macro expands.
test "c-preproc: an object-like macro expands" {
  let source = "#define N 4\nvoid f(void) { int a = N; }\n"
  let out = pp(source)
  assert_true(out.contains("int a = 4;"))
}

///|
/// A macro with an EMPTY body does not truncate the file.
///
/// The expansion produces nothing, so the next token has to come from the
/// source. Returning the end of the file instead would cut the file short at
/// the macro, and the part after it would never be analysed.
test "c-preproc: a macro with an empty body does not truncate the file" {
  let source = "#define EMPTY\nvoid f(void) { int a = 1; EMPTY int b = 2; }\n"
  let out = pp(source)
  assert_true(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
}

///|
/// A function-like macro is an INVOCATION only when a '(' follows it.
///
/// `F` on its own is a name, and a program that uses a macro's name as a
/// variable is legal C: the macro is not invoked, so it is not expanded.
test "c-preproc: a function-like macro is not expanded without parentheses" {
  let source = "#define F(x) (x)\nvoid f(void) { int F = 1; F = F + 1; }\n"
  let out = pp(source)
  assert_true(out.contains("int F = 1;"))
  assert_false(out.contains("int (x) = 1;"))
}

///|
/// A parameter name inside a string literal is TEXT, not a parameter.
///
/// `#define STR(x) "x"` expands to the two characters `x` in quotes. A
/// substitution that does not know about literals produces `"hello"` here,
/// which is a different program.
test "c-preproc: a parameter inside a string literal is not substituted" {
  let source = "#define STR(x) \"x\"\nconst char *s = STR(hello);\n"
  let out = pp(source)
  assert_true(out.contains("\"x\""))
  assert_false(out.contains("\"hello\""))
}

///|
/// The `#` operator turns an argument into a string literal.
test "c-preproc: the stringize operator quotes the argument" {
  let source = "#define STR(x) #x\nconst char *s = STR(hello);\n"
  let out = pp(source)
  assert_true(out.contains("\"hello\""))
}

///|
/// A macro that stands for another macro is expanded in turn.
test "c-preproc: a macro that expands to another macro is expanded in turn" {
  let source = "#define A 4\n#define B A\nvoid f(void) { int a = B; }\n"
  let out = pp(source)
  assert_true(out.contains("int a = 4;"))
}

///|
/// A macro that stands for itself stops.
///
/// `#define A A` is legal C and expands to `A` once. A preprocessor that
/// expands it again would loop forever, and the scan would hang instead of
/// reporting.
test "c-preproc: a macro that expands to itself stops" {
  let source = "#define A B\n#define B A\nint x = A;\n"
  let out = pp(source)
  assert_true(out.contains("int x = A;"))
}

///|
/// The paste operator joins the two sides of it into ONE token.
///
/// `#define U32C(v) (v##U)` turns `0xFFFFFFFF` into `0xFFFFFFFFU`. A
/// substitution that leaves the `##` in place produces `(0xFFFFFFFF##U)`,
/// which is not a number at all.
///
/// MEASURED on riantr/moonbit_openssh@0.2.4: `verify_c/chacha.c` has
/// `#define U32C(v) (v##U)` and every `PLUS(a,b)` in it goes through it, so
/// the whole file failed to parse with "Expected ')', got ';' at line 140".
test "c-preproc: the paste operator joins the two sides into one token" {
  let source = "#define U32C(v) (v##U)\nint x = U32C(0xFF);\n"
  let out = pp(source)
  assert_true(out.contains("int x = (0xFFU);"))
  assert_false(out.contains("##"))
}

///|
/// A macro invocation may SPAN lines.
///
/// `BE_64_TO_8(&context->buffer[SHA512_SHORT_BLOCK_LENGTH],` is followed by
/// `context->bitcount[1]);` -- and the two lines are ONE invocation. An
/// expansion that reads one line at a time sees an argument list that never
/// closes, and expands it to nonsense.
///
/// MEASURED on riantr/moonbit_openssh@0.2.4: `verify_c/sha2.c` reported 21
/// parse warnings for exactly that reason.
test "c-preproc: a macro invocation that spans lines is expanded" {
  let source = "#define PUT(dst, src) do { (dst)[0] = (src); } while (0)\nvoid f(void) {\n  PUT(&ctx->buffer[SHA512_SHORT_BLOCK_LENGTH],\n      ctx->bitcount[1]);\n}\n"
  let out = pp(source)
  assert_true(out.contains("(&ctx->buffer[SHA512_SHORT_BLOCK_LENGTH])[0]"))
  assert_true(out.contains("ctx->bitcount[1]"))
  assert_false(out.contains("PUT(&ctx"))
  // The line count is the invariant, and an invocation that spanned two
  // lines gives one line back: the code that followed it stays on its line.
  assert_eq(line_count(out), line_count(source))
  assert_eq(line_at(out, 4).trim(), ";")
}

///|
/// The variadic tail of a macro is the rest of the arguments, joined.
///
/// `#define LOG(fmt, ...)` called as `LOG("x", 1, 2)` gives `__VA_ARGS__` the
/// text `1, 2`, and the body uses it as one argument.
test "c-preproc: the variadic tail is joined with commas" {
  let source = "#define LOG(fmt, ...) puts(fmt, __VA_ARGS__)\nvoid f(void) { LOG(\"x\", 1, 2) }\n"
  let out = pp(source)
  assert_true(out.contains("puts(\"x\", 1, 2)"))
}

///|
/// A `#define` inside an `#if 0` block is DEAD CODE and is not registered.
///
/// The block is never compiled, so the macro it declares does not exist, and
/// the use of it is not an invocation.
test "c-preproc: a define inside an #if 0 block is not registered" {
  let source = "#if 0\n#define DEAD(x) zzz\n#endif\nvoid f(void) { DEAD(1) }\n"
  let out = pp(source)
  assert_true(out.contains("DEAD(1)"))
  assert_false(out.contains("zzz"))
}

///|
/// The body of an `#if 0` block is removed.
///
/// The preprocessor never compiles it, and the vendored tree-sitter C
/// grammar parses it as live code -- which is how `verify_c/bsd-sha2.h`'s
/// `__BEGIN_DECLS` ended up reported as a syntax error.
test "c-preproc: the body of an #if 0 block is removed" {
  let source = "#if 0\n__BEGIN_DECLS\n#endif /* 0 */\nint g(int a) { return a; }\n"
  let out = pp(source)
  assert_false(out.contains("__BEGIN_DECLS"))
  assert_true(out.contains("int g(int a) { return a; }"))
}

///|
/// The code AFTER an `#if 0` block is analysed.
///
/// The block used to be skipped two lines at a time with the directive read
/// from the second one, so the `#endif` was skipped without being counted,
/// the nesting never reached zero, and the REST OF THE FILE was swallowed as
/// dead code -- with no error about it.
test "c-preproc: the code after an #if 0 block is analysed" {
  let source = "#if 0\n__BEGIN_DECLS\n#endif /* 0 */\n\nint g(int a) { return a + 1; }\n"
  let out = pp(source)
  assert_true(out.contains("int g(int a) { return a + 1; }"))
}

///|
/// An `#undef` takes the macro away again.
test "c-preproc: an undef takes the macro away" {
  let source = "#define N 4\n#undef N\nvoid f(void) { int a = N; }\n"
  let out = pp(source)
  assert_true(out.contains("int a = N;"))
  assert_false(out.contains("int a = 4;"))
}

///|
/// A macro is only defined from the line it is defined on.
///
/// C reads the file top to bottom, so a use ABOVE the definition is not an
/// invocation. A preprocessor that collected every macro first would expand
/// it, and the two would not agree about the program.
test "c-preproc: a macro is not defined before its definition" {
  let source = "void f(void) { int a = N; }\n#define N 4\n"
  let out = pp(source)
  assert_true(out.contains("int a = N;"))
  assert_false(out.contains("int a = 4;"))
}

///|
/// THE LINE COUNT DOES NOT CHANGE.
///
/// This is the invariant that makes the expansion safe to do in the text: a
/// report that says "line 189" has to mean line 189 of the file the user
/// has. A preprocessor that dropped a directive line, or that put a
/// multi-line macro body on several lines, would move every finding below it.
test "c-preproc: the line count does not change" {
  let source = "#define F(i) \\\n  differentbits |= x[i] ^ y[i]; \\\n  more = 1;\nvoid f(void) {\n  F(0)\n  int a = 1;\n}\n"
  let out = pp(source)
  assert_eq(line_count(out), line_count(source))
  // ... and the code after the macro is still on its own line.
  assert_eq(line_at(out, 6).trim(), "int a = 1;")
}

///|
/// The expansion goes on the invocation's own line.
///
/// The line the finding names is the line the developer has to look at, and
/// the macro body is not a place in the source -- the `#define` is, and it
/// is a place where nothing can be acted on.
test "c-preproc: the expansion goes on the invocation's own line" {
  let source = "#define F(i) differentbits |= x[i];\nvoid f(void) {\n  F(0)\n}\n"
  let out = pp(source)
  assert_eq(line_count(out), 5)
  assert_true(line_at(out, 3).contains("differentbits |= x[0];"))
}

///|
/// An object-like macro is expanded wherever it appears.
///
/// C has no "the macro name is used as a variable" exception for an
/// OBJECT-LIKE macro: `#define MAX 10` makes every `MAX` the number 10, and
/// `int MAX = 3;` is a syntax error in C for exactly that reason. The
/// exception is for a FUNCTION-LIKE macro, which is only an invocation when a
/// `(` follows it.
test "c-preproc: an object-like macro is expanded wherever it appears" {
  let source = "#define MAX 10\nint y = MAX;\n"
  let out = pp(source)
  assert_true(out.contains("int y = 10;"))
}

///|
/// A non-BMP character is two UTF-16 surrogate halves, and `UInt16::to_char`
/// is None for either half: before it was handled, `strip_cr` (and every
/// other `to_char().unwrap()` in this package) aborted the whole scan with
/// "RuntimeError: unreachable" on a C file whose comment or string literal
/// mentions an emoji. It is not an ASCII character the preprocessor tests
/// for, and the text is copied code unit for code unit.
test "c-preproc: a non-BMP character in a comment or a string literal is kept" {
  let source = "#define TWICE(x) ((x) * 2)\n// a comment that mentions 🌍\nconst char *s = \"🌍\";\nint y = TWICE(21);\n"
  let out = pp(source)
  assert_true(out.contains("🌍"))
  assert_true(out.contains("int y = ((21) * 2);"))
  assert_eq(line_count(out), 5)
  assert_eq(line_at(out, 2), "// a comment that mentions 🌍")
}

///|
/// An apostrophe in a block comment does not swallow the macros after it.
///
/// MEASURED on riantr/LunaPack `runtime/tests/com_host.c`: the comment at
/// line 72 says "the runtime's own seam", the apostrophe opened a character
/// literal that ran to the end of the file, and `LIBID_TEXT` (defined at
/// line 54) arrived at line 80 unexpanded -- the MCIL front end failed the
/// whole file on it.
test "c-preproc: an apostrophe in a block comment does not swallow macros" {
  let source = "#define LIBID_TEXT L\"{ID}\"\n/* the runtime's own seam */\nconst wchar_t *s = L\"TypeLib\\\\\" LIBID_TEXT;\n"
  let out = pp(source)
  assert_true(out.contains("L\"{ID}\""))
  assert_false(out.contains("LIBID_TEXT"))
  assert_eq(line_count(out), line_count(source))
}

///|
/// The same for a `//` comment.
test "c-preproc: an apostrophe in a line comment does not swallow macros" {
  let source = "#define N 4\n// don't touch\nint a = N;\n"
  let out = pp(source)
  assert_true(out.contains("int a = 4;"))
  assert_eq(line_count(out), line_count(source))
}

///|
/// A macro name inside a comment is comment text, not an invocation.
test "c-preproc: a macro name inside a comment is not expanded" {
  let source = "#define F(x) (x)\n/* F(1) */\nint a = F(2);\n"
  let out = pp(source)
  assert_true(out.contains("/* F(1) */"))
  assert_true(out.contains("int a = (2);"))
}

///|
/// MSVC calling-convention tokens are blanked so the C front ends can read the
/// declaration, and the declaration beneath them keeps its shape.
test "c-preproc: a calling-convention token is blanked in a declaration" {
  let source = "typedef BOOL(WINAPI *dll_main_fn)(HINSTANCE, DWORD, LPVOID);\nBOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) {\n  return TRUE;\n}\n"
  let out = pp(source)
  assert_false(out.contains("WINAPI"))
  assert_true(out.contains("dll_main_fn"))
  assert_true(out.contains("DllMain"))
  assert_eq(line_count(out), line_count(source))
  // the columns after the token do not move: it is replaced by spaces
  assert_eq(line_at(out, 1).length(), line_at(source, 1).length())
}

///|
/// The COM spelling `STDMETHODCALLTYPE` in an interface table and a
/// declaration is blanked too.
test "c-preproc: STDMETHODCALLTYPE is blanked" {
  let source = "typedef struct IVtbl {\n  HRESULT(STDMETHODCALLTYPE *QueryInterface)(IV *, const IID *, void **);\n} IVtbl;\nstatic HRESULT STDMETHODCALLTYPE obj_query(IV *self, const IID *riid, void **out) {\n  return S_OK;\n}\n"
  let out = pp(source)
  assert_false(out.contains("STDMETHODCALLTYPE"))
  assert_true(out.contains("QueryInterface"))
  assert_true(out.contains("obj_query"))
  assert_eq(line_count(out), line_count(source))
}

///|
/// A calling convention that a macro expands to is blanked as well.
test "c-preproc: a calling convention expanded from a macro is blanked" {
  let source = "#define WINAPI __stdcall\nstatic BOOL WINAPI hooked(int x) {\n  return x;\n}\n"
  let out = pp(source)
  assert_false(out.contains("__stdcall"))
  assert_true(out.contains("hooked"))
}

///|
/// A calling-convention word inside a string or a comment is text, not a
/// declaration keyword, and stays where it is.
test "c-preproc: a calling-convention word in a string or comment is kept" {
  let source = "/* WINAPI */\nconst char *s = \"WINAPI\";\nBOOL APIENTRY DllMain(void) {\n  return 1;\n}\n"
  let out = pp(source)
  assert_true(out.contains("\"WINAPI\""))
  assert_true(out.contains("/* WINAPI */"))
  assert_false(line_at(out, 3).contains("APIENTRY"))
  assert_eq(line_count(out), line_count(source))
}

///|
/// A C character literal is still a literal, and a calling-convention token
/// next to it is still blanked.
test "c-preproc: a character literal stays a literal" {
  let source = "static char c = 'a';\nBOOL CALLBACK cb(void) {\n  return c;\n}\n"
  let out = pp(source)
  assert_true(out.contains("'a'"))
  assert_false(out.contains("CALLBACK"))
  assert_true(out.contains("cb"))
}
