///|
/// The branches of the preprocessor, one test each.
///
/// The coverage gate counts the lines of the library, and a branch that no
/// test reaches is a line the gate counts as uncovered. These tests are here
/// for two reasons: the gate, and the fact that a conditional directive is
/// where a preprocessor goes wrong silently -- a file that loses half of its
/// code still parses, and the report says nothing about the part it dropped.

///|
/// The preprocessed source.
fn bp(source : String) -> String {
  @c-preproc.preprocess(source)
}

///|
/// How many lines the text has.
fn blines(text : String) -> Int32 {
  text.split("\n").count()
}

///|
/// An `#ifdef` whose macro IS defined keeps the branch.
test "c-preproc: an #ifdef whose macro is defined keeps the branch" {
  let source = "#define X 1\n#ifdef X\nint a = 1;\n#endif\nint b = 2;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
}

///|
/// An `#ifdef` whose macro is NOT defined removes the branch.
test "c-preproc: an #ifdef whose macro is not defined removes the branch" {
  let source = "#ifdef X\nint a = 1;\n#endif\nint b = 2;\n"
  let out = bp(source)
  assert_false(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
}

///|
/// An `#ifndef` whose macro IS defined removes the branch.
test "c-preproc: an #ifndef whose macro is defined removes the branch" {
  let source = "#define X 1\n#ifndef X\nint a = 1;\n#endif\nint b = 2;\n"
  let out = bp(source)
  assert_false(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
}

///|
/// An `#ifndef` whose macro is NOT defined keeps the branch.
test "c-preproc: an #ifndef whose macro is not defined keeps the branch" {
  let source = "#ifndef X\nint a = 1;\n#endif\nint b = 2;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
}

///|
/// An `#else` after a branch that WAS taken is dead code.
test "c-preproc: an #else after a taken branch is dead code" {
  let source = "#if 1\nint a = 1;\n#else\nint b = 2;\n#endif\nint c = 3;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_false(out.contains("int b = 2;"))
  assert_true(out.contains("int c = 3;"))
}

///|
/// An `#else` after a branch that was NOT taken is live code.
test "c-preproc: an #else after an untaken branch is live code" {
  let source = "#if 0\nint a = 1;\n#else\nint b = 2;\n#endif\nint c = 3;\n"
  let out = bp(source)
  assert_false(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
  assert_true(out.contains("int c = 3;"))
}

///|
/// An `#elif` after a branch that WAS taken is dead code.
test "c-preproc: an #elif after a taken branch is dead code" {
  let source = "#if 1\nint a = 1;\n#elif 1\nint b = 2;\n#endif\nint c = 3;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_false(out.contains("int b = 2;"))
  assert_true(out.contains("int c = 3;"))
}

///|
/// An `#elif` after a branch that was NOT taken is live code.
test "c-preproc: an #elif after an untaken branch is live code" {
  let source = "#if 0\nint a = 1;\n#elif 1\nint b = 2;\n#endif\nint c = 3;\n"
  let out = bp(source)
  assert_false(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
  assert_true(out.contains("int c = 3;"))
}

///|
/// A directive that closes nothing must not lose the file.
test "c-preproc: a stray #endif does not lose the file" {
  let source = "#endif\nint a = 1;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_eq(blines(out), blines(source))
}

///|
/// A stray `#else` must not lose the file.
test "c-preproc: a stray #else does not lose the file" {
  let source = "#else\nint a = 1;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_eq(blines(out), blines(source))
}

///|
/// A stray `#elif` must not lose the file.
test "c-preproc: a stray #elif does not lose the file" {
  let source = "#elif 1\nint a = 1;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_eq(blines(out), blines(source))
}

///|
/// A condition that cannot be judged is assumed TRUE.
///
/// The preprocessor cannot evaluate `SOME_MACRO`, and a scanner that skipped
/// the code it cannot judge would report less than the file holds -- with
/// nothing in the report saying so.
test "c-preproc: a condition the preprocessor cannot judge is assumed true" {
  let source = "#if SOME_MACRO\nint a = 1;\n#endif\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
}

///|
/// A condition with nothing in it is assumed true as well.
test "c-preproc: an #if with an empty condition is live code" {
  let source = "#if\nint a = 1;\n#endif\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
}

///|
/// `defined(X)` and `defined X` are the same condition.
test "c-preproc: defined(X) and defined X are the same condition" {
  let source = "#define X 1\n#if defined(X)\nint a = 1;\n#endif\n#if defined X\nint b = 2;\n#endif\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
}

///|
/// `defined(X)` for a macro that is not there is FALSE.
test "c-preproc: a defined() for a macro that is not there is false" {
  let source = "#if defined(X)\nint a = 1;\n#endif\nint b = 2;\n"
  let out = bp(source)
  assert_false(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
}

///|
/// A `#define` with no name in it is ignored.
test "c-preproc: a define with no name is ignored" {
  let source = "#define\nint a = 1;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
}

///|
/// An `#undef` with no name in it is ignored.
test "c-preproc: an undef with no name is ignored" {
  let source = "#undef\nint a = 1;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
}

///|
/// An `#undef` of a macro that was never defined is ignored.
test "c-preproc: an undef of a macro that was never defined is ignored" {
  let source = "#undef NOPE\nint a = 1;\n"
  let out = bp(source)
  assert_true(out.contains("int a = 1;"))
}

///|
/// A nested `#if` inside a dead block stays dead.
test "c-preproc: a nested #if inside a dead block stays dead" {
  let source = "#if 0\n#if 1\nint a = 1;\n#endif\n#endif\nint b = 2;\n"
  let out = bp(source)
  assert_false(out.contains("int a = 1;"))
  assert_true(out.contains("int b = 2;"))
  assert_eq(blines(out), blines(source))
}

///|
/// A comment in a macro body is dropped.
///
/// The body is joined into ONE line, and a `//` comment in it would comment
/// out the rest of the expansion -- including the code that follows the
/// invocation.
test "c-preproc: a comment in a macro body is dropped" {
  let source = "#define F(x) (x) // trailing\nint a = F(1);\n"
  let out = bp(source)
  assert_true(out.contains("int a = (1);"))
  assert_false(out.contains("trailing"))
}

///|
/// A `//` inside a string literal is not a comment.
test "c-preproc: a // inside a string literal is not a comment" {
  let source = "#define S \"http://x\"\nconst char *s = S;\n"
  let out = bp(source)
  assert_true(out.contains("http://x"))
}

///|
/// A comma inside a string literal is not an argument separator.
test "c-preproc: a comma inside a string literal is not an argument separator" {
  let source = "#define F(a, b) (a+b)\nint x = F(\"p,q\", 2);\n"
  let out = bp(source)
  assert_true(out.contains("(\"p,q\"+2)"))
}

///|
/// A bracket inside an argument does not end it.
test "c-preproc: a bracket inside an argument does not end it" {
  let source = "#define F(a, b) (a+b)\nint x = F(m[1], 2);\n"
  let out = bp(source)
  assert_true(out.contains("(m[1]+2)"))
}

///|
/// A parameter list with a bracket in it is read whole.
test "c-preproc: a parameter list with a bracket in it is read whole" {
  let source = "#define F(a, (b, c)) (a)\nint x = F(1, 2, 3);\n"
  let out = bp(source)
  assert_true(out.contains("(1)"))
}

///|
/// A macro name inside a string literal is text.
test "c-preproc: a macro name inside a string literal is text" {
  let source = "#define N 4\nconst char *s = \"N\";\n"
  let out = bp(source)
  assert_true(out.contains("\"N\""))
  assert_false(out.contains("\"4\""))
}

///|
/// A CRLF file keeps its line endings.
test "c-preproc: a CRLF file keeps its line endings" {
  let source = "#define N 4\r\nint a = N;\r\n"
  let out = bp(source)
  assert_true(out.contains("\r\n"))
  assert_true(out.contains("int a = 4;"))
  assert_eq(blines(out), blines(source))
}

///|
/// A parameter the invocation did not supply is empty.
test "c-preproc: a parameter the invocation did not supply is empty" {
  let source = "#define F(a, b) (a+b)\nint x = F(1);\n"
  let out = bp(source)
  assert_true(out.contains("(1+)"))
}

///|
/// An invocation with no arguments at all.
test "c-preproc: an invocation with no arguments expands with empty ones" {
  let source = "#define F(a) (a)\nint x = F();\n"
  let out = bp(source)
  assert_true(out.contains("int x = ();"))
}

///|
/// A variadic macro with no variadic argument has an empty tail.
test "c-preproc: a variadic macro with no variadic argument has an empty tail" {
  let source = "#define LOG(fmt, ...) puts(fmt, __VA_ARGS__)\nvoid f(void) { LOG(\"x\") }\n"
  let out = bp(source)
  assert_true(out.contains("puts(\"x\", )"))
}

///|
/// A variadic macro with fewer arguments than parameters has empty ones.
test "c-preproc: a variadic macro with fewer arguments than parameters has empty ones" {
  let source = "#define F(a, b, ...) (a)(b)\nint x = F(1);\n"
  let out = bp(source)
  assert_true(out.contains("(1)()"))
}

///|
/// A macro invocation inside an argument is expanded.
test "c-preproc: a macro invocation inside an argument is expanded" {
  let source = "#define A 1\n#define F(x) (x)\nint a = F(A);\n"
  let out = bp(source)
  assert_true(out.contains("int a = (1);"))
}

///|
/// A stringized argument with a backslash in it is escaped.
test "c-preproc: a stringized argument with a backslash in it is escaped" {
  let source = "#define STR(x) #x\nconst char *s = STR(a\\b);\n"
  let out = bp(source)
  assert_true(out.contains("\\\\"))
}

///|
/// A paste with no token on its left appends the right side.
///
/// C leaves the case undefined, and inventing a join there would be worse
/// than not joining at all.
test "c-preproc: a paste with no token on its left appends the right side" {
  let source = "#define P(v) (##v)\nint x = P(1);\n"
  let out = bp(source)
  assert_true(out.contains("int x = (1);"))
}

///|
/// A paste whose right side starts with something that is not a name.
test "c-preproc: a paste whose right side starts with a bracket is a plain join" {
  let source = "#define P(v) (x##v)\nint x = P((1));\n"
  let out = bp(source)
  assert_true(out.contains("(x(1))"))
}

///|
/// A `#` that is not a stringize stays in the body.
test "c-preproc: a # that is not a stringize stays in the body" {
  let source = "#define F(x) # x\nint a = F(1);\n"
  let out = bp(source)
  assert_true(out.contains("# 1"))
}
