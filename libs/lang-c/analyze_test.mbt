///|
/// Regression baseline for the vendored MCIL front end and the two IR rules.
/// The DOT assertions pin the CFG shape observed in the p0 spike, including
/// the if-statement bypass edge.
const SAMPLE_C : String = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n/* C99 sample for the MCIL spike: user input reaches a command sink through a\n * local buffer. A CIL front end should expose the snprintf -> system flow. */\nstatic void run_query(const char *user_id) {\n  char cmd[256];\n  snprintf(cmd, sizeof(cmd), \"SELECT * FROM users WHERE id = %s\", user_id);\n  system(cmd);\n}\n\nint main(int argc, char **argv) {\n  if (argc > 1) { run_query(argv[1]); }\n  return 0;\n}\n"

///|
fn ir_rule(id : String, message : String) -> @rule.Rule {
  @rule.Rule::{
    id,
    language: "c",
    severity: @core.High,
    cwe: [],
    owasp: [],
    query: "",
    predicates: [],
    message,
    enabled: true,
    snippet_capture: "",
  }
}

///|
test "lang-c: sample.c parse and CFG regression" {
  let cabs = @frontc.parse_c_source(SAMPLE_C, "sample.c") catch {
    @frontc.ParseError(msg) => abort("parse failed: \{msg}")
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) => abort("conversion failed: \{msg}")
  }
  @cil.compute_file_cfg(cil_file)
  let mut seen_query = false
  let mut seen_main = false
  for global in cil_file.globals {
    match global {
      @cil.GFun(fd, _) => {
        let (all, _) = @cil.find_stmts(fd)
        if fd.svar.vname == "run_query" {
          seen_query = true
          assert_eq(all.length(), 3)
        }
        if fd.svar.vname == "main" {
          seen_main = true
          assert_eq(all.length(), 4)
          let dot = @cil.print_cfg_dot(fd)
          assert_true(dot.contains("5 -> 6"))
          assert_true(dot.contains("4 -> 3"))
          assert_true(dot.contains("6 [label=\"6: return\"]"))
        }
      }
      _ => ()
    }
  }
  assert_true(seen_query)
  assert_true(seen_main)
}

///|
test "lang-c: C009 catches unchecked malloc but accepts null guard" {
  let rule = ir_rule("C009", "unchecked malloc")
  let bad = analyze("x.c", "void f(void) { int *p = malloc(4); *p = 1; }", [
    rule,
  ])
  assert_eq(bad.hits.length(), 1)
  let good = analyze(
    "x.c",
    "void f(void) { int *p = malloc(4); if (p != 0) { *p = 1; } }",
    [rule],
  )
  assert_eq(good.hits.length(), 0)
}

///|
test "lang-c: C010 catches use-after-free but accepts clean exit" {
  let rule = ir_rule("C010", "use after free")
  let bad = analyze("x.c", "void f(int *p) { free(p); *p = 1; }", [rule])
  assert_eq(bad.hits.length(), 1)
  let good = analyze("x.c", "void f(int *p) { free(p); puts(\"done\"); }", [
    rule,
  ])
  assert_eq(good.hits.length(), 0)
}

///|
test "lang-c: no IR rules short-circuits before parsing" {
  let result = analyze("x.c", "void f(void) {}", [])
  assert_eq(result.hits.length(), 0)
  assert_eq(result.warnings.length(), 0)
}

///|
test "lang-c: parse failure is reported as a warning" {
  let rule = ir_rule("C009", "unchecked malloc")
  let result = analyze("x.c", "int f( {", [rule])
  assert_eq(result.hits.length(), 0)
  assert_eq(result.warnings.length(), 1)
}

///|
test "lang-c: C009 accepts reversed null comparison" {
  let rule = ir_rule("C009", "unchecked malloc")
  let result = analyze(
    "x.c",
    "void f(void) { int *p = malloc(4); if (0 == p) { return; } *p = 1; }",
    [rule],
  )
  assert_eq(result.hits.length(), 0)
}

///|
test "lang-c: C009 accepts a negated null guard" {
  let rule = ir_rule("C009", "unchecked malloc")
  // `if (!p)` is the same check as `if (p == NULL)`, and it is the way most
  // C files test an allocation. MEASURED on riantr/moonbit_PlatformIO:
  // `process/native.c` writes exactly this and the rule reported it.
  let good = @lang-c.analyze(
    "x.c",
    "void f(void) { int *p = malloc(4); if (!p) { return; } *p = 1; }",
    [rule],
  )
  assert_eq(good.hits.length(), 0)
  let bad = @lang-c.analyze(
    "x.c",
    "void f(void) { int *p = malloc(4); *p = 1; }",
    [rule],
  )
  assert_eq(bad.hits.length(), 1)
}

///|
/// C's truthiness rule makes `if (p)` the same test as `if (p != NULL)`: a
/// pointer used as a condition is true exactly when it is not null, so the
/// comparison is IMPLICIT and there is nothing in the condition to match
/// against a `NULL`.
///
/// MEASURED on riantr/moonbit_TCPViewer: `src/native.c` reads
/// `char *p = (char *)malloc((size_t)fsz + 1);` and guards the result with
/// `if (p) {`, and C009 reported the allocation as unchecked.
test "lang-c: C009 accepts a truthiness guard" {
  let rule = ir_rule("C009", "unchecked malloc")
  // The measured shape: a cast on the allocation and `if (p)` on the next
  // line.
  let good = @lang-c.analyze(
    "x.c",
    "void f(void) {\n  char *p = (char *)malloc(4);\n  if (p) { *p = 1; }\n}\n",
    [rule],
  )
  assert_eq(good.hits.length(), 0)
  // A truthiness test on ANOTHER pointer is not a guard of this one.
  let other = @lang-c.analyze(
    "x.c",
    "void f(int *q) {\n  char *p = (char *)malloc(4);\n  if (q) { *p = 1; }\n}\n",
    [rule],
  )
  assert_eq(other.hits.length(), 1)
  // The allocation with no guard at all is still reported.
  let bad = @lang-c.analyze(
    "x.c",
    "void f(void) {\n  char *p = (char *)malloc(4);\n  *p = 1;\n}\n",
    [rule],
  )
  assert_eq(bad.hits.length(), 1)
}

///|
test "lang-c: C010 follows pointer use through arithmetic and call args" {
  let rule = ir_rule("C010", "use after free")
  let arithmetic = analyze(
    "x.c",
    "void f(int *p) { free(p); int x = *p + 1; }",
    [rule],
  )
  assert_eq(arithmetic.hits.length(), 1)
  let called = analyze(
    "x.c",
    "void f(int *p) { free(p); printf(\"%d\", *p); }",
    [rule],
  )
  assert_eq(called.hits.length(), 1)
}

///|
/// A type the file never declared is a typedef from a header, and the lexer
/// skips the header with its `#` line -- so the front end never learns the
/// name. MEASURED on riantr/moonbit_openssh@0.2.4: every C file failed with
/// "Expected ';', got identifier 'st'", because `NTSTATUS st;` had no known
/// type. The analysis needs the STRUCTURE of the code, not its types, so an
/// unknown name in a type position is an opaque type.
test "lang-c: a type the file never declared is an opaque type, not an error" {
  let source = "int fill(unsigned char *buf, int len) {\n  NTSTATUS st;\n  HANDLE h = NULL;\n  WCHAR *out;\n  if (buf == NULL) { return -1; }\n  (void)st;\n  return len;\n}\n"
  let cabs = @frontc.parse_c_source(source, "x.c") catch {
    @frontc.ParseError(msg) => abort("parse failed: \{msg}")
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) => abort("conversion failed: \{msg}")
  }
  @cil.compute_file_cfg(cil_file)
  let mut seen_fill = false
  for global in cil_file.globals {
    match global {
      @cil.GFun(fd, _) =>
        if fd.svar.vname == "fill" {
          seen_fill = true
          let (all, _) = @cil.find_stmts(fd)
          // The body is a declaration, an if and a return: the opaque types
          // did not swallow the structure.
          assert_true(all.length() >= 3)
        }
      _ => ()
    }
  }
  assert_true(seen_fill)
  // The IR pass reports no warning for it either.
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
}

///|
/// A finding points at the line of the STATEMENT that caused it.
///
/// The lexer recorded a token's location BEFORE it skipped the whitespace,
/// so every token that starts a line carried the line the PREVIOUS token
/// ended on, and a finding landed on the line above its own statement.
/// MEASURED on riantr/moonbit_openssh@0.2.4: a `malloc` on line 11 was
/// reported on line 10, a `free` on line 4 on line 3.
test "lang-c: a finding points at the line of the statement that caused it" {
  let malloc_hit = @lang-c.analyze(
    "x.c",
    "void f(void) {\n  int a = 0;\n  int b = a + 1;\n  int *p = malloc(4);\n  *p = 1;\n}\n",
    [ir_rule("C009", "unchecked malloc")],
  )
  assert_eq(malloc_hit.hits.length(), 1)
  assert_eq(malloc_hit.hits[0].primary.line, 4)
  let free_hit = @lang-c.analyze(
    "x.c",
    "void g(int *q) {\n  free(q);\n  *q = 1;\n}\n",
    [ir_rule("C010", "use after free")],
  )
  assert_eq(free_hit.hits.length(), 1)
  assert_eq(free_hit.hits[0].primary.line, 2)
}

///|
/// An allocation inside a RETURN statement belongs to that statement, so
/// the finding points at the line the `return` is on. The instructions of a
/// return carried no location at all, so the finding landed on line 1 of
/// the file -- a place a reader cannot act on.
/// MEASURED on riantr/moonbit_PlatformIO: `internal/nativemem/stub.c`
/// returns `(int64_t)(uintptr_t)malloc(..)` and the finding was reported
/// at line 1.
test "lang-c: a finding in a return statement points at the return" {
  let result = @lang-c.analyze(
    "x.c",
    "int64_t f(void) {\n  return (int64_t)(uintptr_t)malloc(4);\n}\n",
    [ir_rule("C009", "unchecked malloc")],
  )
  assert_eq(result.hits.length(), 1)
  assert_eq(result.hits[0].primary.line, 2)
}

///|
/// The rule follows the POINTER VALUE, so a negated guard on ANOTHER pointer
/// is not a guard of this one: `!q` says that `q` is null, and the malloc
/// landed in `p`. A rule that read the shape of the check instead of the
/// value would cancel the finding here.
test "lang-c: a negated guard on another pointer does not cancel the finding" {
  let result = @lang-c.analyze(
    "x.c",
    "void f(int *q) {\n  int *p = malloc(4);\n  if (!q) { return; }\n  *p = 1;\n}\n",
    [ir_rule("C009", "unchecked malloc")],
  )
  assert_eq(result.hits.length(), 1)
}

///|
/// The rule checks that a NULL comparison GUARDS the allocation, and it
/// does not model which branch the comparison guards: a dereference INSIDE
/// the null branch is the bug the check is there to prevent, and the rule
/// does not report it.
///
///     int *p = malloc(4);
///     if (!p) { *p = 1; }   // the dereference is on the NULL path
///
/// This is a KNOWN boundary, and it is not new with the negated guard: the
/// same code with `if (p == NULL)` has always been read as "checked". The
/// rule follows the pointer VALUE through the CFG and looks for a
/// comparison on a path that leaves the statement; it does not compute
/// dominators, so it cannot tell which side of the comparison a use is on.
///
/// MEASURED on riantr/moonbit_PlatformIO: `process/native.c` writes
/// `if (!quoted) return NULL;` and the value is used AFTER the check, which
/// is the shape the rule is for.
test "lang-c: a use inside the null branch is a known boundary" {
  let result = @lang-c.analyze(
    "x.c",
    "void f(void) { int *p = malloc(4); if (!p) { *p = 1; } }",
    [ir_rule("C009", "unchecked malloc")],
  )
  assert_eq(result.hits.length(), 0)
}

///|
/// A `#define` whose line ends with a backslash CONTINUES onto the next
/// line, and the continuation line belongs to the directive. Without that,
/// the body of a multi-line macro is parsed as C code. MEASURED on
/// riantr/moonbit_openssh@0.2.4: triple_check/chacha/chacha.c failed with
/// "Expected ')', got LtLt" on the macro's own shift operator.
test "lang-c: a multi-line define is skipped with its continuation lines" {
  let source = "int rot(unsigned int v, int n) {\n#define ROTL32(v, n) \\\n  ((v) << (n) | ((v) >> (32 - (n))))\n  return 0;\n}\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
}

///|
/// The body of an `#if 0` is DEAD code: the C preprocessor never compiles
/// it, so the front end must not analyse it either. The lexer skipped the
/// directive LINE but parsed the block that follows it as live code, so a
/// bare identifier inside the block was read as a declaration.
/// MEASURED on riantr/moonbit_openssh@0.2.4: verify_c/bsd-sha2.h keeps
/// __BEGIN_DECLS and __END_DECLS inside such a block and the whole file
/// failed with "Expected ';', got end of file".
test "lang-c: the body of an #if 0 is dead code" {
  let source = "#if 0\n__BEGIN_DECLS\nvoid f(SHA2_CTX *);\n__END_DECLS\n#endif /* 0 */\n\nint g(int a) {\n  return a + 1;\n}\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
}

///|
/// The code AFTER an `#if 0` block is analysed.
///
/// The block used to be skipped two lines at a time with the directive read
/// from the second one, so the `#endif` was never counted, the nesting never
/// reached zero, and **the rest of the file was swallowed as dead code** --
/// with no error about it.
///
/// The test above cannot see that: a file whose whole tail is swallowed
/// produces no warnings, which is exactly what it asserts. This one can: the
/// unchecked `malloc` is AFTER the block, and a finding for it is the only
/// thing that proves the tail was read.
test "lang-c: the code after an #if 0 block is analysed" {
  let source = "#if 0\n__BEGIN_DECLS\n#endif /* 0 */\n\nint g(int a) {\n  int *p = malloc(4);\n  return a + 1;\n}\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
  assert_eq(result.hits.length(), 1)
}

///|
/// A parenthesized name this file never declared is an EXPRESSION, not a
/// cast.
///
/// `(NAME)` is a cast to a type from a header only when something follows it
/// that the cast could apply to. `(NAME)` where an operand cannot follow is
/// a parenthesized expression -- and reading it as a cast makes the parser
/// want an operand that is not there.
///
/// MEASURED on riantr/moonbit_openssh@0.2.4: `verify_c/knownhosts_harness.c`
/// has `memcmp((actual), (expected), (len))` in a macro body, and `V4_HASH`
/// is a name from a header the file does not read, so `(V4_HASH)` was read
/// as a cast -- and the whole file failed with "Unexpected token ',' at line
/// 706".
test "lang-c: a parenthesized undeclared name is an expression, not a cast" {
  let source = "void f(void) { memcmp((actual), (expected), (len)); }\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
}

///|
/// A UTF-8 BOM decodes to U+FEFF and is not code. The lexer's fallback
/// turns every unknown character into an identifier, so the BOM became a
/// stray name and the declaration after it was read as its continuation.
/// MEASURED: a C file whose first three bytes are EF BB BF failed with
/// "Expected ';', got '{'", and the same file without the BOM parsed.
test "lang-c: a UTF-8 BOM is skipped" {
  let source = "\u{FEFF}int add(int a, int b) {\n  return a + b;\n}\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
}

///|
/// `_Noreturn` is a C11 FUNCTION SPECIFIER: it goes in the declaration
/// specifier list, in front of the return type. The lexer knew the token
/// (`KwNoreturn`) but the parser had no branch for it, so the specifier
/// list stopped there and the parser demanded a `;` where the return type
/// started -- the whole file failed to parse and the IR rules ran on
/// nothing.
/// MEASURED on riantr/moonbit_openssl@0.1.0: .ref/core/async/internal/
/// test_util/stub.c declares `_Noreturn void moonbit_panic();` and the
/// front end failed with "Expected ';', got KwNoreturn at line 23".
test "lang-c: the C11 _Noreturn specifier is accepted" {
  let source = "_Noreturn void moonbit_panic();\n\nint g(int a) {\n  return a + 1;\n}\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
}

///|
/// `_Noreturn` on a function that is DEFINED, not just declared: the
/// specifier sits in front of the definition's return type, and the
/// function body must still be analysed.
test "lang-c: _Noreturn on a function definition is accepted" {
  let source = "_Noreturn void die(void) {\n  char *p = malloc(4);\n  *p = 1;\n}\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 0)
  assert_eq(result.hits.length(), 1)
}

///|
/// The front end does NOT expand macros, and a macro that stands where a
/// declaration specifier is expected is a KNOWN boundary, not a defect:
/// `MOONBIT_FFI_EXPORT` is an unknown identifier there, so the parser
/// reads it as a type name and then wants a `;`.
/// MEASURED on riantr/moonbit_openssl@0.1.0: .ref/core/async/raw_fd/
/// internal/raw_fd_test_util/stub.c carries `MOONBIT_FFI_EXPORT` in front
/// of a definition and the front end failed with "Expected ';', got '{'".
/// This test states the boundary so a future change does not mistake it
/// for a new defect.
test "lang-c: an unexpanded macro in the specifier position is a known boundary" {
  let source = "MOONBIT_FFI_EXPORT\nint exported_fn(void) {\n  return 0;\n}\n"
  let result = @lang-c.analyze("x.c", source, [
    ir_rule("C009", "unchecked malloc"),
  ])
  assert_eq(result.warnings.length(), 1)
}

///|
/// The C11 `_Noreturn` specifier becomes the `noreturn` ATTRIBUTE of the
/// function, which is where the CFG's fall-through check looks for it
/// (`instr_falls_through` reads `vattr`). The specifier is read from the
/// DECLARATION SPECIFIER list, because that is where C puts it -- in front
/// of the return type, not after the declarator.
///
/// This test pins BOTH paths: a definition (`_Noreturn void f(void) { ... }`)
/// and a declaration (`_Noreturn void f(void);`), because a file that only
/// DECLARES the function is the shape the failure was found in.
test "lang-c: _Noreturn becomes the noreturn attribute of the function" {
  let source = "_Noreturn void die(void);\n\n_Noreturn void die(void) {\n  exit(1);\n}\n"
  let cabs = @frontc.parse_c_source(source, "x.c") catch {
    @frontc.ParseError(msg) => abort("parse failed: \{msg}")
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) => abort("conversion failed: \{msg}")
  }
  let mut saw_noreturn = false
  for global in cil_file.globals {
    match global {
      @cil.GFun(fd, _) =>
        if fd.svar.vname == "die" {
          let has = fd.svar.vattr.iter().any(fn(a) { a.name == "noreturn" })
          assert_true(has)
          saw_noreturn = true
        }
      _ => ()
    }
  }
  assert_true(saw_noreturn)
}

///|
/// `NULL` is a null pointer constant, and the check is often in the SAME
/// expression as the allocation (`if ((p = malloc(..)) == NULL)`), not in
/// the next statement. MEASURED on riantr/moonbit_openssh@0.2.4: with the
/// literal `0` only, and a check of the top-level condition only, the rule
/// reported nine mallocs of which six were checked -- four against NULL on
/// the next line, two against NULL in the same expression.
test "lang-c: a malloc checked against NULL is not reported" {
  let rule = ir_rule("C009", "unchecked malloc")
  let next_line = @lang-c.analyze(
    "x.c",
    "void f(void) {\n  char *p = malloc(4);\n  if (p == NULL) { return; }\n  *p = 1;\n}\n",
    [rule],
  )
  assert_eq(next_line.hits.length(), 0)
  let same_expression = @lang-c.analyze(
    "x.c",
    "void f(void) {\n  char *p = malloc(4);\n  if ((p = malloc(4)) == NULL) { return; }\n  *p = 1;\n}\n",
    [rule],
  )
  assert_eq(same_expression.hits.length(), 0)
  let unchecked = @lang-c.analyze(
    "x.c",
    "void f(void) {\n  char *p = malloc(4);\n  *p = 1;\n}\n",
    [rule],
  )
  assert_eq(unchecked.hits.length(), 1)
}

///|
/// A free that is followed by a `return` ends the path: what comes after
/// the block is not a use of the freed pointer. MEASURED on
/// riantr/moonbit_openssh@0.2.4: the common C shape
///
///     if (bad) { free(p); return NULL; }
///     p[0] = x;
///
/// was reported as a use-after-free in nine places, and none of them was
/// one.
test "lang-c: a free followed by a return is not a use after free" {
  let rule = ir_rule("C010", "use after free")
  let returns = @lang-c.analyze(
    "x.c",
    "char *f(int bad) {\n  char *p = malloc(4);\n  if (bad) { free(p); return NULL; }\n  p[0] = 1;\n  return p;\n}\n",
    [rule],
  )
  assert_eq(returns.hits.length(), 0)
  let real = @lang-c.analyze(
    "x.c",
    "void f(char *p) {\n  free(p);\n  *p = 1;\n}\n",
    [rule],
  )
  assert_eq(real.hits.length(), 1)
}

///|
/// A `__declspec` in a BLOCK-SCOPE declaration opens the specifier list, and
/// the statement parser is the only place that did not accept it: the
/// file-scope declaration, the struct member and the parameter list all
/// carried the token, a local variable did not.
///
/// MEASURED on riantr/Workbuddy/moonbit_winappdbg: `win32_shim.c` declares
/// `__declspec(align(16)) CONTEXT ctx;` and the front end failed with
/// "Unexpected token KwDeclspec at line 509" -- the whole file, 730 lines, got
/// no IR analysis, so the rules below ran on nothing. The allocation in this
/// test is INSIDE the function that carries the annotation, so a front end
/// that cannot parse it reports nothing at all: the finding count is a
/// false negative, not a clean file.
test "lang-c: a block-scope __declspec declaration parses" {
  let cabs = @frontc.parse_c_source(
    "void f(void) {\n  __declspec(align(16)) char pad[16];\n  pad[0] = 0;\n}\n",
    "declspec.c",
  ) catch {
    @frontc.ParseError(msg) => abort("parse failed: \{msg}")
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) => abort("conversion failed: \{msg}")
  }
  @cil.compute_file_cfg(cil_file)
  assert_eq(cil_file.globals.length(), 1)
}

///|
/// The same arm carries the GNU spelling, which is the same shape:
/// `__attribute__((unused)) int x;` in a block is a declaration whose
/// specifier list opens with an annotation.
test "lang-c: a block-scope __attribute__ declaration parses" {
  let cabs = @frontc.parse_c_source(
    "void f(void) {\n  __attribute__((unused)) int x = 0;\n  (void)x;\n}\n", "attribute.c",
  ) catch {
    @frontc.ParseError(msg) => abort("parse failed: \{msg}")
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) => abort("conversion failed: \{msg}")
  }
  @cil.compute_file_cfg(cil_file)
  assert_eq(cil_file.globals.length(), 1)
}

///|
/// The point of the parse: the IR rules must SEE the allocation that sits
/// next to the annotation. MEASURED on the same file: the unchecked `malloc`
/// in `win32_shim.c` was invisible because the file did not parse at all.
test "lang-c: C009 sees an allocation next to a __declspec local" {
  let rule = ir_rule("C009", "unchecked malloc")
  let result = @lang-c.analyze(
    "x.c",
    "void f(void) {\n  __declspec(align(16)) char pad[16];\n  int *p = malloc(4);\n  *p = 1;\n}\n",
    [rule],
  )
  assert_eq(result.hits.length(), 1)
}

///|
/// A non-BMP character is two UTF-16 surrogate halves, and `UInt16::to_char`
/// returns None for either half: before it was handled, the MCIL lexer's
/// `peek` aborted the whole scan with "RuntimeError: unreachable" on a C
/// file whose comment or string literal mentions an emoji.
test "lang-c: a non-BMP character in a comment or a string literal is read" {
  let src = "/* a comment that mentions 🌍 */\nconst char *s = \"🌍\";\nint f(void) {\n  return 1;\n}\n"
  let cabs = @frontc.parse_c_source(src, "emoji.c") catch {
    @frontc.ParseError(msg) => abort("parse failed: \{msg}")
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) => abort("conversion failed: \{msg}")
  }
  let mut seen_f = false
  for global in cil_file.globals {
    match global {
      @cil.GFun(fd, _) => if fd.svar.vname == "f" { seen_f = true }
      _ => ()
    }
  }
  assert_true(seen_f)
}
