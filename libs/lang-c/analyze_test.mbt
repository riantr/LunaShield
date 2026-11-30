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
