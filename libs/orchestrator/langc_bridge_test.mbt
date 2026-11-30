///|
/// The C IR pass is a NATIVE-AND-WASM half of the orchestrator: the MCIL
/// front end spawns the platform C preprocessor, and there is no
/// preprocessor on `js` or `wasm-gc`. So this test file is compiled for
/// `native` and `wasm` only -- see the `targets` map in `moon.pkg`.
///
/// It lives in its own file rather than in `scan_core_test.mbt` for the same
/// reason: that file is compiled for EVERY backend, and `analyze_c` does not
/// exist on two of them.
test "C IR pass: a C source goes through the MCIL front end" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let source = "int add(int a, int b) { return a + b; }\n"
  let (hits, warnings) = @orchestrator.analyze_c("add.c", source, pack.rules)
  // The front end must not reject a well-formed C function: a parse warning
  // here would be a false alarm on every C file the scanner sees.
  assert_eq(warnings.length(), 0)
  assert_true(hits.length() >= 0)
}
