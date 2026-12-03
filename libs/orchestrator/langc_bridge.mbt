///|
/// The C IR pass, on the backends that HAVE one.
///
/// `libs/lang-c` drives the vendored MCIL front end, whose package imports
/// `moonbitlang/core/async/process` -- so it exists on `native` and `wasm`
/// only. The scan path does NOT run the platform C preprocessor; the import is
/// what restricts the backends. The stub for the other two backends is in
/// `langc_bridge_stub.mbt`, and exactly one of the two is compiled per backend.
pub fn analyze_c(
  path : String,
  text : String,
  rules : Array[@rule.Rule],
) -> (Array[@core.RawHit], Array[@core.ParseWarning]) {
  let ir = @langc.analyze(path, text, rules)
  (ir.hits, ir.warnings)
}
