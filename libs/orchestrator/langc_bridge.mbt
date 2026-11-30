///|
/// The C IR pass, on the backends that HAVE one.
///
/// `libs/lang-c` drives the vendored MCIL front end, and MCIL spawns the
/// platform C preprocessor -- so it exists on `native` and `wasm` only. The
/// stub for the other two backends is in `langc_bridge_stub.mbt`, and exactly
/// one of the two is compiled per backend.
pub fn analyze_c(
  path : String,
  text : String,
  rules : Array[@rule.Rule],
) -> (Array[@core.RawHit], Array[@core.ParseWarning]) {
  let ir = @langc.analyze(path, text, rules)
  (ir.hits, ir.warnings)
}
