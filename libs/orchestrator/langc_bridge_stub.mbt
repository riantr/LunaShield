///|
/// The C IR pass, on the backends that do NOT have one.
///
/// `wasm-gc` and `js` have no process spawning, so the MCIL package -- which
/// imports one -- cannot be compiled there, and the C IR rules are absent on
/// those backends. The tree-sitter C grammar still covers the language there,
/// so a C file is still scanned -- just not with the IR-level rules.
///
/// The signature is identical to the one in `langc_bridge.mbt`, so the
/// caller does not know which backend it is on.
pub fn analyze_c(
  path : String,
  text : String,
  rules : Array[@rule.Rule],
) -> (Array[@core.RawHit], Array[@core.ParseWarning]) {
  let _ = path
  let _ = text
  let _ = rules
  ([], [])
}
