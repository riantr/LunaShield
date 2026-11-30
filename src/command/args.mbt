// The user's command line, without the program's own name.
//
// The NUMBER of elements in front of the user's arguments is a property of
// the BACKEND, not of the program: `@env.args()` is the runtime's argv on
// `native`, `wasm` and `wasm-gc`, and `process.argv` on `js` -- and
// `process.argv` carries the interpreter and the script as well.
//
// MEASURED: on `js`, `scan --source 'app.py=eval(x)'` failed with "a target
// directory and --source cannot be combined", because the argument the
// parser read as the target was the SCRIPT PATH. The offset is therefore
// declared per backend (`args_default.mbt`, `args_js.mbt`) and applied here,
// once.

///|
/// The user's arguments, with the program's own name removed.
pub fn cli_args() -> Array[String] {
  let all = @env.args()
  let out : Array[String] = []
  let mut i = ARGV_PROGRAM_ELEMENTS
  while i < all.length() {
    out.push(all[i])
    i = i + 1
  }
  out
}
