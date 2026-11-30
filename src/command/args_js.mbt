// The command line, on the JavaScript backend.
//
// `@env.args()` is NOT the same vector on every backend, and the difference
// is one element wide.
//
//   * `native`, `wasm`, `wasm-gc`: the runtime's own argv, so the FIRST
//     element is the program and the rest are the user's arguments.
//   * `js`: `process.argv`, which is `[node, script.js, ...args]` -- the
//     interpreter and the script come BEFORE the program's own name.
//
// MEASURED: on `js`, `scan --source 'app.py=eval(x)'` failed with "a target
// directory and --source cannot be combined", because the argument the
// parser read as the target was the SCRIPT PATH.
//
// So the offset is a property of the BACKEND, and it is declared here rather
// than guessed at the call site. The native file `args_default.mbt` holds the
// other three backends.

///|
/// How many elements in front of the user's arguments are the program's own.
///
/// TWO on this backend: the interpreter and the script.
pub const ARGV_PROGRAM_ELEMENTS : Int32 = 2
