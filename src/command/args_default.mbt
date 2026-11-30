// The command line, on the backends whose argv starts with the program.
//
// `native`, `wasm` and `wasm-gc` all hand the program the runtime's own
// argv, so the FIRST element is the program and the rest are the user's
// arguments. The JavaScript backend is the odd one out -- see `args_js.mbt`
// for the measurement and the reason.

///|
/// How many elements in front of the user's arguments are the program's own.
pub const ARGV_PROGRAM_ELEMENTS : Int32 = 1
