///|
/// The published CLI coordinate: `riantr/LunaShield/apps/scan`.
///
/// A thin forwarder. The implementation is in `src/command`, which is a
/// library, because the module's ROOT package is the other entry point and
/// two main packages cannot import each other.
///
/// The executable is named `scan.exe`, and every script and cram test in
/// this repository refers to it by that name, so the name is part of the
/// contract.
///
/// THE ENTRY POINT IS SPLIT BY BACKEND, for the same reason as the root
/// package's: `wasm-gc` has no `run_async_main` in the core, so it gets the
/// synchronous entry point.

///|
#cfg(target="wasm-gc")
fn main {
  @command.run_sync(@command.cli_args())
}

///|
#cfg(any(target="native", target="wasm", target="js"))
async fn main {
  @command.run(@command.cli_args())
}
