// Resident scan daemon. Keeps tree-sitter grammar tables and compiled Queries
// alive across requests, removing the per-process cold start documented in
// P3_性能与覆盖率.md §6 (~233 ms per grammar, paid once per process).
//
// Wire format: one compact JSON request per line on stdin/stdout or TCP.
// The default is TCP on 127.0.0.1:49311; `--stdio` selects line mode for
// supervised environments that own the process pipe.

///|
fn usage() -> String {
  "usage: scan-daemon [options]\n" +
  "  --listen <addr>   TCP address to bind (default: 127.0.0.1:49311)\n" +
  "  --stdio           read requests from stdin, write responses to stdout\n" +
  "  --help            show this message\n" +
  "A request is one JSON object per line; a `{\"command\":\"shutdown\"}` line\n" +
  "stops the daemon. See P4_Daemon.md for the full protocol."
}

///|
fn arg_or_fail(args : Array[String], i : Int32) -> String {
  if i + 1 >= args.length() {
    println("error: option \{args[i]} needs a value")
    @env.exit(2)
  }
  args[i + 1]
}

///|
async fn main {
  let args = @env.args()
  let mut addr = @daemon.DEFAULT_ADDR
  let mut stdio = false
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    if arg == "--help" || arg == "-h" {
      println(usage())
      @env.exit(0)
    } else if arg == "--listen" {
      addr = arg_or_fail(args, i)
      i += 2
    } else if arg == "--stdio" {
      stdio = true
      i += 1
    } else {
      println("error: unknown option '\{arg}'")
      @env.exit(2)
    }
  }
  if stdio {
    println("error: --stdio is not available in this build; use --listen")
    @env.exit(2)
  }
  println("LunaShield daemon listening on \{addr}")
  serve(addr)
}
