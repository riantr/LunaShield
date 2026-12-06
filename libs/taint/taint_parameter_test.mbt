///|
/// The parameters of the enclosing function, and what they prove.
///
/// A value that ENTERS a function from outside is untrusted by definition:
/// the caller supplied it. The analysis is intra-function, so it cannot see
/// where a parameter came from, and a parameter whose NAME the source list
/// does not know was invisible to it -- which turned a real finding into a
/// false negative.
///
/// MEASURED: `def handle(user): command = user; eval(command)` reported
/// NOTHING under `--taint strict`, while the same code with the parameter
/// named `user_input` reported the finding. The difference between a true
/// positive and a false negative was the spelling of a parameter.

///|
const PARAM_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"attribute\",\"text_contains\":\"request.args\"}],\"sanitizers\":[{\"name\":\"html_escape\",\"callee_contains\":\"escape\"}],\"sinks\":[{\"rule_id\":\"PY001\",\"capture\":\"arg\"}]},{\"language\":\"moonbit\",\"sources\":[{\"name\":\"env_args\",\"node_kind\":\"apply_expression\",\"text_contains\":\"@env.args\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"MB001\",\"capture\":\"arg\"}]}]}"

///|
const PARAM_PY_SOURCE = "def handle(user):\n    command = user\n    eval(command)\n"

///|
fn param_parsed(
  language : String,
  text : String,
  path : String,
) -> @parser.ParsedFile {
  @parser.parse(@parser.spec_for_language(language).unwrap(), text, path)
}

///|
fn param_hit(
  rule_id : String,
  language : String,
  byte_offset : Int32,
  arg : String,
) -> @core.RawHit {
  let caps : Map[String, String] = Map([])
  caps.set("arg", arg)
  {
    rule_id,
    language,
    severity: @core.High,
    cwe: [95],
    owasp: ["A03:2021"],
    message: "m",
    primary: { path: "a", line: 1, column: 1, byte_offset, },
    snippet: "eval",
    captures: caps,
    taint: @core.NotApplicable,
  }
}

///|
fn param_spec() -> @taint.TaintSpec {
  @taint.parse_spec(@json.parse(PARAM_TAINT_JSON)) catch {
    _ => abort("spec must parse")
  }
}

///|
/// The parameter reaches the sink directly: `eval(user)`.
test "analyze: a parameter of the enclosing function is a source" {
  let text = "def handle(user):\n    eval(user)\n"
  // Byte 22 is where `eval` starts.
  let result = @taint.analyze_with_spec(
    param_parsed("python", text, "a.py"),
    param_hit("PY001", "python", 22, "user"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// The parameter reaches the sink through ONE assignment: `command = user`
/// makes `command` another name for the caller's value, and without that hop
/// the parameter never reaches a sink that names the copy.
test "analyze: a parameter reaches the sink through one assignment" {
  // Byte 41 is where `eval` starts.
  let result = @taint.analyze_with_spec(
    param_parsed("python", PARAM_PY_SOURCE, "a.py"),
    param_hit("PY001", "python", 41, "command"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A sanitizer between the parameter and the sink still wins: the value IS
/// attacker-controlled, and it was sanitized on the way.
test "analyze: a sanitizer between the parameter and the sink wins" {
  let text = "def handle(user):\n    eval(escape(user))\n"
  // Byte 22 is where `eval` starts.
  let result = @taint.analyze_with_spec(
    param_parsed("python", text, "a.py"),
    param_hit("PY001", "python", 22, "user"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Sanitized)
}

///|
/// A value the function BUILT is not a source: it is the program's own, and
/// the rule's premise -- an untrusted argument -- does not hold for it.
/// MEASURED on riantr/moonbit_AddressSanitizer: `internal/nativemem/stub.c`
/// builds the file name itself and passes it to `fopen`.
test "analyze: a value the function built is not a source" {
  let text = "def build():\n    command = \"ls\"\n    eval(command)\n"
  // Byte 36 is where `eval` starts.
  let result = @taint.analyze_with_spec(
    param_parsed("python", text, "a.py"),
    param_hit("PY001", "python", 36, "command"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
}

///|
/// A generic function has a list of TYPE parameters as well, and it comes
/// FIRST in the signature -- so a search for "the parameter list" finds it
/// and the value parameters are never seen.
/// MEASURED: `fn f[T](u : T) { let c = u; @process.run(c, args=[]) }` was
/// read as a value the function built, and the parameter never reached the
/// sink.
test "analyze: a generic function's value parameters are the ones that count" {
  let text = "fn f[T](u : T) {\n  let c = u\n  @process.run(c, args=[])\n}\n"
  // Byte 48 is where `@process` starts.
  let result = @taint.analyze_with_spec(
    param_parsed("moonbit", text, "a.mbt"),
    param_hit("MB001", "moonbit", 48, "c"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// The MoonBit grammar spells a local binding differently: a `let` inside a
/// function body is a `let_expression` whose name is a PATTERN, and the
/// top-level `let` is a `value_definition`. MEASURED: before the local
/// binding was recognised, `fn f(u : String) { let c = u; @process.run(c, ..) }`
/// was read as a value the function built, and the parameter never reached
/// the sink.
test "analyze: a MoonBit local binding carries the parameter to the sink" {
  let text = "fn f(u : String) {\n  let c = u\n  @process.run(c, args=[])\n}\n"
  // Byte 46 is where `@process` starts.
  let result = @taint.analyze_with_spec(
    param_parsed("moonbit", text, "a.mbt"),
    param_hit("MB001", "moonbit", 46, "c"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}
