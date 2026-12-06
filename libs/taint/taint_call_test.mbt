///|
/// What a CALL does to the taint, in both directions.
///
/// A call is two things to the analysis: it can CARRY a tainted value into
/// one of its arguments, and it can NEUTRALIZE one with a sanitizer. Both
/// sides are decided by the node kinds, and a grammar that spells its calls
/// differently decides them differently.
///
/// MEASURED: MoonBit spells a call `apply_expression`, and no kind of that
/// name holds "call", so a MoonBit sanitizer was never collected and the
/// finding was reported as CONFIRMED on a value the program had escaped.
///
/// MEASURED: a LABELLED argument (`args=[..]`, `key=value`) names its
/// parameter, so a value inside it does not land in a sibling argument --
/// but the analysis carried it there anyway, and marked the COMMAND the
/// program had built itself as carrying the caller's value.

///|
const CALL_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"attribute\",\"text_contains\":\"request.args\"}],\"sanitizers\":[{\"name\":\"html_escape\",\"callee_contains\":\"escape\"}],\"sinks\":[{\"rule_id\":\"PY001\",\"capture\":\"arg\"}]},{\"language\":\"c\",\"sources\":[{\"name\":\"var_user_path\",\"node_kind\":\"identifier\",\"text_contains\":\"user_path\"}],\"sanitizers\":[{\"name\":\"shell_escape\",\"callee_contains\":\"escape_shell\"}],\"sinks\":[{\"rule_id\":\"C006\",\"capture\":\"arg\"}]},{\"language\":\"moonbit\",\"sources\":[{\"name\":\"env_args\",\"node_kind\":\"apply_expression\",\"text_contains\":\"@env.args\"}],\"sanitizers\":[{\"name\":\"shell_escape\",\"callee_contains\":\"escape_shell\"}],\"sinks\":[{\"rule_id\":\"MB001\",\"capture\":\"arg\"}]}]}"

///|
fn call_parsed(
  language : String,
  text : String,
  path : String,
) -> @parser.ParsedFile {
  @parser.parse(@parser.spec_for_language(language).unwrap(), text, path)
}

///|
fn call_hit(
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
fn call_spec() -> @taint.TaintSpec {
  @taint.parse_spec(@json.parse(CALL_TAINT_JSON)) catch {
    _ => abort("spec must parse")
  }
}

///|
/// The byte offset of the first occurrence of `needle` in `text`.
fn call_offset_of(text : String, needle : String) -> Int32 {
  match text.find(needle) {
    Some(index) => index
    None => abort("the probe text must contain the needle")
  }
}

///|
/// A LABELLED argument names its parameter, so the value inside it does not
/// land in a sibling argument, and the sibling is not a write target.
///
/// MEASURED: `eval(cmd, globals=user)` marked the built `cmd` as carrying
/// the caller's `user`, and the finding on `cmd` was confirmed because of
/// it. `cmd` was built by the program; the user's value rode along in the
/// keyword argument.
test "analyze: a labelled argument does not carry into a positional sibling" {
  let text = "def f(user):\n    cmd = build()\n    eval(cmd, globals=user)\n"
  let result = @taint.analyze_with_spec(
    call_parsed("python", text, "a.py"),
    call_hit("PY001", "python", call_offset_of(text, "eval"), "cmd"),
    call_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
}

///|
/// The other half: a POSITIONAL argument is a write target, and the value
/// the call writes into it reaches the sink.
///
/// MEASURED: `internal/nativemem/stub.c` in
/// riantr/moonbit_AddressSanitizer fills a buffer with `memcpy(name, path,
/// len)` where `path` is the caller's, and opens `fopen(name, "ab")`. The
/// path is the caller's, and without this hop the finding was pruned as if
/// the program had built the name itself.
test "analyze: a positional argument carries into the name the call writes" {
  let text = "void f(char *path) {\n  char name[64];\n  memcpy(name, path, strlen(path));\n  fopen(name, \"r\");\n}\n"
  let result = @taint.analyze_with_spec(
    call_parsed("c", text, "a.c"),
    call_hit("C006", "c", call_offset_of(text, "fopen"), "name"),
    call_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// MoonBit spells a call `apply_expression`, and the analysis has to see it
/// as one: otherwise the sanitizer that was applied to the value is never
/// collected, and the finding is reported on a value the program escaped.
///
/// MEASURED: `fn f(user : String) { let c = escape_shell(user); @process.run(c, args=[]) }`
/// was reported as CONFIRMED, because MoonBit's `escape_shell` call is not a
/// "call" by name.
test "analyze: a MoonBit sanitizer is visible to the analysis" {
  let text = "fn f(user : String) {\n  let c = escape_shell(user)\n  @process.run(c, args=[])\n}\n"
  let result = @taint.analyze_with_spec(
    call_parsed("moonbit", text, "a.mbt"),
    call_hit("MB001", "moonbit", call_offset_of(text, "@process"), "c"),
    call_spec(),
  )
  assert_eq(result.verdict, @core.Sanitized)
}

///|
/// The other half of that: a sanitizer on a copy does not clear the raw
/// value that reaches the sink.
test "analyze: a MoonBit sanitizer on a copy does not clear the raw value" {
  let text = "fn f(user : String) {\n  let c = escape_shell(user)\n  @process.run(user, args=[])\n}\n"
  let result = @taint.analyze_with_spec(
    call_parsed("moonbit", text, "a.mbt"),
    call_hit("MB001", "moonbit", call_offset_of(text, "@process"), "user"),
    call_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A MoonBit call carries its argument like any other: the value the caller
/// passes in is the caller's, and the name the call writes it into is the
/// name that reaches the sink.
test "analyze: a MoonBit call carries its argument to the sink" {
  let text = "fn f(user : String) {\n  @process.run(user, args=[])\n}\n"
  let result = @taint.analyze_with_spec(
    call_parsed("moonbit", text, "a.mbt"),
    call_hit("MB001", "moonbit", call_offset_of(text, "@process"), "user"),
    call_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}
