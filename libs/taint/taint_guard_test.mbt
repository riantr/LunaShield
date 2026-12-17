///|
/// A guard call in an `if` condition whose body leaves the function is not a
/// sanitizer the engine understands, so the flow it guards is UNRESOLVED
/// (`unmodelled-guard`), not confirmed -- and declaring the call as a
/// sanitizer in the manifest clears the flow.

///|
const GUARD_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"moonbit\",\"sources\":[],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"MB001\",\"capture\":\"arg\"}]},{\"language\":\"javascript\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"member_expression\",\"text_contains\":\"req.query\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"JS001\",\"capture\":\"arg\"}]}]}"

///|
const GUARD_TAINT_JSON_DECLARED = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"moonbit\",\"sources\":[],\"sanitizers\":[{\"name\":\"program_matches\",\"callee_contains\":\"program_matches\"}],\"sinks\":[{\"rule_id\":\"MB001\",\"capture\":\"arg\"}]},{\"language\":\"javascript\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"member_expression\",\"text_contains\":\"req.query\"}],\"sanitizers\":[{\"name\":\"ok\",\"callee_contains\":\"ok\"}],\"sinks\":[{\"rule_id\":\"JS001\",\"capture\":\"arg\"}]}]}"

///|
fn guard_parsed(
  language : String,
  text : String,
  path : String,
) -> @parser.ParsedFile {
  @parser.parse(@parser.spec_for_language(language).unwrap(), text, path)
}

///|
fn guard_offset(text : String, needle : String) -> Int32 {
  match text.find(needle) {
    Some(index) => index
    None => abort("the probe text must contain the needle")
  }
}

///|
fn guard_hit(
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
    cwe: [426],
    owasp: ["A03:2021"],
    message: "m",
    primary: { path: "a", line: 1, column: 1, byte_offset, },
    snippet: "run",
    captures: caps,
    taint: @core.NotApplicable,
  }
}

///|
fn guard_spec_json(text : String) -> @taint.TaintSpec {
  @taint.parse_spec(@json.parse(text)) catch {
    _ => abort("spec must parse")
  }
}

///|
test "guard: an unmodelled guard in a MoonBit if makes the flow unresolved" {
  let text = "fn f(program : String) {\n  if !program_matches(program) {\n    return\n  }\n  @process.run(program, args=[])\n}\n"
  let result = @taint.analyze_with_spec(
    guard_parsed("moonbit", text, "a.mbt"),
    guard_hit("MB001", "moonbit", guard_offset(text, "@process.run"), "program"),
    guard_spec_json(GUARD_TAINT_JSON),
  )
  assert_eq(result.verdict, @core.Unresolved)
  assert_eq(result.reason, @taint.REASON_UNMODELLED_GUARD)
  assert_true(result.detail.contains("unmodelled guard"))
  assert_true(result.detail.contains("program_matches"))
  assert_true(result.detail.contains("callee_contains"))
}

///|
test "guard: a guard declared as a sanitizer clears the flow" {
  let text = "fn f(program : String) {\n  if !program_matches(program) {\n    return\n  }\n  @process.run(program, args=[])\n}\n"
  let result = @taint.analyze_with_spec(
    guard_parsed("moonbit", text, "a.mbt"),
    guard_hit("MB001", "moonbit", guard_offset(text, "@process.run"), "program"),
    guard_spec_json(GUARD_TAINT_JSON_DECLARED),
  )
  assert_eq(result.verdict, @core.Sanitized)
  assert_eq(result.reason, @taint.REASON_SANITIZED)
  assert_true(result.sanitizer is Some(_))
}

///|
test "guard: an if whose body does not leave the function is not a guard" {
  let text = "fn f(program : String) {\n  if !program_matches(program) {\n    println(\"mismatch\")\n  }\n  @process.run(program, args=[])\n}\n"
  let result = @taint.analyze_with_spec(
    guard_parsed("moonbit", text, "a.mbt"),
    guard_hit("MB001", "moonbit", guard_offset(text, "@process.run"), "program"),
    guard_spec_json(GUARD_TAINT_JSON),
  )
  assert_eq(result.verdict, @core.Confirmed)
  assert_eq(result.reason, @taint.REASON_CONFIRMED)
}

///|
test "guard: a condition call that does not mention the sink value is not a guard" {
  let text = "fn f(program : String, flags : Int) {\n  if !ready(flags) {\n    return\n  }\n  @process.run(program, args=[])\n}\n"
  let result = @taint.analyze_with_spec(
    guard_parsed("moonbit", text, "a.mbt"),
    guard_hit("MB001", "moonbit", guard_offset(text, "@process.run"), "program"),
    guard_spec_json(GUARD_TAINT_JSON),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
test "guard: a guard call in a JavaScript if statement is found" {
  let text = "function f(req) {\n  const u = req.query.x;\n  if (!ok(u)) {\n    return;\n  }\n  eval(u);\n}\n"
  let result = @taint.analyze_with_spec(
    guard_parsed("javascript", text, "a.js"),
    guard_hit("JS001", "javascript", guard_offset(text, "eval(u)"), "u"),
    guard_spec_json(GUARD_TAINT_JSON),
  )
  assert_eq(result.verdict, @core.Unresolved)
  assert_eq(result.reason, @taint.REASON_UNMODELLED_GUARD)
}

///|
test "guard: a JavaScript guard declared with the same callee clears the flow" {
  let text = "function f(req) {\n  const u = req.query.x;\n  if (!ok(u)) {\n    return;\n  }\n  eval(u);\n}\n"
  let result = @taint.analyze_with_spec(
    guard_parsed("javascript", text, "a.js"),
    guard_hit("JS001", "javascript", guard_offset(text, "eval(u)"), "u"),
    guard_spec_json(GUARD_TAINT_JSON_DECLARED),
  )
  assert_eq(result.verdict, @core.Sanitized)
}
