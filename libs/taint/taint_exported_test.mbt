///|
/// Exported-function parameters: a sink fed by the parameter of a function
/// other files can call is UNRESOLVED, not refuted.
///
/// MEASURED: a MoonBit `pub fn scan(root : String)` passing `root` to
/// `@fs.read_file` was read as the operator's value (the file had no
/// untrusted source anchor) and `--taint strict` pruned it. The caller lives
/// in another file and may pass attacker input; the intra-file analysis
/// cannot prove the flow safe, so it reports `unresolved` (confidence
/// `medium`, kept by strict) instead of `no-source` / `operator-trust`.

///|
const EXPORTED_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"moonbit\",\"sources\":[{\"name\":\"env_input\",\"node_kind\":\"apply_expression\",\"text_contains\":\"input(\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"MB002\",\"capture\":\"arg\",\"trust\":\"untrusted\"}]},{\"language\":\"javascript\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"member_expression\",\"text_contains\":\"req.query\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"JS002\",\"capture\":\"arg\",\"trust\":\"untrusted\"}]}]}"

///|
fn exported_parsed(
  language : String,
  text : String,
  path : String,
) -> @parser.ParsedFile {
  @parser.parse(@parser.spec_for_language(language).unwrap(), text, path)
}

///|
fn exported_offset(text : String, needle : String) -> Int32 {
  match text.find(needle) {
    Some(index) => index
    None => abort("the probe text must contain the needle")
  }
}

///|
fn exported_hit(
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
    cwe: [22],
    owasp: ["A01:2021"],
    message: "m",
    primary: { path: "a", line: 1, column: 1, byte_offset, },
    snippet: "read_file",
    captures: caps,
    taint: @core.NotApplicable,
  }
}

///|
fn exported_spec() -> @taint.TaintSpec {
  @taint.parse_spec(@json.parse(EXPORTED_TAINT_JSON)) catch {
    _ => abort("spec must parse")
  }
}

///|
fn exported_spec_with(trust : String) -> @taint.TaintSpec {
  let base = exported_spec()
  let languages = base.languages.map(fn(l) {
    if l.language == "moonbit" {
      { ..l, exported_param_trust: Some(trust), }
    } else {
      l
    }
  })
  { ..base, languages, }
}

///|
test "exported: a MoonBit pub fn parameter at an untrusted sink is unresolved" {
  let text = "pub fn scan(root : String) {\n  @fs.read_file(root)\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("moonbit", text, "a.mbt"),
    exported_hit(
      "MB002",
      "moonbit",
      exported_offset(text, "@fs.read_file"),
      "root",
    ),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.Unresolved)
  assert_eq(result.reason, @taint.REASON_UNRESOLVED)
  assert_eq(result.trust, @taint.TRUST_UNKNOWN)
  assert_true(result.detail.contains("exported function parameter"))
}

///|
test "exported: a MoonBit pub(all) fn parameter is unresolved too" {
  let text = "pub(all) fn scan(root : String) {\n  @fs.read_file(root)\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("moonbit", text, "a.mbt"),
    exported_hit(
      "MB002",
      "moonbit",
      exported_offset(text, "@fs.read_file"),
      "root",
    ),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.Unresolved)
}

///|
test "exported: a private MoonBit fn keeps the operator-trust policy" {
  let text = "fn scan(root : String) {\n  @fs.read_file(root)\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("moonbit", text, "a.mbt"),
    exported_hit(
      "MB002",
      "moonbit",
      exported_offset(text, "@fs.read_file"),
      "root",
    ),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
  assert_eq(result.reason, @taint.REASON_OPERATOR_TRUST)
}

///|
test "exported: an anchored file still confirms the pub fn parameter" {
  let text = "pub fn scan(root : String) {\n  let q = input(\"x\")\n  @fs.read_file(root)\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("moonbit", text, "a.mbt"),
    exported_hit(
      "MB002",
      "moonbit",
      exported_offset(text, "@fs.read_file"),
      "root",
    ),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
test "exported: a JavaScript export statement makes the parameter unresolved" {
  let text = "export function f(user) {\n  open(user);\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("javascript", text, "a.js"),
    exported_hit("JS002", "javascript", exported_offset(text, "open"), "user"),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.Unresolved)
  assert_eq(result.reason, @taint.REASON_UNRESOLVED)
}

///|
test "exported: a non-exported JavaScript function keeps operator trust" {
  let text = "function f(user) {\n  open(user);\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("javascript", text, "a.js"),
    exported_hit("JS002", "javascript", exported_offset(text, "open"), "user"),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
  assert_eq(result.reason, @taint.REASON_OPERATOR_TRUST)
}

///|
test "exported: an exported const arrow function is unresolved too" {
  let text = "export const f = (user) => {\n  open(user);\n};\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("javascript", text, "a.js"),
    exported_hit("JS002", "javascript", exported_offset(text, "open"), "user"),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.Unresolved)
}

///|
test "exported: a nested helper inside an exported function stays private" {
  let text = "export function f(user) {\n  function helper(x) { open(x); }\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("javascript", text, "a.js"),
    exported_hit("JS002", "javascript", exported_offset(text, "open"), "x"),
    exported_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
  assert_eq(result.reason, @taint.REASON_OPERATOR_TRUST)
}

///|
test "exported: a manifest may declare the exported API operator-trusted" {
  let text = "pub fn scan(root : String) {\n  @fs.read_file(root)\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("moonbit", text, "a.mbt"),
    exported_hit(
      "MB002",
      "moonbit",
      exported_offset(text, "@fs.read_file"),
      "root",
    ),
    exported_spec_with("operator"),
  )
  assert_eq(result.verdict, @core.NoSource)
  assert_eq(result.reason, @taint.REASON_OPERATOR_TRUST)
  assert_eq(result.trust, @taint.TRUST_OPERATOR)
}

///|
test "exported: a manifest may declare the exported API untrusted" {
  let text = "pub fn scan(root : String) {\n  @fs.read_file(root)\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("moonbit", text, "a.mbt"),
    exported_hit(
      "MB002",
      "moonbit",
      exported_offset(text, "@fs.read_file"),
      "root",
    ),
    exported_spec_with("untrusted"),
  )
  assert_eq(result.verdict, @core.Confirmed)
  assert_eq(result.trust, @taint.TRUST_UNTRUSTED)
}

///|
test "exported: an explicit unknown keeps the unresolved default" {
  let text = "pub fn scan(root : String) {\n  @fs.read_file(root)\n}\n"
  let result = @taint.analyze_with_spec(
    exported_parsed("moonbit", text, "a.mbt"),
    exported_hit(
      "MB002",
      "moonbit",
      exported_offset(text, "@fs.read_file"),
      "root",
    ),
    exported_spec_with("unknown"),
  )
  assert_eq(result.verdict, @core.Unresolved)
  assert_eq(result.reason, @taint.REASON_UNRESOLVED)
}
