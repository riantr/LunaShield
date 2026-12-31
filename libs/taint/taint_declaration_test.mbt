// The identifier sources are heuristics over NAMES (`cmd`, `user_path`,
// `userInput` ...). A declaration's own name is a name the program defines,
// not a value that enters it: `fn cmd_infer(matches : @argparse.Matches)`
// declares a function, it does not read attacker input.
//
// MEASURED on riantr/moonbit_causalnex (2026-12-15): the CLI file's functions
// are named `cmd_learn` / `cmd_infer` / `cmd_discretise` / `cmd_generate`,
// every one of them matched the MoonBit `var_cmd` source, and that anchored
// the whole file as "shows an untrusted source". The `@argparse.Matches`
// parameter was then read as an attacker's value, `option_or(matches,
// "graph", "")` carried it into `graph_path`, and
// `@fs.read_file_to_string(graph_path)` was CONFIRMED -- the one finding
// `--taint strict` kept in that tree, and a false positive: the path is the
// operator's own `--graph`.
//
// The filter is on the node the source rule matched: a function's name
// (`function_identifier` in MoonBit, `function_declarator` in C/C++, the
// `name` field in Python/JavaScript/Java) is not a source event.

///|
const DECL_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"moonbit\",\"sources\":[{\"name\":\"var_cmd\",\"node_kind\":\"lowercase_identifier\",\"text_contains\":\"cmd\"},{\"name\":\"var_user_path\",\"node_kind\":\"lowercase_identifier\",\"text_contains\":\"user_path\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"MB002\",\"capture\":\"arg\",\"trust\":\"untrusted\"}]}]}"

///|
fn decl_spec() -> @taint.TaintSpec {
  @taint.parse_spec(@json.parse(DECL_TAINT_JSON)) catch {
    _ => abort("spec must parse")
  }
}

///|
fn decl_hit(byte_offset : Int32, arg : String) -> @core.RawHit {
  let caps : Map[String, String] = Map([])
  caps.set("arg", arg)
  {
    rule_id: "MB002",
    language: "moonbit",
    severity: @core.High,
    cwe: [22],
    owasp: ["A01:2021"],
    message: "m",
    primary: { path: "a.mbt", line: 1, column: 1, byte_offset, },
    snippet: "@fs",
    captures: caps,
    taint: @core.NotApplicable,
  }
}

///|
fn decl_offset_of(text : String, needle : String) -> Int32 {
  match text.find(needle) {
    Some(index) => index
    None => abort("the probe text must contain the needle")
  }
}

///|
/// A function whose NAME matches an identifier source is not a source: the
/// file keeps no attacker input, so its parameters are the operator's and a
/// path sink refuses them.
test "decl: a function name matching an identifier source does not anchor the file" {
  let text = "fn cmd_infer(matches : @argparse.Matches) -> Int {\n  let graph_path = option_or(matches, \"graph\", \"\")\n  @fs.read_file_to_string(graph_path)\n}\n"
  let parsed = trust_parsed("moonbit", text, "a.mbt")
  let result = @taint.analyze_with_spec(
    parsed,
    decl_hit(decl_offset_of(text, "@fs"), "graph_path"),
    decl_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
}

///|
/// A CALL to a function whose name matches an identifier source is not a
/// source either: the callee is a function the program calls, not a value
/// that enters it.
///
/// MEASURED on riantr/moonbit_causalnex (2026-12-15): `dispatch` calls
/// `cmd_learn(selected.1)` / `cmd_infer(selected.1)`; the `cmd_learn` callee
/// matched the MoonBit `var_cmd` source, anchored the file, and the private
/// `emit(text, path)` parameter was promoted to untrusted -- confirming
/// `@fs.write_string_to_file(target, text)` at run.mbt:220. The same shape
/// with the helper named `learn` is refuted as operator-trust.
test "decl: a call to a cmd-named function does not anchor the file" {
  let text = "fn cmd_learn(n : Int) -> Int {\n  n\n}\n\nfn emit(path : String) -> Unit {\n  @fs.read_file_to_string(path)\n}\n\nfn dispatch(n : Int) -> Int {\n  cmd_learn(n)\n}\n"
  let parsed = trust_parsed("moonbit", text, "a.mbt")
  let result = @taint.analyze_with_spec(
    parsed,
    decl_hit(decl_offset_of(text, "@fs"), "path"),
    decl_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
  assert_eq(result.reason, @taint.REASON_OPERATOR_TRUST)
}

///|
/// Skipping the callee does not skip an ARGUMENT that is a real source: a
/// local binding named `cmd` passed to a `cmd_learn(cmd)` call still reaches
/// the sink and still confirms it.
test "decl: a callee named like a source does not hide an argument source" {
  let text = "fn cmd_learn(n : String) -> String {\n  n\n}\n\nfn main {\n  let cmd = \"x\"\n  @fs.read_file_to_string(cmd_learn(cmd))\n}\n"
  let parsed = trust_parsed("moonbit", text, "a.mbt")
  let result = @taint.analyze_with_spec(
    parsed,
    decl_hit(decl_offset_of(text, "@fs"), "cmd_learn(cmd)"),
    decl_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A getter whose callee name ENDS with the source needle still counts: the
/// `var_user_path` rule is for `get_user_path()` accessors, and the probe
/// corpus has C/Python getter cases that must stay confirmed.
test "decl: a getter callee ending with the source needle is still a source" {
  let text = "fn get_user_path() -> String {\n  \"x\"\n}\n\nfn main {\n  let p = get_user_path()\n  @fs.read_file_to_string(p)\n}\n"
  let parsed = trust_parsed("moonbit", text, "a.mbt")
  let result = @taint.analyze_with_spec(
    parsed,
    decl_hit(decl_offset_of(text, "@fs"), "p"),
    decl_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// The other half: a real value named `user_path` in the same shape still
/// anchors the file and still confirms the sink -- the filter skips the
/// declaration's name and nothing else.
test "decl: a parameter named user_path still confirms the sink" {
  let text = "fn cmd_infer(user_path : String) -> Int {\n  @fs.read_file_to_string(user_path)\n}\n"
  let parsed = trust_parsed("moonbit", text, "a.mbt")
  let result = @taint.analyze_with_spec(
    parsed,
    decl_hit(decl_offset_of(text, "@fs"), "user_path"),
    decl_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// The filter skips a DECLARATION'S NAME, not a value the program binds: a
/// local named `cmd` is still an identifier source and still confirms the
/// sink. A `let` binding's name is not a parent "name" field in the MoonBit
/// grammar, so `is_declaration_name` leaves it alone.
test "decl: a local binding named cmd still confirms the sink" {
  let text = "fn main {\n  let cmd = @env.args()\n  @fs.read_file(cmd)\n}\n"
  let parsed = trust_parsed("moonbit", text, "a.mbt")
  let result = @taint.analyze_with_spec(
    parsed,
    decl_hit(decl_offset_of(text, "@fs"), "cmd"),
    decl_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A `name` field is not a declaration by itself: Python's `keyword_argument`
/// carries one (`shell=True` -> field `name` is `shell`), and the `shell_flag`
/// identifier source must stay live. MEASURED 2026-12-09: with the `name`
/// field read on EVERY parent, `tests/fixtures/PY005/positive.py`
/// (`subprocess.run(cmd, shell=True)`) lost its source and `--taint strict`
/// pruned a declared positive (gate step 11).
const DECL_PY_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\",\"sources\":[{\"name\":\"shell_flag\",\"node_kind\":\"identifier\",\"text_contains\":\"shell\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"PY005\",\"capture\":\"arg\",\"trust\":\"untrusted\"}]}]}"

///|
test "decl: a keyword argument name (shell=True) is not a declaration" {
  let text = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
  let parsed = trust_parsed("python", text, "a.py")
  let spec = @taint.parse_spec(@json.parse(DECL_PY_TAINT_JSON)) catch {
    _ => abort("py spec must parse")
  }
  let caps : Map[String, String] = Map([])
  caps.set("arg", "shell=True")
  let hit : @core.RawHit = {
    rule_id: "PY005",
    language: "python",
    severity: @core.High,
    cwe: [78],
    owasp: ["A03:2021"],
    message: "m",
    primary: {
      path: "a.py",
      line: 2,
      column: 1,
      byte_offset: decl_offset_of(text, "subprocess.run"),
    },
    snippet: "subprocess.run",
    captures: caps,
    taint: @core.NotApplicable,
  }
  let result = @taint.analyze_with_spec(parsed, hit, spec)
  assert_eq(result.verdict, @core.Confirmed)
}
