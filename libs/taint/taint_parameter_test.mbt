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
const PARAM_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"attribute\",\"text_contains\":\"request.args\"}],\"sanitizers\":[{\"name\":\"html_escape\",\"callee_contains\":\"escape\"}],\"sinks\":[{\"rule_id\":\"PY001\",\"capture\":\"arg\"}]},{\"language\":\"javascript\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"member_expression\",\"text_contains\":\"req.query\"}],\"sanitizers\":[{\"name\":\"escape_html\",\"callee_contains\":\"escapeHtml\"}],\"sinks\":[{\"rule_id\":\"JS001\",\"capture\":\"arg\"}]},{\"language\":\"c\",\"sources\":[{\"name\":\"var_user_path\",\"node_kind\":\"identifier\",\"text_contains\":\"user_path\"}],\"sanitizers\":[{\"name\":\"shell_escape\",\"callee_contains\":\"escape_shell\"}],\"sinks\":[{\"rule_id\":\"C006\",\"capture\":\"arg\"}]},{\"language\":\"moonbit\",\"sources\":[{\"name\":\"env_args\",\"node_kind\":\"apply_expression\",\"text_contains\":\"@env.args\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"MB001\",\"capture\":\"arg\"}]}]}"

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
/// The byte offset of the first occurrence of `needle` in `text`.
///
/// A hard-coded offset is a number that goes stale the moment the probe
/// text is edited, and a stale offset silently tests a DIFFERENT part of
/// the file -- which is how a test passes for the wrong reason.
fn offset_of(text : String, needle : String) -> Int32 {
  match text.find(needle) {
    Some(index) => index
    None => abort("the probe text must contain the needle")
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

///|
/// A C DECLARATION is a binding too, and the C grammar spells it with a
/// declarator: the name is inside a `pointer_declarator`, and the text of
/// the declarator is `*name`. MEASURED: with the assignment kinds only,
/// `char *copy = path` was not a binding at all, and the copy of the
/// caller's value never reached the sink.
test "analyze: a C declaration carries the parameter to the sink" {
  let text = "void handle(char *path) {\n  char *copy = path;\n  fopen(copy, \"r\");\n}\n"
  let result = @taint.analyze_with_spec(
    param_parsed("c", text, "a.c"),
    param_hit("C006", "c", offset_of(text, "fopen"), "copy"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// The other half of the same hop: a declaration of a value the PROGRAM
/// built is not the caller's value, and it must not be carried by the
/// parameter. MEASURED: while the type names of the signature were part of
/// the parameter's names, every local declared with that type was carried
/// too, and the analysis confirmed findings it had no business confirming.
test "analyze: a C declaration of the program's own value is not a source" {
  let text = "void handle(char *path) {\n  char *copy = \"/etc/hosts\";\n  fopen(copy, \"r\");\n}\n"
  let result = @taint.analyze_with_spec(
    param_parsed("c", text, "a.c"),
    param_hit("C006", "c", offset_of(text, "fopen"), "copy"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
}

///|
/// The JavaScript grammar spells the same hop `variable_declarator`, and
/// the name is in the `name` field while the value is in the `value` field.
test "analyze: a JavaScript const carries the parameter to the sink" {
  let text = "function f(user) {\n  const c = user;\n  eval(c);\n}\n"
  let result = @taint.analyze_with_spec(
    param_parsed("javascript", text, "a.js"),
    param_hit("JS001", "javascript", offset_of(text, "eval"), "c"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A copy can be more than ONE hop away, and one pass over the tree
/// cannot see a second copy that comes later in the source.
/// MEASURED: `a = user; b = a; eval(b)` was read as a value the function
/// built, and the parameter never reached the sink.
test "analyze: a copy two hops from the parameter still carries it" {
  let text = "def handle(user):\n    a = user\n    b = a\n    eval(b)\n"
  let result = @taint.analyze_with_spec(
    param_parsed("python", text, "a.py"),
    param_hit("PY001", "python", offset_of(text, "eval"), "b"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A sanitizer neutralizes the value it is applied to, and nothing else.
/// MEASURED: `safe = escape(user); eval(user)` was pruned as sanitized,
/// because the sanitizer sat between the source and the sink and mentioned
/// the same name -- but the value that reached `eval` was the caller's, raw.
test "analyze: a sanitizer on a copy does not clear the raw value" {
  let text = "def handle(user):\n    safe = escape(user)\n    eval(user)\n"
  let result = @taint.analyze_with_spec(
    param_parsed("python", text, "a.py"),
    param_hit("PY001", "python", offset_of(text, "eval"), "user"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// The other half of that: the sanitizer's OWN result is sanitized, and
/// the finding is still pruned.
test "analyze: the sanitizer's own result is still sanitized" {
  let text = "def handle(user):\n    safe = escape(user)\n    eval(safe)\n"
  let result = @taint.analyze_with_spec(
    param_parsed("python", text, "a.py"),
    param_hit("PY001", "python", offset_of(text, "eval"), "safe"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Sanitized)
}

///|
/// A copy that happens one byte at a time is a copy.
/// MEASURED on riantr/moonbit_KernelHWAddressSanitizer:
/// `internal/nativemem/stub.c` copies the caller's path into a buffer with
/// `name[n] = (char)path[n]` and then opens `name`; the indexed assignment
/// named no plain variable, so the copy was invisible and the finding was
/// pruned as if the program had built the name itself.
test "analyze: an indexed copy carries the parameter to the sink" {
  let text = "void handle(const uint8_t *path) {\n  char name[4097];\n  size_t n = 0;\n  while (n < 4096 && path[n] != 0) {\n    name[n] = (char)path[n];\n    n++;\n  }\n  name[n] = '\\0';\n  fopen(name, \"ab\");\n}\n"
  let result = @taint.analyze_with_spec(
    param_parsed("c", text, "a.c"),
    param_hit("C006", "c", offset_of(text, "fopen"), "name"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A TYPE in the signature is not a value the caller supplied, and a local
/// declared with that type is not the caller's value either.
/// MEASURED: while the type names were part of the parameter's names, the
/// cast `(char *)` in a declaration made the local an alias of the
/// parameter, and the analysis confirmed findings it had no business
/// confirming. The code here is ordinary C: the buffer is a fresh heap
/// allocation, not the caller's path.
test "analyze: a type in the signature does not taint a local" {
  let text = "void handle(char *path) {\n  char *copy = (char *)malloc(10);\n  fopen(copy, \"r\");\n}\n"
  let result = @taint.analyze_with_spec(
    param_parsed("c", text, "a.c"),
    param_hit("C006", "c", offset_of(text, "fopen"), "copy"),
    param_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
}
