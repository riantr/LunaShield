///|
/// The trust classes, and the three decisions they make.
///
/// MEASURED on the 70-tree Workbuddy corpus: the path-traversal rule fired
/// 41 times there and every one of the 41 was a false positive -- a path
/// the person who ran the program had named themselves, on their own
/// command line. The analysis had no way to say so, because it read "a value
/// that entered a function" as an attacker's value by definition.
///
/// The repair has three parts, and this file holds one test for each:
///   * a SOURCE says who controls it: `untrusted` or `operator`;
///   * a SINK says what a source has to be for it to be confirmed: `any` or
///     `untrusted`;
///   * a PARAMETER's trust is the FILE's trust anchor -- the file either
///     shows an attacker input of its own or it does not.

///|
/// A manifest with both trust vocabularies in it: `request.args` is an
/// attacker's, `sys.argv` is the operator's, `PY001` takes any source and
/// `PY002` refuses the operator's.
const TRUST_TAINT_JSON = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\",\"sources\":[{\"name\":\"http_query\",\"node_kind\":\"attribute\",\"text_contains\":\"request.args\"},{\"name\":\"argv\",\"node_kind\":\"attribute\",\"text_contains\":\"sys.argv\",\"trust\":\"operator\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"PY001\",\"capture\":\"arg\"},{\"rule_id\":\"PY002\",\"capture\":\"arg\",\"trust\":\"untrusted\"}]}]}"

///|
fn trust_parsed(
  language : String,
  text : String,
  path : String,
) -> @parser.ParsedFile {
  @parser.parse(@parser.spec_for_language(language).unwrap(), text, path)
}

///|
fn trust_hit(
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
    snippet: "open",
    captures: caps,
    taint: @core.NotApplicable,
  }
}

///|
fn trust_spec() -> @taint.TaintSpec {
  @taint.parse_spec(@json.parse(TRUST_TAINT_JSON)) catch {
    _ => abort("spec must parse")
  }
}

///|
/// A file that shows no attacker input of its own cannot be given one: what
/// enters its functions is the operator's, and a path sink refuses the
/// operator's value.
///
/// MEASURED: this is the shape that produced the 41 false positives -- a
/// value the operator named on their own command line, read as an
/// attacker's path.
test "trust: a parameter in a file with no untrusted source is the operator's" {
  let text = "def handle(user):\n    open(user)\n"
  let result = @taint.analyze_with_spec(
    trust_parsed("python", text, "a.py"),
    trust_hit("PY002", "python", offset_of(text, "open"), "user"),
    trust_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
}

///|
/// The other half of the anchor: a file that DOES show an attacker input of
/// its own has a way for an attacker's value to arrive, so the parameter it
/// passes on is the attacker's.
test "trust: a parameter in a file with an untrusted source is the attacker's" {
  let text = "def handle(user):\n    q = request.args\n    open(user)\n"
  let result = @taint.analyze_with_spec(
    trust_parsed("python", text, "a.py"),
    trust_hit("PY002", "python", offset_of(text, "open"), "user"),
    trust_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// The operator's own command line is not an attacker's path.
test "trust: the operator's argv does not confirm a path sink" {
  let text = "def handle():\n    open(sys.argv[1])\n"
  let result = @taint.analyze_with_spec(
    trust_parsed("python", text, "a.py"),
    trust_hit("PY002", "python", offset_of(text, "open"), "sys.argv[1]"),
    trust_spec(),
  )
  assert_eq(result.verdict, @core.NoSource)
  assert_true(result.detail.contains("only the operator's value"))
}

///|
/// The other half of that, and the reason the trust classes are a PAIR: a
/// value that is EXECUTED is executed whoever wrote it, so a code sink takes
/// the operator's word for it.
///
/// MEASURED: the peer's own labelled corpus requires this -- `eval(process.argv[1])`
/// is one of its four VULNERABLE files, and a rule that refused the
/// operator's value there would lose a true positive.
test "trust: the operator's argv still confirms a code sink" {
  let text = "def handle():\n    eval(sys.argv[1])\n"
  let result = @taint.analyze_with_spec(
    trust_parsed("python", text, "a.py"),
    trust_hit("PY001", "python", offset_of(text, "eval"), "sys.argv[1]"),
    trust_spec(),
  )
  assert_eq(result.verdict, @core.Confirmed)
}

///|
/// A trust class the analysis does not know is an ERROR, not a default: a
/// typo in the word would silently mean the looser thing, which is the same
/// silent-disable the manifest validator exists to prevent.
test "validate_spec: an unknown source trust is an error" {
  let text = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\"," +
    "\"sources\":[{\"name\":\"argv\",\"node_kind\":\"attribute\"," +
    "\"text_contains\":\"sys.argv\",\"trust\":\"Operator\"}]," +
    "\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"PY001\",\"capture\":\"arg\"}]}]}"
  let spec = @taint.parse_spec(@json.parse(text)) catch {
    _ => abort("spec must parse")
  }
  let message = try {
    @taint.validate_spec(spec, ["PY001"])
    ""
  } catch {
    @taint.TaintSpecError(message~) => message
  }
  assert_true(message.contains("unknown trust 'Operator'"))
}

///|
/// The same for a sink: an unknown word there would read as `any`, the
/// looser of the two.
test "validate_spec: an unknown sink trust is an error" {
  let text = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\"," +
    "\"sources\":[],\"sanitizers\":[]," +
    "\"sinks\":[{\"rule_id\":\"PY001\",\"capture\":\"arg\"," +
    "\"trust\":\"untrustd\"}]}]}"
  let spec = @taint.parse_spec(@json.parse(text)) catch {
    _ => abort("spec must parse")
  }
  let message = try {
    @taint.validate_spec(spec, ["PY001"])
    ""
  } catch {
    @taint.TaintSpecError(message~) => message
  }
  assert_true(message.contains("unknown trust 'untrustd'"))
}

///|
/// The two words that DO exist are accepted, in both vocabularies.
test "validate_spec: the known trust words are accepted" {
  let text = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"python\"," +
    "\"sources\":[{\"name\":\"argv\",\"node_kind\":\"attribute\"," +
    "\"text_contains\":\"sys.argv\",\"trust\":\"operator\"}]," +
    "\"sanitizers\":[]," +
    "\"sinks\":[{\"rule_id\":\"PY001\",\"capture\":\"arg\",\"trust\":\"untrusted\"}," +
    "{\"rule_id\":\"PY002\",\"capture\":\"arg\",\"trust\":\"any\"}]}]}"
  let spec = @taint.parse_spec(@json.parse(text)) catch {
    _ => abort("spec must parse")
  }
  @taint.validate_spec(spec, ["PY001", "PY002"])
  assert_true(true)
}
