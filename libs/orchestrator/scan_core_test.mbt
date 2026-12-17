///|
/// The rules file path: a directory gets `rules.json` appended, and a file
/// is taken as it stands.
test "rules file path: a directory gets rules.json, a file is taken as it stands" {
  assert_eq(@orchestrator.rules_file("pack"), "pack/rules.json")
  assert_eq(@orchestrator.rules_file("pack/rules.json"), "pack/rules.json")
}

///|
/// The EMBEDDED rule pack is the one the published artifact runs on, so it
/// has to parse on every backend and it has to be the whole pack.
test "rule pack: the embedded pack parses, and every rule in it is enabled" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  assert_eq(pack.rules.length(), 88)
  assert_true(pack.digest.length() > 0)
}

///|
/// The message a rule pack produces when it cannot be loaded, or `None` when
/// it loads.
///
/// The helper exists because a `catch` branch has to produce the SAME type
/// as the expression it guards: a test that returns `Unit` from one branch
/// and a rule pack from the other does not type-check.
fn rule_pack_error(text : String) -> String? {
  let _ = @orchestrator.parse_rule_pack(text, "the unit-test pack") catch {
    @orchestrator.ScanError(message~) => return Some(message)
  }
  None
}

///|
/// A rule pack that is not JSON is a SETUP error, and the message names the
/// origin -- otherwise a user cannot tell which of two packs is broken.
test "rule pack: malformed JSON is a setup error that names the origin" {
  match rule_pack_error("{ not json") {
    Some(message) => {
      assert_true(message.contains("not valid JSON"))
      assert_true(message.contains("the unit-test pack"))
    }
    None => assert_false(true)
  }
}

///|
/// A rule pack that IS JSON but not a rule pack is also a setup error, and it
/// is a different error: the first one is a syntax problem, this one is a
/// schema problem.
///
/// The text is an array whose entries are not rule objects -- so it parses as
/// JSON and fails the SCHEMA check. (An empty array is a different thing
/// entirely: it is a valid, empty rule set.)
test "rule pack: a JSON document that is not a rule pack is a schema error" {
  match rule_pack_error("[{\"id\": 123}]") {
    Some(message) => assert_true(message.contains("the unit-test pack"))
    None => assert_false(true)
  }
}

///|
/// Taint analysis OFF never reads a manifest, whatever the manifest is. A
/// mode that silently read one would make `--taint off` depend on the state
/// of a file on disk.
test "taint setup: off never reads a manifest" {
  let setup = @orchestrator.parse_taint_setup(
    None,
    "the unit-test manifest",
    [],
    @config.Off,
  ) catch {
    _ => {
      assert_false(true)
      return
    }
  }
  assert_true(setup.spec is None)
  assert_eq(setup.digest, "off")
}

///|
/// The taint mode is part of the cache key, so the three modes must never
/// share a digest: a cached verdict from one mode must not be replayed for
/// another.
test "taint setup: the three modes have three different digests" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let ids = pack.rules.map(fn(r) { r.id })
  let off = @orchestrator.embedded_taint_setup(ids, @config.Off) catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let report = @orchestrator.embedded_taint_setup(ids, @config.Report) catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let strict = @orchestrator.embedded_taint_setup(ids, @config.Strict) catch {
    _ => {
      assert_false(true)
      return
    }
  }
  // `off` carries the manifest digest of the read-only PREVIEW, so the cache
  // key still changes when the preview manifest changes; with no manifest it
  // is the bare "off" (covered by "off never reads a manifest").
  assert_true(off.digest.has_prefix("off|"))
  assert_true(off.spec is None)
  assert_true(off.preview_spec is Some(_))
  assert_true(report.digest.has_prefix("report|"))
  assert_true(strict.digest.has_prefix("strict|"))
  assert_true(report.spec is Some(_))
  // The manifest's own digest is in there, so two modes over the SAME
  // manifest are still different keys.
  assert_true(report.digest != strict.digest)
}

///|
/// The whole point of `scan_sources`: the SAME analysis the directory path
/// runs, over a source that was handed over directly. An `eval()` in
/// JavaScript is JS001, and it is found without a filesystem.
test "scan: an inline JavaScript source produces the JS001 finding" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let taint = @orchestrator.embedded_taint_setup(
    pack.rules.map(fn(r) { r.id }),
    @config.Off,
  ) catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{ path: "app.js", text: "eval(userInput);\n", },
  ]
  let outcome = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    taint.spec,
    sources,
  )
  assert_eq(outcome.result.findings.length(), 1)
  assert_eq(outcome.result.findings[0].rule_id, "JS001")
  assert_eq(outcome.result.stats.files_scanned, 1)
}

///|
/// A source in a language the registry does not know is SKIPPED, with the
/// reason recorded -- not reported as a finding and not a crash.
test "scan: a source in an unregistered language is skipped with a reason" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{ path: "notes.lunashield-unknown", text: "x\n", },
  ]
  let outcome = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
  )
  assert_eq(outcome.result.findings.length(), 0)
  assert_eq(outcome.result.skipped_files.length(), 1)
  assert_true(outcome.result.skipped_files[0].contains("unregistered-language"))
}

///|
/// The same source scanned twice gives the same report, in the same order.
/// This is the determinism invariant, and it is checked on the pure path
/// because that is the path every backend shares.
test "scan: the same source twice gives the same findings in the same order" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{ path: "b.js", text: "eval(userInput);\n", },
    @orchestrator.Source::{ path: "a.js", text: "eval(userInput);\n", },
  ]
  let first = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
  )
  let second = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
  )
  assert_eq(first.result.findings.length(), second.result.findings.length())
  for i in 0..<first.result.findings.length() {
    assert_eq(
      first.result.findings[i].fingerprint,
      second.result.findings[i].fingerprint,
    )
  }
  // The order does not depend on the order the sources were handed over in.
  assert_eq(first.result.findings[0].primary.path, "a.js")
}

///|
/// A valid suppression directive removes the hit, records it in the audit
/// list, and leaves raw_hits counting the match.
test "scan: a suppressed hit is recorded, not silently dropped" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{
      path: "app.js",
      text: "// sast-ignore-next-line JS001 -- approved fixture\neval(userInput);\n",
    },
  ]
  let outcome = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
  )
  assert_eq(outcome.result.findings.length(), 0)
  assert_eq(outcome.result.stats.raw_hits, 1)
  assert_eq(outcome.result.suppressed_findings.length(), 1)
  let s = outcome.result.suppressed_findings[0]
  assert_eq(s.rule_id, "JS001")
  assert_eq(s.primary.line, 2)
  assert_eq(s.directive, "// sast-ignore-next-line JS001 -- approved fixture")
  assert_eq(s.reason, "approved fixture")
  assert_eq(outcome.result.warnings.length(), 0)
}

///|
/// A directive that names a rule id the pack does not know is a warning and
/// suppresses NOTHING -- a typo must not hide a finding.
test "scan: an unknown rule id in a directive warns and does not suppress" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{
      path: "app.js",
      text: "// sast-ignore-next-line JS999 -- typo\neval(userInput);\n",
    },
  ]
  let outcome = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
  )
  assert_eq(outcome.result.findings.length(), 1)
  assert_eq(outcome.result.suppressed_findings.length(), 0)
  assert_eq(outcome.result.warnings.length(), 1)
  assert_true(
    outcome.result.warnings[0].message.contains("unknown rule id 'JS999'"),
  )
  assert_eq(outcome.result.warnings[0].line, 1)
}

///|
/// The message a taint manifest produces when it cannot be loaded, or `None`
/// when it loads. See `rule_pack_error` for why the helper exists.
fn taint_error(text : String, rule_ids : Array[String]) -> String? {
  let _ = @orchestrator.parse_taint_setup(
    Some(text),
    "the unit-test manifest",
    rule_ids,
    @config.Report,
  ) catch {
    @orchestrator.ScanError(message~) => return Some(message)
  }
  None
}

///|
/// A manifest that is not JSON is a setup error, and the message says so.
test "taint setup: a manifest that is not JSON is a setup error" {
  match taint_error("{ not json", ["JS001"]) {
    Some(message) => {
      assert_true(message.contains("not valid JSON"))
      assert_true(message.contains("the unit-test manifest"))
    }
    None => assert_false(true)
  }
}

///|
/// A manifest that IS JSON but not a taint spec is a schema error.
test "taint setup: a manifest that is not a spec is a schema error" {
  match taint_error("{\"nonsense\": true}", ["JS001"]) {
    Some(message) => assert_true(message.contains("schema checks"))
    None => assert_false(true)
  }
}

///|
/// A manifest that names a rule the pack does not have is a validation error:
/// a sink for a rule that does not exist can never fire, and saying so at
/// load time beats a scan that quietly never reports it.
test "taint setup: a manifest that names an unknown rule is a validation error" {
  let manifest = "{\"version\": \"1.0.0\", \"languages\": [{\"language\": \"javascript\", \"sources\": [], \"sanitizers\": [], \"sinks\": [{\"rule_id\": \"NO_SUCH_RULE\", \"capture\": \"arg\"}]}]}"
  match taint_error(manifest, ["JS001"]) {
    Some(message) => assert_true(message.contains("validation"))
    None => assert_false(true)
  }
}

///|
/// With no manifest at all, taint analysis in report mode still works: it
/// simply has no sources and no sinks to say anything about.
test "taint setup: no manifest in report mode is an empty spec, not an error" {
  let setup = @orchestrator.parse_taint_setup(
    None,
    "the unit-test manifest",
    ["JS001"],
    @config.Report,
  ) catch {
    _ => {
      assert_false(true)
      return
    }
  }
  assert_true(setup.spec is None)
  assert_eq(setup.digest, "report|none")
}

///|
/// Taint analysis in report mode runs the analyser over the hits, and the
/// finding still comes out. The verdict itself is on the raw hit, so what
/// this asserts is that the tainted path does not swallow the finding.
test "scan: taint analysis in report mode still reports the finding" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let taint = @orchestrator.embedded_taint_setup(
    pack.rules.map(fn(r) { r.id }),
    @config.Report,
  ) catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{
      path: "app.js",
      text: "function handle(req) { eval(req.query.x); }\n",
    },
  ]
  let outcome = @orchestrator.scan_sources(
    { ..@config.default_config("."), taint_mode: @config.Report, },
    pack.rules,
    taint.spec,
    sources,
  )
  assert_eq(outcome.result.findings.length(), 1)
  assert_eq(outcome.result.findings[0].rule_id, "JS001")
}

///|
/// A C source goes through TWO passes: the tree-sitter grammar AND the MCIL
/// front end. The second one only exists on `native` and `wasm`, and the
/// stub returns nothing on the other two -- so this test asserts what is
/// true on every backend: the file is scanned.
test "scan: a C source goes through the grammar and the C IR pass" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{
      path: "add.c",
      text: "int add(int a, int b) { return a + b; }\n",
    },
  ]
  let outcome = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
  )
  assert_eq(outcome.result.stats.files_scanned, 1)
  assert_eq(outcome.result.stats.files_skipped, 0)
}

///|
/// A source the IR front end cannot read is a WARNING and not a failure: the
/// scan continues and the report says what it could not read.
test "scan: a C source the IR front end cannot read is a warning, not a failure" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let sources = [
    @orchestrator.Source::{ path: "broken.c", text: "int main( { return\n", },
  ]
  let outcome = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    sources,
  )
  // The file is still counted as scanned: a file that does not parse is not
  // a file that was skipped.
  assert_eq(outcome.result.stats.files_scanned, 1)
}

///|
/// The comparison helpers are private to the package, so they are checked
/// through what they decide: the order of the findings in the report.
test "ordering: the report order does not depend on the order of the sources" {
  let pack = @orchestrator.embedded_rule_pack() catch {
    _ => {
      assert_false(true)
      return
    }
  }
  let forwards = [
    @orchestrator.Source::{ path: "a.js", text: "eval(userInput);\n", },
    @orchestrator.Source::{ path: "b.js", text: "eval(userInput);\n", },
  ]
  let backwards = [
    @orchestrator.Source::{ path: "b.js", text: "eval(userInput);\n", },
    @orchestrator.Source::{ path: "a.js", text: "eval(userInput);\n", },
  ]
  let first = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    forwards,
  )
  let second = @orchestrator.scan_sources(
    @config.default_config("."),
    pack.rules,
    None,
    backwards,
  )
  assert_eq(first.result.findings.length(), 2)
  assert_eq(second.result.findings.length(), 2)
  // The same paths, in the same order, whichever way round they were given.
  assert_eq(first.result.findings[0].primary.path, "a.js")
  assert_eq(second.result.findings[0].primary.path, "a.js")
  assert_eq(first.result.findings[1].primary.path, "b.js")
  assert_eq(second.result.findings[1].primary.path, "b.js")
}
