///|
/// `--taint-extra` merges a repository manifest over the base one: new
/// sanitizers / sources / sinks are appended, a duplicate name or rule id is
/// replaced by the extra entry, and a language block the base does not name is
/// carried over whole. The merged spec has no duplicates, so `validate_spec`
/// accepts it.
test "merge: extra entries are appended and duplicates are replaced" {
  let base = @taint.TaintSpec::{
    version: "1.0.0",
    languages: [
      @taint.LanguageTaint::{
        language: "javascript",
        sources: [
          @taint.TaintSourceRule::{
            name: "q",
            node_kind: "member_expression",
            text_contains: "req.query",
            trust: None,
          },
        ],
        sanitizers: [
          @taint.SanitizerRule::{ name: "esc", callee_contains: "escapeHtml", },
        ],
        sinks: [
          @taint.SinkRule::{ rule_id: "JS001", capture: "arg", trust: None, },
        ],
        exported_param_trust: None,
      },
    ],
  }
  let extra = @taint.TaintSpec::{
    version: "1.0.0",
    languages: [
      @taint.LanguageTaint::{
        language: "javascript",
        sources: [
          @taint.TaintSourceRule::{
            name: "body",
            node_kind: "member_expression",
            text_contains: "req.body",
            trust: None,
          },
        ],
        sanitizers: [
          @taint.SanitizerRule::{
            name: "guard",
            callee_contains: "is_allowed",
          },
          @taint.SanitizerRule::{
            name: "esc",
            callee_contains: "escapeHtmlStrict",
          },
        ],
        sinks: [
          @taint.SinkRule::{
            rule_id: "JS001",
            capture: "arg",
            trust: Some("untrusted"),
          },
        ],
        exported_param_trust: Some("operator"),
      },
      @taint.LanguageTaint::{
        language: "moonbit",
        sources: [],
        sanitizers: [
          @taint.SanitizerRule::{
            name: "program_matches",
            callee_contains: "program_matches",
          },
        ],
        sinks: [],
        exported_param_trust: None,
      },
    ],
  }
  let merged = @taint.merge_spec(base, extra)
  assert_eq(merged.version, "1.0.0")
  assert_eq(merged.languages.length(), 2)
  let js = @taint.for_language(merged, "javascript").unwrap()
  assert_eq(js.sources.length(), 2)
  assert_eq(js.sanitizers.length(), 2)
  assert_eq(js.sinks.length(), 1)
  // The extra entry wins on a duplicate name / rule id.
  let mut esc_callee = ""
  for s in js.sanitizers {
    if s.name == "esc" {
      esc_callee = s.callee_contains
    }
  }
  assert_eq(esc_callee, "escapeHtmlStrict")
  assert_eq(js.sinks[0].trust, Some("untrusted"))
  // An extra block may override the exported-parameter trust boundary.
  assert_eq(js.exported_param_trust, Some("operator"))
  let mb = @taint.for_language(merged, "moonbit").unwrap()
  assert_eq(mb.sanitizers.length(), 1)
  assert_eq(mb.sanitizers[0].callee_contains, "program_matches")
  @taint.validate_spec(merged, ["JS001"]) catch {
    @taint.TaintSpecError(message~) =>
      abort("merged spec must validate: " + message)
  }
}

///|
test "merge: an unknown exported_param_trust is rejected" {
  let spec = @taint.TaintSpec::{
    version: "1.0.0",
    languages: [
      @taint.LanguageTaint::{
        language: "moonbit",
        sources: [],
        sanitizers: [],
        sinks: [],
        exported_param_trust: Some("bogus"),
      },
    ],
  }
  let mut rejected = false
  @taint.validate_spec(spec, []) catch {
    @taint.TaintSpecError(message~) =>
      if message.contains("exported_param_trust") {
        rejected = true
      }
  }
  assert_true(rejected)
}
