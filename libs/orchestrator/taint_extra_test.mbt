///|
/// `--taint-extra` merges a repository manifest over the active one and
/// changes the cache digest; an invalid extra file is a setup error.
test "taint extra: merged sanitizer is visible and the digest covers the extra bytes" {
  let base_text = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"javascript\",\"sources\":[{\"name\":\"q\",\"node_kind\":\"member_expression\",\"text_contains\":\"req.query\"}],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"JS001\",\"capture\":\"arg\"}]}]}"
  let extra_text = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"javascript\",\"sources\":[],\"sanitizers\":[{\"name\":\"guard\",\"callee_contains\":\"is_allowed\"}],\"sinks\":[]}]}"
  let base = @orchestrator.parse_taint_setup(
    Some(base_text),
    "base.json",
    ["JS001"],
    @config.Report,
  ) catch {
    _ => abort("base manifest must parse")
  }
  let merged = @orchestrator.add_taint_extra(
    base,
    ["JS001"],
    @config.Report,
    Some(extra_text),
    "extra.json",
  ) catch {
    _ => abort("extra manifest must merge")
  }
  assert_true(merged.digest.has_prefix(base.digest))
  assert_true(merged.digest.contains("|extra:"))
  assert_true(merged.digest != base.digest)
  let spec = match merged.spec {
    Some(s) => s
    None => abort("active spec must be present")
  }
  let js = match @taint.for_language(spec, "javascript") {
    Some(l) => l
    None => abort("javascript block must be present")
  }
  assert_eq(js.sanitizers.length(), 1)
  assert_eq(js.sanitizers[0].callee_contains, "is_allowed")
  // No extra manifest: the setup comes back untouched.
  let same = @orchestrator.add_taint_extra(
    base,
    ["JS001"],
    @config.Report,
    None,
    "",
  ) catch {
    _ => abort("no extra must not raise")
  }
  assert_eq(same.digest, base.digest)
}

///|
/// The extra file goes through the same validation as a base manifest: a sink
/// that names a rule the pack does not have is a setup error, not a silent
/// no-op.
test "taint extra: an unknown rule in the extra manifest is a setup error" {
  let base_text = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"javascript\",\"sources\":[],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"JS001\",\"capture\":\"arg\"}]}]}"
  let bad_extra = "{\"version\":\"1.0.0\",\"languages\":[{\"language\":\"javascript\",\"sources\":[],\"sanitizers\":[],\"sinks\":[{\"rule_id\":\"NO_SUCH_RULE\",\"capture\":\"arg\"}]}]}"
  let base = @orchestrator.parse_taint_setup(
    Some(base_text),
    "base.json",
    ["JS001"],
    @config.Report,
  ) catch {
    _ => abort("base manifest must parse")
  }
  let mut caught = ""
  let _ = @orchestrator.add_taint_extra(
    base,
    ["JS001"],
    @config.Report,
    Some(bad_extra),
    "extra.json",
  ) catch {
    @orchestrator.ScanError(message~) => {
      caught = message
      base
    }
  }
  assert_true(caught.contains("taint extra file failed validation"))
  assert_true(caught.contains("NO_SUCH_RULE"))
}
