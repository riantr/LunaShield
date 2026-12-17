///|
test "daemon: parse_request defaults mirror the CLI" {
  let parsed = parse_request("{\"root\":\"src\"}")
  guard parsed is Some((id, cfg, formats, baseline)) else {
    assert_false(true)
    return
  }
  assert_eq(id, "")
  assert_eq(cfg.root, "src")
  assert_eq(cfg.rules_path, "rulepacks/official")
  assert_eq(formats, ["console", "markdown"])
  assert_eq(baseline, "")
  assert_eq(cfg.fail_on, @config.Threshold(@core.High))
  assert_eq(cfg.taint_mode, @config.Strict)
  assert_eq(cfg.shard_index, 0)
  assert_eq(cfg.shard_total, 1)
}

///|
test "daemon: parse_request decodes overrides" {
  let text = "{\"id\":\"r7\",\"root\":\"app\",\"langs\":[\"js\",\"python\"],\"rules\":\"/pack\",\"format\":[\"sarif\"],\"fail_on\":\"never\",\"taint\":\"strict\",\"shard\":\"1/3\",\"ignore\":[\"a\"],\"max_concurrency\":7,\"incremental\":true,\"cache_dir\":\"/c\",\"fast_cache\":true,\"baseline\":\"{}\"}"
  let parsed = parse_request(text)
  guard parsed is Some((id, cfg, formats, baseline)) else {
    assert_false(true)
    return
  }
  assert_eq(id, "r7")
  assert_eq(cfg.root, "app")
  assert_eq(cfg.langs, ["js", "python"])
  assert_eq(cfg.rules_path, "/pack")
  assert_eq(formats, ["sarif"])
  assert_eq(cfg.fail_on, @config.Never)
  assert_eq(cfg.taint_mode, @config.Strict)
  assert_eq(cfg.shard_index, 1)
  assert_eq(cfg.shard_total, 3)
  assert_eq(cfg.ignore_patterns, ["a"])
  assert_eq(cfg.max_concurrency, 7)
  assert_true(cfg.incremental)
  assert_eq(cfg.cache_dir, "/c")
  assert_true(cfg.fast_cache)
  assert_eq(baseline, "{}")
}

///|
test "daemon: malformed requests fall back to defaults" {
  match parse_request("not json") {
    Some(_) => assert_false(true)
    None => ()
  }
  match parse_request("[]") {
    Some(_) => assert_false(true)
    None => ()
  }
  let parsed = parse_request(
    "{\"root\":\"r\",\"fail_on\":\"bogus\",\"taint\":\"bogus\",\"shard\":\"9/2\",\"max_concurrency\":\"x\",\"format\":[1]}",
  )
  guard parsed is Some((_, cfg, formats, _)) else {
    assert_false(true)
    return
  }
  assert_eq(cfg.fail_on, @config.Threshold(@core.High))
  assert_eq(cfg.taint_mode, @config.Strict)
  assert_eq(cfg.shard_total, 1)
  assert_eq(cfg.max_concurrency, 0)
  assert_eq(formats, ["console", "markdown"])
}

///|
test "daemon: error responses are deterministic and carry exit code 2" {
  let response = error_response("r1", "root is required")
  assert_false(response.ok)
  assert_eq(response.exit_code, 2)
  assert_eq(response.error, "root is required")
  assert_eq(response.reports.length(), 0)
  let json = response_json(response)
  assert_true(json.contains("\"id\":\"r1\""))
  assert_true(json.contains("\"exit_code\":2"))
  assert_eq(response_json(response), json)
}

///|
test "daemon: shutdown command is recognized only as an explicit command" {
  assert_true(is_shutdown("{\"command\":\"shutdown\"}"))
  assert_false(is_shutdown("{\"id\":\"x\",\"command\":\"scan\"}"))
  assert_false(is_shutdown("not json"))
  assert_false(is_shutdown("[]"))
}

///|
async test "daemon: handle_request validates input before scanning" {
  match handle_request("not json") {
    r => {
      assert_false(r.ok)
      assert_eq(r.error, "invalid request JSON")
    }
  }
  match handle_request("{\"format\":[\"json\"]}") {
    r => {
      assert_false(r.ok)
      assert_eq(r.error, "root is required")
    }
  }
  match handle_request("{\"root\":\"x\",\"format\":[\"bogus\"]}") {
    r => {
      assert_false(r.ok)
      assert_true(r.error.contains("unknown format"))
    }
  }
  match handle_request("{\"root\":\"x\",\"rules\":\"/missing/rules.json\"}") {
    r => {
      assert_false(r.ok)
      assert_true(r.error.contains("cannot read rules file"))
    }
  }
}

///|
/// Minimal pack used by the success-path test. Mirrors the cram fixture so the
/// daemon request exercises the real parser, query engine and reporter stack.
fn js_rules() -> String {
  "[{\"id\":\"JS001\",\"language\":\"javascript\",\"severity\":\"high\"," +
  "\"cwe\":[95],\"owasp\":[\"A03:2021\"]," +
  "\"query\":\"(call_expression function: (identifier) @callee arguments: (arguments . (_) @arg)) @call\"," +
  "\"predicates\":[{\"kind\":\"text_equals\",\"capture\":\"callee\",\"value\":\"eval\"}]," +
  "\"message\":\"Dynamic code execution\",\"enabled\":true}]"
}

///|
async fn setup_daemon_case() -> String {
  let dir = ".tmp-daemon-proto"
  let _ = @fs.remove(dir, recursive=true, allow_missing=true) catch { _ => () }
  @fs.mkdir(dir + "/src", recursive=true, allow_existing=true)
  @fs.write_text(dir + "/rules.json", js_rules())
  @fs.write_text(dir + "/src/a.js", "eval(userInput);\n")
  dir
}

///|
async test "daemon: handle_request scans, renders and gates" {
  let dir = setup_daemon_case()
  let request = "{\"id\":\"r1\",\"root\":\"\{dir}/src\",\"rules\":\"\{dir}/rules.json\",\"langs\":[\"javascript\"],\"format\":[\"console\",\"json\"]}"
  let response = handle_request(request)
  assert_true(response.ok)
  assert_eq(response.id, "r1")
  assert_eq(response.exit_code, 1)
  assert_eq(response.reports.length(), 2)
  assert_eq(response.reports[0].format, "console")
  assert_eq(response.reports[0].file_name, None)
  assert_eq(response.reports[1].format, "json")
  assert_eq(
    response.reports[1].file_name,
    Some(@report.versioned_file_name("findings.json")),
  )
  assert_true(response.reports[0].text.contains("JS001"))
  let baseline = response.reports[1].text
  // Same finding supplied as a baseline is removed, matching the CLI gate.
  let with_baseline = "{\"id\":\"r2\",\"root\":\"\{dir}/src\",\"rules\":\"\{dir}/rules.json\",\"langs\":[\"javascript\"],\"format\":[\"json\"],\"fail_on\":\"never\",\"baseline\":\{@json.Json::stringify(@json.to_json(baseline))}}"
  let gated = handle_request(with_baseline)
  assert_true(gated.ok)
  assert_eq(gated.exit_code, 0)
  assert_eq(gated.reports.length(), 1)
  // The daemon renders the same audited JSON shape as the CLI: the rule
  // pack it saw, the language histogram, the effective gate, and the
  // baseline count.
  assert_true(gated.reports[0].text.contains("\"rules_count\":1"))
  assert_true(gated.reports[0].text.contains("\"rules_sha256\":\""))
  assert_true(
    gated.reports[0].text.contains(
      "\"gate\":{\"fail_on\":\"never\",\"fail_on_confidence\":\"low\",\"findings\":0,\"fired\":false,\"exit_code\":0}",
    ),
  )
  assert_true(gated.reports[0].text.contains("\"baseline_suppressed\":1"))
  assert_true(
    gated.reports[0].text.contains(
      "\"scanned_by_language\":[{\"language\":\"javascript\",\"files\":1}]",
    ),
  )
  let _ = @fs.remove(dir, recursive=true, allow_missing=true) catch { _ => () }
}
