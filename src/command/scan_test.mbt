// The CLI's own parsing rules, tested where they live.
//
// The CLI's BEHAVIOUR is covered end to end by the cram suite under
// `tests/cram/` -- that is where the exit codes and the reports are. What
// is here is the one rule that has no visible output of its own: when a
// leading `analyze` is a VERB and when it is the target.

///|
test "verb: a leading analyze with a target after it is the verb" {
  let args = @command.strip_verb(["analyze", "riantr/LunaShield"])
  assert_eq(args.length(), 1)
  assert_eq(args[0], "riantr/LunaShield")
}

///|
test "verb: analyze on its own is the target" {
  // Nothing follows it, so it cannot be a verb.
  let args = @command.strip_verb(["analyze"])
  assert_eq(args.length(), 1)
  assert_eq(args[0], "analyze")
}

///|
test "verb: analyze followed by an option is the target" {
  // An option is not a target, and the invocation that worked before the
  // verb existed has to keep working.
  let args = @command.strip_verb(["analyze", "--format", "json"])
  assert_eq(args.length(), 3)
  assert_eq(args[0], "analyze")
}

///|
test "verb: a target named analyze is written ./analyze" {
  let args = @command.strip_verb(["./analyze", "--format", "json"])
  assert_eq(args.length(), 3)
  assert_eq(args[0], "./analyze")
}

///|
test "verb: another word is not a verb" {
  let args = @command.strip_verb(["riantr/LunaShield"])
  assert_eq(args.length(), 1)
  assert_eq(args[0], "riantr/LunaShield")
}

///|
test "verb: an empty command line stays empty" {
  let args = @command.strip_verb([])
  assert_eq(args.length(), 0)
}

///|
test "self-check: planted positive controls fire and the negative control is silent" {
  let (report, failed) = @command.self_check_report()
  assert_false(failed)
  assert_true(report.contains("5/5 positive controls fired"))
  assert_true(report.contains("1/1 negative controls silent"))
  assert_true(report.contains("88 rules enabled"))
  assert_true(report.contains("taint off"))
  assert_true(report.contains("files scanned"))
  assert_true(report.contains("bytes"))
}
