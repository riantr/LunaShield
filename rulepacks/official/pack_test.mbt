///|
/// The EMBEDDED pack is the one the published artifact carries, so the two
/// facts that matter are checked here: the bytes are the bytes the digests
/// describe, and the pack still holds every rule.
test "the embedded rules are the rules the digests describe" {
  assert_true(@official.verify_embedded())
}

///|
test "the embedded pack holds every rule" {
  let text = @official.rules_json()
  // The count is the number of `"id": "` markers. Splitting on the marker
  // yields one more piece than there are rules, because the text before the
  // first marker is a piece of its own.
  let mut pieces = 0
  for _ in text.split("\"id\": \"") {
    pieces += 1
  }
  assert_eq(pieces - 1, @official.RULE_COUNT)
}

///|
test "the embedded taint manifest is present and names the spec format" {
  let taint = @official.taint_json()
  assert_true(taint.contains("\"version\": \"1.0.0\""))
  assert_true(taint.contains("\"languages\""))
}

///|
test "the embedded manifest names the pack version" {
  let manifest = @official.manifest_json()
  assert_true(
    manifest.contains("\"version\": \"\{@official.MANIFEST_VERSION}\""),
  )
}
