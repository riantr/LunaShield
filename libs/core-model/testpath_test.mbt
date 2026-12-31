///|
test "test path predicate: segments and basenames" {
  assert_true(@core-model.is_test_path("src/app_test.js"))
  assert_true(@core-model.is_test_path("src/app.test.js"))
  assert_true(@core-model.is_test_path("src/app.spec.js"))
  assert_true(@core-model.is_test_path("src/test_app.js"))
  assert_true(@core-model.is_test_path("src/tests/helper.js"))
  assert_true(@core-model.is_test_path("fixtures/probe.js"))
  assert_true(@core-model.is_test_path("a\\tests\\b.js"))
  assert_false(@core-model.is_test_path("src/app.js"))
  assert_false(@core-model.is_test_path("src/testing/x.js"))
}
