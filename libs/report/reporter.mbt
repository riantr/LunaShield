// P2-S2: reporter abstraction.
//
// The MVP/P2 renderers keep their byte-for-byte output; this layer only adds
// discoverability (`reporter_for`) and a stable extension point. DTOs are
// untouched on purpose — cram snapshots are the regression guard.
//
// THE CONTEXT IS A PARAMETER, NOT STATE. `render` takes the acquisition
// context of the run, so the same reporter renders two different runs without
// carrying anything between them. The renderers that have no use for it name
// it `_ctx` and ignore it.

///|
/// The file name a report artifact is written under.
///
/// The product name and the analyzer version are a PREFIX of the artifact's
/// own base name: two versions aimed at one directory must not overwrite each
/// other's report, and a report copied away from the run still says which
/// tool and version wrote it.
pub fn versioned_file_name(base : String) -> String {
  PRODUCT_NAME + "-" + ANALYZER_VERSION + "-" + base
}

///|
/// A report renderer. `file_name` is `None` for the human summary that always
/// goes to stdout.
pub(open) trait Reporter {
  fn name(Self) -> String
  fn render(Self, @core.ScanResult, ReportContext) -> String
  fn file_name(Self) -> String?
}

///|
pub struct ConsoleReporter {}

///|
pub struct JsonReporter {}

///|
pub struct JunitReporter {}

///|
pub struct SarifReporter {}

///|
pub struct HtmlReporter {}

///|
pub struct MarkdownReporter {}

///|
pub impl Reporter for ConsoleReporter with fn name(_self) {
  "console"
}

///|
pub impl Reporter for ConsoleReporter with fn render(_self, result, ctx) {
  render_console_with(result, ctx)
}

///|
pub impl Reporter for ConsoleReporter with fn file_name(_self) {
  None
}

///|
pub impl Reporter for JsonReporter with fn name(_self) {
  "json"
}

///|
pub impl Reporter for JsonReporter with fn render(_self, result, ctx) {
  render_json_ctx(result, ctx)
}

///|
pub impl Reporter for JsonReporter with fn file_name(_self) {
  Some(versioned_file_name("findings.json"))
}

///|
pub impl Reporter for JunitReporter with fn name(_self) {
  "junit"
}

///|
pub impl Reporter for JunitReporter with fn render(_self, result, _ctx) {
  render_junit(result)
}

///|
pub impl Reporter for JunitReporter with fn file_name(_self) {
  Some(versioned_file_name("junit.xml"))
}

///|
pub impl Reporter for SarifReporter with fn name(_self) {
  "sarif"
}

///|
pub impl Reporter for SarifReporter with fn render(_self, result, _ctx) {
  render_sarif(result)
}

///|
pub impl Reporter for SarifReporter with fn file_name(_self) {
  Some(versioned_file_name("findings.sarif"))
}

///|
/// Canonical emission order. `apps/scan` iterates this (not the user's CSV order)
/// so mixed `--format` invocations stay deterministic.
pub fn supported_formats() -> Array[String] {
  ["console", "json", "junit", "sarif", "html", "markdown"]
}

///|
/// Look up a reporter by `--format` value.
pub fn reporter_for(format : String) -> &Reporter? {
  match format {
    "console" => Some(ConsoleReporter::{ })
    "json" => Some(JsonReporter::{ })
    "junit" => Some(JunitReporter::{ })
    "sarif" => Some(SarifReporter::{ })
    "html" => Some(HtmlReporter::{ })
    "markdown" => Some(MarkdownReporter::{ })
    _ => None
  }
}
