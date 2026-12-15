// P4: the Markdown reporter.
//
// ONE Markdown file with Mermaid diagrams -- the shape a QA report should
// have: numbered sections, tables for the facts, and diagrams for the shape
// of the result. The other renderers answer "what did you find"; this one
// also answers "what did you look at, and what came of it".
//
// DETERMINISM: no timestamps (so `duration_ms` is deliberately NOT reported),
// no absolute paths, and every table is emitted in the canonical order of the
// result. Two runs over the same tree produce byte-identical files.
//
// ESCAPING: finding text is attacker-controlled source code. A snippet with a
// pipe breaks a table row, and a snippet with `<script>` becomes live HTML in
// a Markdown viewer, so both are escaped -- in the table cells AND in the
// Mermaid labels, which have their own escaping rules.

///|
/// How many findings the diagram in section 5 draws. The table below it has
/// them all; the diagram is a shape, not an index.
const DIAGRAM_FINDING_LIMIT : Int32 = 12

///|
/// How many example files the skipped-files table names per reason.
const SKIP_EXAMPLE_LIMIT : Int32 = 8

///|
/// Escape a value for a Markdown table cell.
///
/// `|` ends a cell and a newline ends a row, and `<`/`>`/`&` would let the
/// cell carry live HTML into the rendered document.
fn md_cell(s : String) -> String {
  let parts : Array[String] = []
  for c in s {
    match c {
      '|' => parts.push("\\|")
      '<' => parts.push("&lt;")
      '>' => parts.push("&gt;")
      '&' => parts.push("&amp;")
      '`' => parts.push("&#96;")
      '\n' => parts.push(" ")
      '\r' => parts.push(" ")
      _ => parts.push("\{c}")
    }
  }
  parts.join("")
}

///|
/// Escape a value for a Mermaid node label.
///
/// Mermaid reads `<` and `>` as the start of an HTML entity, `"` as the end
/// of a quoted label, and `#` as the start of an entity code of its own, so
/// all four become entity codes. A newline would end the label.
fn mermaid_label(s : String) -> String {
  let parts : Array[String] = []
  for c in s {
    match c {
      '<' => parts.push("#lt;")
      '>' => parts.push("#gt;")
      '"' => parts.push("#quot;")
      '#' => parts.push("#35;")
      '\n' => parts.push(" ")
      '\r' => parts.push(" ")
      _ => parts.push("\{c}")
    }
  }
  parts.join("")
}

///|
/// One row of a Markdown table.
fn md_row(cells : Array[String]) -> String {
  "| " + cells.join(" | ") + " |"
}

///|
/// The severity of a finding, as the Mermaid class that colours it.
fn severity_class(s : @core.Severity) -> String {
  @core.severity_name(s)
}

///|
/// Every severity, most severe first.
fn all_severities() -> Array[@core.Severity] {
  [@core.Critical, @core.High, @core.Medium, @core.Low, @core.Info]
}

///|
/// The first finding of a rule, if the rule fired at all.
fn first_finding(result : @core.ScanResult, rule_id : String) -> @core.Finding? {
  for f in result.findings {
    if f.rule_id == rule_id {
      return Some(f)
    }
  }
  None
}

///|
/// A rule that fired, with how many times it fired.
priv struct FiredRule {
  id : String
  severity : @core.Severity
  cwe : Array[Int32]
  owasp : Array[String]
  message : String
  hits : Int32
}

///|
/// The rules that fired, in the order they first fired.
fn fired_rules(result : @core.ScanResult) -> Array[FiredRule] {
  let order : Array[String] = []
  let counts : Map[String, Int32] = Map([])
  for f in result.findings {
    match counts.get(f.rule_id) {
      Some(n) => counts.set(f.rule_id, n + 1)
      None => {
        counts.set(f.rule_id, 1)
        order.push(f.rule_id)
      }
    }
  }
  let out : Array[FiredRule] = []
  for id in order {
    match first_finding(result, id) {
      Some(f) =>
        out.push({
          id,
          severity: f.severity,
          cwe: f.cwe,
          owasp: f.owasp,
          message: f.message,
          hits: counts.get(id).unwrap(),
        })
      None => ()
    }
  }
  out
}

///|
/// The reason a file was skipped, taken off the tail of the entry.
///
/// The orchestrator writes `"<path> (<reason>)"`, and the reason is the only
/// part that is not a path.
fn skip_reason(entry : String) -> String {
  if !entry.has_suffix(")") {
    return "(unknown)"
  }
  match entry.rev_find(" (") {
    Some(i) => entry[i + 2:entry.length() - 1].to_owned()
    None => "(unknown)"
  }
}

///|
/// The file part of a skipped-files entry.
fn skip_path(entry : String) -> String {
  if !entry.has_suffix(")") {
    return entry
  }
  match entry.rev_find(" (") {
    Some(i) => entry[0:i].to_owned()
    None => entry
  }
}

///|
/// The extension of a path: the part after its LAST dot, lower-cased.
///
/// A file with no dot in its name has the extension `(none)`, and so has a
/// dotfile (`.gitignore`): the dot is at the start, so there is no
/// extension. This is the SAME rule `source-file` uses to decide a file's
/// language, and the two answers must agree.
fn skip_extension(path : String) -> String {
  let base = match path.rev_find("/") {
    Some(i) => path[i + 1:]
    None => path
  }
  match base.rev_find(".") {
    Some(0) => "(none)"
    Some(i) => base[i + 1:].to_owned().to_lower()
    None => "(none)"
  }
}

///|
/// The `unregistered-language` files, counted BY EXTENSION.
///
/// The reason table says how many files were skipped; it does not say what
/// they were, and one number cannot be read. A tree's own metadata
/// (`moon.mod`, `moon.pkg`, `AGENTS.md`) and a source file in a language
/// the scanner does not know are not the same thing: the first is not code
/// at all, and only the second is a gap in the scan. So the files are
/// counted by extension, and a reader can see which extensions the tree
/// holds and which of them the scanner cannot read.
///
/// The groups are ordered by SIZE, largest first, and then by name: the
/// biggest group is the one a reader needs first, and the name makes the
/// order total, so two runs over the same tree produce the same table.
fn unregistered_by_extension(
  entries : Array[String],
) -> Array[(String, Int32, Array[String])] {
  let groups : Map[String, (Int32, Array[String])] = Map([])
  for entry in entries {
    if skip_reason(entry) != "unregistered-language" {
      continue
    }
    let path = skip_path(entry)
    let ext = skip_extension(path)
    match groups.get(ext) {
      Some((n, list)) => {
        groups.set(ext, (n + 1, list))
        if list.length() < SKIP_EXAMPLE_LIMIT {
          list.push(md_cell(path))
        }
      }
      None => groups.set(ext, (1, [md_cell(path)]))
    }
  }
  let out : Array[(String, Int32, Array[String])] = []
  for (ext, (n, list)) in groups {
    out.push((ext, n, list))
  }
  out
  .mut_view()
  .sort_by(fn(a, b) {
    if a.1 != b.1 {
      return if a.1 > b.1 { -1 } else { 1 }
    }
    a.0[:].lexical_compare(b.0[:]).to_int()
  })
  out
}

///|
/// The Mermaid diagram of the ingestion funnel.
fn mermaid_funnel(
  discovered : Int32,
  scanned : Int32,
  hits : Int32,
  findings : Int32,
) -> String {
  let lines : Array[String] = []
  lines.push("```mermaid")
  lines.push("flowchart LR")
  lines.push("  classDef stage fill:#fff9c4,stroke:#f9a825")
  lines.push("  classDef result fill:#c8e6c9,stroke:#1b5e20,stroke-width:2px")
  lines.push(
    "  f0[\"discovered " +
    discovered.to_string() +
    "\"]:::stage --> f1[\"scanned " +
    scanned.to_string() +
    "\"]:::stage --> f2[\"raw hits " +
    hits.to_string() +
    "\"]:::stage --> f3[\"findings " +
    findings.to_string() +
    "\"]:::result",
  )
  lines.push("```")
  lines.join("\n")
}

///|
/// The Mermaid diagram of the severity distribution.
///
/// Only the severities that actually occur are slices: a pie of zeroes is a
/// diagram that says nothing, and Mermaid is happier without one.
fn mermaid_severity(result : @core.ScanResult) -> String {
  let lines : Array[String] = []
  lines.push("```mermaid")
  lines.push("pie title Findings by severity")
  for sev in all_severities() {
    let n = severity_count(result.findings, sev)
    if n > 0 {
      lines.push("  \"" + @core.severity_name(sev) + "\" : " + n.to_string())
    }
  }
  lines.push("```")
  lines.join("\n")
}

///|
/// The Mermaid diagram of which rule produced which finding.
///
/// The rule is the node on the left and the finding is the node on the right,
/// and the finding is coloured by its severity.
fn mermaid_findings(result : @core.ScanResult) -> String {
  let lines : Array[String] = []
  lines.push("```mermaid")
  lines.push("flowchart LR")
  lines.push("  classDef rule fill:#e1bee7,stroke:#4a148c")
  lines.push("  classDef critical fill:#ff8a80,stroke:#b71c1c,stroke-width:2px")
  lines.push("  classDef high fill:#ffcdd2,stroke:#b71c1c,stroke-width:2px")
  lines.push("  classDef medium fill:#fff9c4,stroke:#f9a825")
  lines.push("  classDef low fill:#c8e6c9,stroke:#1b5e20")
  lines.push("  classDef info fill:#e3f2fd,stroke:#1565c0")
  let rule_nodes : Map[String, String] = Map([])
  let mut rule_count = 0
  let mut shown = 0
  for f in result.findings {
    if shown >= DIAGRAM_FINDING_LIMIT {
      break
    }
    let rule_node = match rule_nodes.get(f.rule_id) {
      Some(n) => n
      None => {
        let n = "r" + rule_count.to_string()
        rule_count += 1
        rule_nodes.set(f.rule_id, n)
        lines.push("  " + n + "[\"" + mermaid_label(f.rule_id) + "\"]:::rule")
        n
      }
    }
    let where_ = f.primary.path +
      ":" +
      f.primary.line.to_string() +
      ":" +
      f.primary.column.to_string()
    lines.push(
      "  " +
      rule_node +
      " --> n" +
      shown.to_string() +
      "[\"" +
      mermaid_label(where_) +
      "\"]:::" +
      severity_class(f.severity),
    )
    shown += 1
  }
  lines.push("```")
  lines.join("\n")
}

///|
/// The CWE numbers of a finding, as a comma separated list.
fn cwe_list(cwe : Array[Int32]) -> String {
  let parts : Array[String] = []
  for c in cwe {
    parts.push(c.to_string())
  }
  if parts.length() == 0 {
    return "-"
  }
  parts.join(", ")
}

///|
/// The OWASP categories of a finding, as a comma separated list.
fn owasp_list(owasp : Array[String]) -> String {
  if owasp.length() == 0 {
    return "-"
  }
  owasp.join(", ")
}

///|
/// The pinning strategy, as the report says it.
///
/// The VERSION goes through the table-cell escaping and the sentence around
/// it does not: the sentence is this file's own words, and the version is
/// text that came from the command line.
fn pinning_text(ctx : ReportContext) -> String {
  let v = ctx.resolved_version
  match ctx.pinning {
    Explicit => "explicit version `" + md_cell(v) + "`; no resolution step"
    Latest =>
      "`@latest` resolved to `" +
      md_cell(v) +
      "`; that tree is what was scanned"
    Unspecified =>
      "no version given; resolved to `" +
      md_cell(v) +
      "`; that tree is what was scanned"
    LocalPath => LOCAL_PATH_PINNING
    Inline => INLINE_PINNING
  }
}

///|
/// What each capability does, and -- more importantly -- where its claim
/// stops.
///
/// THE THREE COLUMNS ARE THE ONES A READER NEEDS to judge a finding: what
/// was attempted, what did it, and what does the result NOT prove. Every row
/// states a limit, because a tool that cannot say where its evidence stops
/// is a tool whose silence is worth nothing.
///
/// The rows are the METHOD, not the rules: what each rule claims lives in
/// the rule pack, and this table says which engine produced the hits and how
/// far its evidence reaches.
fn method_rows() -> Array[Array[String]] {
  [
    [
      "Parsing", "tree-sitter grammars, one per registered language", "every file whose extension a grammar claims is parsed; a file no grammar claims is SKIPPED and reported in section 8, never counted as clean",
    ],
    [
      "Rule matching", "data-driven tree-sitter queries plus host-side predicates, and for six rules a native #match? inside the query",
      "a match survives only if the rule's predicates accept it; the pack encodes patterns, and a pattern is not a proof",
    ],
    [
      "C rules (MCIL)", "the MCIL C intermediate representation, on the native and wasm backends",
      "a plain C source is read by the front end: an unknown type name is an opaque type and a #define that continues onto the next line is skipped with it; macros are NOT expanded, so a macro that expands to a statement is reported as a warning instead of being analyzed",
    ],
    [
      "Taint", "optional intra-function confirmation, selected by --taint", "off by default; a source-to-sink path is looked for inside ONE function, by variable name, in source order -- no CFG, no path sensitivity, no inter-procedural reasoning; the strict mode prunes what the analysis refutes, and a rule that is not a sink is never pruned",
    ],
    [
      "Scoring and suppression", "severity, confidence and the CWE/OWASP mapping from the pack",
      "a severity and its CWE/OWASP mapping are the PACK's claims, not a measured risk; the Confidence column is the analyzer's baseline in a default run and is NOT a taint confirmation -- with --taint report a refuted flow is downgraded to low and high then means 'not refuted', not 'confirmed'; an inline sast-ignore directive in the source suppresses the hit",
    ],
    [
      "Fingerprints", "SHA-256 over the rule id and the normalized snippet", "the same rule on the same normalized snippet has the same fingerprint in every run and on every machine; a formatting-only edit does not change it, and a baseline report matches on it",
    ],
  ]
}

///|
/// What the Confidence column MEANS in this run.
///
/// The column is always printed, and in a default run (`--taint off`) its
/// value is the analyzer's structural baseline -- no taint analysis ran, so
/// `high` is NOT a taint confirmation. MEASURED (riantr/moonbit_causalnex,
/// 2026-12-15): the same three MB002 findings were `high` in the default
/// report and two of them were `(confidence: low)` under `--taint report`,
/// with nothing in the default report saying the column was not the taint
/// verdict. With `--taint report` / `strict` the verdict annotates it: a
/// refuted flow (`sanitized` / `no source`) is `low`, and `high` means the
/// analysis did not refute it -- `confirmed`, or a rule it has no opinion
/// about (`not applicable`).
fn confidence_note(ctx : ReportContext) -> String {
  if ctx.taint_mode == "off" {
    "_Confidence is the analyzer's structural baseline. Taint analysis did not run (`Taint mode: off`), so no value in this column was taint-confirmed: `high` means the rule matched and nothing refuted it -- not that a taint flow was traced. Pass `--taint report` to have the taint verdict annotate this column, or `--taint strict` to drop the flows it refutes._"
  } else {
    "_Confidence is the taint verdict: `low` means the analysis refuted the flow (`sanitized` or `no source`), and `high` means it did not refute it -- `confirmed`, or a rule the analysis has no opinion about._"
  }
}

///|
/// The whole report: one Markdown document with Mermaid diagrams.
pub fn render_markdown(
  result : @core.ScanResult,
  ctx : ReportContext,
) -> String {
  let out : Array[String] = []
  let scanned = result.stats.files_scanned
  let skipped = result.stats.files_skipped
  let discovered = scanned + skipped
  let title_target = if ctx.target.length() > 0 {
    ctx.target
  } else {
    "(inline sources)"
  }

  // ---- title and positioning -------------------------------------------
  out.push(
    "# " + PRODUCT_NAME + " security report — " + md_cell(title_target),
  )
  out.push("")
  out.push(
    "> Multi-language static application security testing: tree-sitter " +
    "parsing, data-driven rules with CWE and OWASP mapping, and optional " +
    "taint analysis.",
  )
  out.push("")

  // ---- 1. acquisition ----------------------------------------------------
  out.push("## 1. Acquisition and version pinning")
  out.push("")
  out.push(md_row(["Item", "Value"]))
  out.push(md_row(["---", "---"]))
  out.push(md_row(["Requested target", "`" + md_cell(title_target) + "`"]))
  out.push(
    md_row([
      "Resolved version",
      if ctx.resolved_version.length() > 0 {
        "`" + md_cell(ctx.resolved_version) + "`"
      } else {
        "(none)"
      },
    ]),
  )
  out.push(md_row(["Pinning strategy", pinning_text(ctx)]))
  out.push(
    md_row([
      "Source root",
      if ctx.source_root.length() > 0 {
        "`" + md_cell(display_root(ctx.source_root)) + "`"
      } else {
        "(inline sources, no directory was read)"
      },
    ]),
  )
  out.push(md_row(["Rule pack", md_cell(ctx.rule_pack)]))
  out.push(md_row(["Taint mode", md_cell(ctx.taint_mode)]))
  out.push(md_row(["Analyzer", PRODUCT_NAME + " " + ANALYZER_VERSION]))
  out.push("")

  // ---- 2. ingestion ------------------------------------------------------
  out.push("## 2. Ingestion statistics")
  out.push("")
  out.push(md_row(["Metric", "Value"]))
  out.push(md_row(["---", "---"]))
  out.push(md_row(["Files discovered", discovered.to_string()]))
  out.push(md_row(["Files scanned", scanned.to_string()]))
  out.push(md_row(["Files skipped", skipped.to_string()]))
  out.push(md_row(["Bytes scanned", result.stats.bytes_scanned.to_string()]))
  out.push(md_row(["Raw hits", result.stats.raw_hits.to_string()]))
  out.push(md_row(["Findings", result.findings.length().to_string()]))
  out.push(md_row(["Parse warnings", result.warnings.length().to_string()]))
  out.push("")

  // ---- 3. the funnel -----------------------------------------------------
  out.push("## 3. The funnel")
  out.push("")
  out.push(
    mermaid_funnel(
      discovered,
      scanned,
      result.stats.raw_hits,
      result.findings.length(),
    ),
  )
  out.push("")
  out.push(md_row(["Stage", "Count"]))
  out.push(md_row(["---", "---:"]))
  out.push(md_row(["Files discovered", discovered.to_string()]))
  out.push(md_row(["Files scanned", scanned.to_string()]))
  out.push(md_row(["Raw hits", result.stats.raw_hits.to_string()]))
  out.push(
    md_row(["Findings after scoring", result.findings.length().to_string()]),
  )
  out.push("")

  // ---- 4. severity -------------------------------------------------------
  out.push("## 4. Severity distribution")
  out.push("")
  if result.findings.length() > 0 {
    out.push(mermaid_severity(result))
    out.push("")
  } else {
    out.push("_No findings._")
    out.push("")
  }
  out.push(md_row(["Severity", "Findings"]))
  out.push(md_row(["---", "---:"]))
  for sev in all_severities() {
    out.push(
      md_row([
        @core.severity_name(sev),
        severity_count(result.findings, sev).to_string(),
      ]),
    )
  }
  out.push("")

  // ---- 5. where the findings are ----------------------------------------
  out.push("## 5. Where the findings are")
  out.push("")
  if result.findings.length() > 0 {
    out.push(mermaid_findings(result))
    out.push("")
    if result.findings.length() > DIAGRAM_FINDING_LIMIT {
      out.push(
        "_The diagram shows the first " +
        DIAGRAM_FINDING_LIMIT.to_string() +
        " findings; section 6 has all of them._",
      )
      out.push("")
    }
  } else {
    out.push("_No findings._")
    out.push("")
  }

  // ---- 6. the findings ---------------------------------------------------
  out.push("## 6. Findings")
  out.push("")
  if result.findings.length() == 0 {
    out.push("_No findings._")
    out.push("")
  } else {
    out.push(
      md_row([
        "Rule", "Severity", "Confidence", "CWE", "OWASP", "Location", "Message",
        "Snippet",
      ]),
    )
    out.push(md_row(["---", "---", "---", "---", "---", "---", "---", "---"]))
    for f in result.findings {
      out.push(
        md_row([
          "`" + md_cell(f.rule_id) + "`",
          md_cell(@core.severity_name(f.severity)),
          md_cell(confidence_name(f.confidence)),
          md_cell(cwe_list(f.cwe)),
          md_cell(owasp_list(f.owasp)),
          "`" +
          md_cell(
            f.primary.path +
            ":" +
            f.primary.line.to_string() +
            ":" +
            f.primary.column.to_string(),
          ) +
          "`",
          md_cell(f.message),
          "`" + md_cell(f.snippet) + "`",
        ]),
      )
    }
    out.push("")
    out.push(confidence_note(ctx))
    out.push("")
  }

  // ---- 7. the rules that fired ------------------------------------------
  out.push("## 7. The rules that fired")
  out.push("")
  let fired = fired_rules(result)
  if fired.length() == 0 {
    out.push("_No rule fired._")
    out.push("")
  } else {
    out.push(
      md_row(["Rule", "Language", "Severity", "CWE", "OWASP", "Hits", "Message"]),
    )
    out.push(md_row(["---", "---", "---", "---", "---", "---:", "---"]))
    for r in fired {
      out.push(
        md_row([
          "`" + md_cell(r.id) + "`",
          md_cell(language_of(ctx, r.id)),
          md_cell(@core.severity_name(r.severity)),
          md_cell(cwe_list(r.cwe)),
          md_cell(owasp_list(r.owasp)),
          r.hits.to_string(),
          md_cell(r.message),
        ]),
      )
    }
    out.push("")
  }

  // ---- 8. skipped files --------------------------------------------------
  out.push("## 8. Skipped files")
  out.push("")
  if result.skipped_files.length() == 0 {
    out.push("_Nothing was skipped._")
    out.push("")
  } else {
    out.push(md_row(["Reason", "Files", "Examples"]))
    out.push(md_row(["---", "---:", "---"]))
    let reasons : Array[String] = []
    let counts : Map[String, Int32] = Map([])
    let examples : Map[String, Array[String]] = Map([])
    for entry in result.skipped_files {
      let reason = skip_reason(entry)
      match counts.get(reason) {
        Some(n) => counts.set(reason, n + 1)
        None => {
          counts.set(reason, 1)
          reasons.push(reason)
          examples.set(reason, [])
        }
      }
      match examples.get(reason) {
        Some(list) =>
          if list.length() < SKIP_EXAMPLE_LIMIT {
            list.push(md_cell(skip_path(entry)))
          }
        None => ()
      }
    }
    for reason in reasons {
      let list = match examples.get(reason) {
        Some(l) => l
        None => []
      }
      out.push(
        md_row([
          md_cell(reason),
          counts.get(reason).unwrap().to_string(),
          if list.length() > 0 {
            list.map(fn(p) { "`" + p + "`" }).join(", ")
          } else {
            "-"
          },
        ]),
      )
    }
    // The reason table says HOW MANY files were skipped. This one says WHAT
    // they were, because "416 files of unregistered-language" is a number a
    // reader cannot act on: the tree's own metadata and a source file in a
    // language the scanner does not know are not the same kind of skip.
    let by_ext = unregistered_by_extension(result.skipped_files)
    if by_ext.length() > 0 {
      out.push("")
      out.push("### 8.1 What the unregistered-language files are")
      out.push("")
      out.push(md_row(["Extension", "Files", "Examples"]))
      out.push(md_row(["---", "---:", "---"]))
      for (ext, n, list) in by_ext {
        out.push(
          md_row([
            md_cell(ext),
            n.to_string(),
            if list.length() > 0 {
              list.map(fn(p) { "`" + p + "`" }).join(", ")
            } else {
              "-"
            },
          ]),
        )
      }
    }
    out.push("")
  }

  // ---- 9. method ---------------------------------------------------------
  out.push("## 9. Method summary")
  out.push("")
  out.push(md_row(["Capability", "Engine", "Precision statement"]))
  out.push(md_row(["---", "---", "---"]))
  for row in method_rows() {
    out.push(md_row(row.map(fn(cell) { md_cell(cell) })))
  }
  out.push("")
  out.push(
    "The report covers the patterns the rule pack encodes. It does not " +
    "execute the code, and a file without a finding is not a proof that the " +
    "file is safe.",
  )
  out.push("")

  // ---- 10. reproduction --------------------------------------------------
  out.push("## 10. Reproduction")
  out.push("")
  out.push("```text")
  out.push(ctx.reproduce)
  out.push("```")
  out.push("")
  out.join("\n")
}

///|
/// The confidence of a finding, as its stable name.
fn confidence_name(c : @core.Confidence) -> String {
  match c {
    @core.High => "high"
    @core.Medium => "medium"
    @core.Low => "low"
  }
}

///|
pub impl Reporter for MarkdownReporter with fn name(_self) {
  "markdown"
}

///|
pub impl Reporter for MarkdownReporter with fn render(_self, result, ctx) {
  render_markdown(result, ctx)
}

///|
pub impl Reporter for MarkdownReporter with fn file_name(_self) {
  Some("findings.md")
}
