// Finalization stage: fingerprinting, deterministic ordering, deduplication and
// in-source suppression. No IO, no config: the caller decides the fail-on gate.

///|
/// Collapse every run of whitespace to a single space and drop leading/trailing
/// whitespace. Keeps fingerprints stable across formatting-only edits.
pub fn normalize_snippet(s : String) -> String {
  let parts : Array[String] = []
  let mut pending_space = false
  for c in s {
    let is_space = c == ' ' || c == '\t' || c == '\n' || c == '\r'
    if is_space {
      pending_space = true
    } else {
      if pending_space && parts.length() > 0 {
        parts.push(" ")
      }
      pending_space = false
      parts.push("\{c}")
    }
  }
  parts.join("")
}

///|
/// `sha256(rule_id + "|" + normalize(snippet))`, lowercase hex.
///
/// Byte-compatible with the P0 baseline: for `JS001` + `eval` this yields
/// `cad6a9d402bd4d6c926a60f7d06d046c4fdf4b613dab5be32c2189e45cd3da31`.
pub fn make_fingerprint(rule_id : String, snippet : String) -> String {
  let input = rule_id + "|" + normalize_snippet(snippet)
  @bithash.hex_encode(@bithash.sha256_raw(@utf8.encode(input)))
}

///|
/// An inline suppression directive (`// sast-ignore` / `// sast-ignore-next-line`).
///
/// The accepted grammar after the directive name is
/// `[ids] [-- reason]`:
///
/// - no ids suppresses every rule on the target line;
/// - ids are rule ids separated by commas or whitespace (a leading `:` is
///   accepted for compatibility with the old `sast-ignore: JS001,JS003`
///   spelling);
/// - everything after `--` is a free-text reason, recorded with the
///   suppressed hit.
///
/// The old parser only recognized ids after `:` and split the rest on `,`,
/// so `sast-ignore-next-line MB002` produced NO ids (suppressed EVERY rule)
/// while `sast-ignore-next-line MB002: reason` read `reason` as the rule id
/// and suppressed nothing. Both are silent failures; the parser below makes
/// the first an explicit rule scope and leaves unknown ids to validation.
#derive(Debug, Eq)
pub(all) struct Suppression {
  line : Int32
  rule_ids : Array[String]
  /// Line carrying the directive itself (for warnings).
  directive_line : Int32
  /// The trimmed source line carrying the directive.
  directive : String
  /// Free-text reason after `--`, or "".
  reason : String
}

///|
fn parse_directive_tail(tail : String) -> (Array[String], String) {
  let reason_at = match tail.find("--") {
    Some(i) => i
    None => -1
  }
  let before = if reason_at >= 0 { tail[:reason_at].to_owned() } else { tail }
  let reason = if reason_at >= 0 {
    tail[reason_at + 2:].trim().to_owned()
  } else {
    ""
  }
  let mut body = before.trim().to_owned()
  if body.has_prefix(":") {
    body = body[1:].trim().to_owned()
  }
  let ids : Array[String] = []
  let normalized = body.replace_all(old=",", new=" ")
  for raw in normalized.split(" ") {
    let id = raw.trim().to_owned()
    if id.length() > 0 && !ids.contains(id) {
      ids.push(id)
    }
  }
  (ids, reason)
}

///|
/// Extract suppression directives from source text.
///
/// `// sast-ignore` suppresses findings on its own line,
/// `// sast-ignore-next-line` on the following line, and an optional
/// `[ids]` list limits the suppression to those rules. `-- reason` records
/// why the suppression exists. Rule-id validation happens in the scan
/// pipeline, where the active pack's ids are known.
pub fn parse_suppressions(text : String) -> Array[Suppression] {
  let out : Array[Suppression] = []
  let mut line_no : Int32 = 0
  for raw in text.split("\n") {
    line_no += 1
    let line = raw.to_owned()
    let at = match line.find("sast-ignore") {
      Some(i) => i
      None => continue
    }
    let rest = line[at:].to_owned()
    let next_directive = "sast-ignore-next-line"
    let same_directive = "sast-ignore"
    let (target, tail) = if rest.has_prefix(next_directive) {
      (line_no + 1, rest[next_directive.length():].to_owned())
    } else if rest.has_prefix(same_directive) {
      (line_no, rest[same_directive.length():].to_owned())
    } else {
      continue
    }
    let (ids, reason) = parse_directive_tail(tail)
    out.push({
      line: target,
      rule_ids: ids,
      directive_line: line_no,
      directive: line.trim().to_owned(),
      reason,
    })
  }
  out
}

///|
/// The directive that suppresses a hit, if any.
pub fn suppression_for(
  sups : Array[Suppression],
  line : Int32,
  rule_id : String,
) -> Suppression? {
  for s in sups {
    if s.line == line {
      if s.rule_ids.length() == 0 {
        return Some(s)
      }
      for id in s.rule_ids {
        if id == rule_id {
          return Some(s)
        }
      }
    }
  }
  None
}

///|
pub fn is_hit_suppressed(
  sups : Array[Suppression],
  line : Int32,
  rule_id : String,
) -> Bool {
  match suppression_for(sups, line, rule_id) {
    Some(_) => true
    None => false
  }
}

///|
fn cmp_str(a : String, b : String) -> Int32 {
  a[:].lexical_compare(b[:]).to_int()
}

///|
fn cmp_i32(a : Int32, b : Int32) -> Int32 {
  if a < b {
    -1
  } else if a > b {
    1
  } else {
    0
  }
}

///|
/// Total order over findings: path, line, column, rule_id, fingerprint.
fn compare_findings(a : @core.Finding, b : @core.Finding) -> Int32 {
  let by_path = cmp_str(a.primary.path, b.primary.path)
  if by_path != 0 {
    return by_path
  }
  let by_line = cmp_i32(a.primary.line, b.primary.line)
  if by_line != 0 {
    return by_line
  }
  let by_col = cmp_i32(a.primary.column, b.primary.column)
  if by_col != 0 {
    return by_col
  }
  let by_rule = cmp_str(a.rule_id, b.rule_id)
  if by_rule != 0 {
    return by_rule
  }
  cmp_str(a.fingerprint, b.fingerprint)
}

///|
/// Confidence implied by the optional taint verdict (P2-S4b).
///
/// - `NotApplicable` (taint off / not configured / rule not a sink) and
///   `Confirmed` keep the AST baseline `High`.
/// - `Unresolved` (a sink fed by an exported function's parameter with no
///   untrusted source in the file) is `Medium`: neither confirmed nor refuted,
///   and kept by `--taint strict`.
/// - `Sanitized` / `NoSource` are refuted flows, downgraded to `Low`.
///
/// Keeping `NotApplicable` at `High` is the safety invariant: before taint is
/// wired into the scan every hit is `NotApplicable`, so output is byte-for-byte
/// identical to the pre-taint analyzer.
pub fn confidence_from_taint(v : @core.TaintVerdict) -> @core.Confidence {
  match v {
    NotApplicable => @core.High
    Confirmed => @core.High
    Unresolved => @core.Medium
    Sanitized => @core.Low
    NoSource => @core.Low
  }
}

///|
/// Rank a confidence so two claims can be compared: `High` > `Medium` > `Low`.
fn confidence_rank(c : @core.Confidence) -> Int32 {
  match c {
    @core.High => 2
    @core.Medium => 1
    @core.Low => 0
  }
}

///|
/// True when `a` is a stronger claim than `b`.
///
/// The strength is the one the report shows: `High` is a claim the taint
/// analysis confirmed, `Low` is one it could not confirm.
fn stronger_confidence(a : @core.Confidence, b : @core.Confidence) -> Bool {
  confidence_rank(a) > confidence_rank(b)
}

///|
/// A verdict that a strict-mode scan prunes. `NotApplicable` is never weak:
/// absence of taint evidence must not remove a finding.
pub fn is_weak_verdict(v : @core.TaintVerdict) -> Bool {
  match v {
    Sanitized => true
    NoSource => true
    _ => false
  }
}

///|
/// Drop hits refuted by taint, for the `--taint strict` gate. Provided here as
/// a pure function so the pipeline decides *whether* to apply it while scoring
/// owns *what* counts as weak. With all hits `NotApplicable` this is identity.
pub fn prune_by_taint(hits : Array[@core.RawHit]) -> Array[@core.RawHit] {
  let kept : Array[@core.RawHit] = []
  for h in hits {
    if !is_weak_verdict(h.taint) {
      kept.push(h)
    }
  }
  kept
}

///|
/// Convert one raw hit into a finding (fingerprint and confidence computed here).
pub fn finding_from_hit(h : @core.RawHit) -> @core.Finding {
  {
    rule_id: h.rule_id,
    severity: h.severity,
    confidence: confidence_from_taint(h.taint),
    cwe: h.cwe,
    owasp: h.owasp,
    primary: h.primary,
    related: [],
    message: h.message,
    snippet: h.snippet,
    fingerprint: make_fingerprint(h.rule_id, h.snippet),
    baseline_state: NotCompared,
    taint_verdict: h.taint,
    taint_reason: "",
    taint_detail: "",
  }
}

///|
/// Sort findings into the canonical total order and drop duplicates.
///
/// Dedupe is per `(path, fingerprint)`: the same snippet in two files is two
/// defects, repeated matches inside one file collapse to one. `raw_hits` is
/// carried through so reports can show pre-dedupe volume.
///
/// The one that survives a group is its **strongest claim**: when a file holds
/// several matches of one rule and the taint analysis confirmed one of them,
/// that one represents the file. Without this the representative is the first
/// match in the file, so a file whose first match the analysis could not
/// confirm reports the weaker claim and drops the confirmed one. Ties keep the
/// first in the canonical order, so the default output -- where every verdict
/// is the same, because the analysis is off -- does not move.
pub fn finalize_findings(
  findings : Array[@core.Finding],
  raw_hits : Int32,
) -> @core.ScanResult {
  findings.mut_view().sort_by(compare_findings)
  let index : Map[String, Int32] = Map([])
  let unique : Array[@core.Finding] = []
  for f in findings {
    let key = f.primary.path + "\u{0}" + f.fingerprint
    match index.get(key) {
      None => {
        index.set(key, unique.length())
        unique.push(f)
      }
      Some(i) =>
        if stronger_confidence(f.confidence, unique[i].confidence) {
          unique[i] = f
        }
    }
  }
  // A replacement can move a finding down the file, so the canonical order is
  // restored after the groups are resolved.
  unique.mut_view().sort_by(compare_findings)
  {
    findings: unique,
    warnings: [],
    skipped_files: [],
    stats: {
      files_scanned: 0,
      files_skipped: 0,
      bytes_scanned: 0,
      raw_hits,
      duration_ms: 0,
    },
    refuted_findings: [],
    suppressed_findings: [],
    baseline_suppressed: 0,
  }
}

///|
/// Convert raw hits into a `ScanResult`: apply suppressions, compute
/// fingerprints, then sort and dedupe.
pub fn finalize_with(
  hits : Array[@core.RawHit],
  suppressions : Array[Suppression],
) -> @core.ScanResult {
  let findings : Array[@core.Finding] = []
  let suppressed : Array[@core.SuppressedFinding] = []
  for h in hits {
    match suppression_for(suppressions, h.primary.line, h.rule_id) {
      Some(s) =>
        suppressed.push({
          rule_id: h.rule_id,
          severity: h.severity,
          primary: h.primary,
          directive: s.directive,
          reason: s.reason,
        })
      None => findings.push(finding_from_hit(h))
    }
  }
  let result = finalize_findings(findings, hits.length().to_int())
  { ..result, suppressed_findings: suppressed, }
}

///|
/// `finalize_with` without suppressions.
pub fn finalize(hits : Array[@core.RawHit]) -> @core.ScanResult {
  finalize_with(hits, [])
}
