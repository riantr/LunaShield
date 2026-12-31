// Manifest loading, validation and lookup. Validation is strict on purpose: a
// typo in a sink's rule id would silently disable taint for that rule, which is
// exactly the class of bug rules-validate exists to prevent.

///|
pub suberror TaintSpecError {
  TaintSpecError(message~ : String)
}

///|
/// Parse `taint.json` content.
pub fn parse_spec(value : @json.Json) -> TaintSpec raise TaintSpecError {
  @json.from_json(value) catch {
    e => raise TaintSpecError(message="taint spec is not valid: \{e}")
  }
}

///|
/// Language block for `language`, if configured.
pub fn for_language(spec : TaintSpec, language : String) -> LanguageTaint? {
  for l in spec.languages {
    if l.language == language {
      return Some(l)
    }
  }
  None
}

///|
/// Sink declaration for a rule id inside one language block.
pub fn sink_for(lang : LanguageTaint, rule_id : String) -> SinkRule? {
  for s in lang.sinks {
    if s.rule_id == rule_id {
      return Some(s)
    }
  }
  None
}

///|
/// Languages covered by the manifest, in declaration order.
pub fn supported_languages(spec : TaintSpec) -> Array[String] {
  spec.languages.map(fn(l) { l.language })
}

///|
fn contains_string(items : Array[String], value : String) -> Bool {
  for i in items {
    if i == value {
      return true
    }
  }
  false
}

///|
/// Merge two source lists by name: an entry in `extra` replaces a base entry
/// with the same name, and new names are appended. The result is one list
/// with no duplicate names, so `validate_spec` accepts it.
fn merge_sources(
  base : Array[TaintSourceRule],
  extra : Array[TaintSourceRule],
) -> Array[TaintSourceRule] {
  let out : Array[TaintSourceRule] = []
  for b in base {
    let mut replaced = false
    for e in extra {
      if e.name == b.name {
        replaced = true
      }
    }
    if !replaced {
      out.push(b)
    }
  }
  for e in extra {
    out.push(e)
  }
  out
}

///|
/// Merge two sanitizer lists by name (extra wins on a duplicate name).
fn merge_sanitizers(
  base : Array[SanitizerRule],
  extra : Array[SanitizerRule],
) -> Array[SanitizerRule] {
  let out : Array[SanitizerRule] = []
  for b in base {
    let mut replaced = false
    for e in extra {
      if e.name == b.name {
        replaced = true
      }
    }
    if !replaced {
      out.push(b)
    }
  }
  for e in extra {
    out.push(e)
  }
  out
}

///|
/// Merge two sink lists by rule id (extra wins on a duplicate rule id).
fn merge_sinks(
  base : Array[SinkRule],
  extra : Array[SinkRule],
) -> Array[SinkRule] {
  let out : Array[SinkRule] = []
  for b in base {
    let mut replaced = false
    for e in extra {
      if e.rule_id == b.rule_id {
        replaced = true
      }
    }
    if !replaced {
      out.push(b)
    }
  }
  for e in extra {
    out.push(e)
  }
  out
}

///|
/// Merge an EXTRA taint manifest over a base one.
///
/// This is what `--taint-extra` runs: a repository declares its own guard
/// functions (`sanitizers`), trust classes or sinks without forking the
/// official `taint.json`. Entries from `extra` are added to the block of the
/// same language; a block for a language the base does not name is appended
/// whole. A duplicate name / rule id is REPLACED by the extra entry, so a
/// repository can also override a built-in trust class.
pub fn merge_spec(base : TaintSpec, extra : TaintSpec) -> TaintSpec {
  let out : Array[LanguageTaint] = []
  for bl in base.languages {
    match for_language(extra, bl.language) {
      Some(el) =>
        out.push({
          language: bl.language,
          sources: merge_sources(bl.sources, el.sources),
          sanitizers: merge_sanitizers(bl.sanitizers, el.sanitizers),
          sinks: merge_sinks(bl.sinks, el.sinks),
          exported_param_trust: match el.exported_param_trust {
            Some(v) => Some(v)
            None => bl.exported_param_trust
          },
        })
      None => out.push(bl)
    }
  }
  for el in extra.languages {
    if for_language(base, el.language) is None {
      out.push(el)
    }
  }
  { version: base.version, languages: out, }
}

///|
/// Structural validation.
///
/// `rule_ids` is the set of rule ids in the same pack: a sink pointing at a
/// non-existent rule is an error, because taint would never run for it.
pub fn validate_spec(
  spec : TaintSpec,
  rule_ids : Array[String],
) -> Unit raise TaintSpecError {
  guard spec.version.length() > 0 else {
    raise TaintSpecError(message="taint.json: 'version' must not be empty")
  }
  guard spec.languages.length() > 0 else {
    raise TaintSpecError(message="taint.json: 'languages' must not be empty")
  }
  let seen_languages : Array[String] = []
  for lang in spec.languages {
    let label = if lang.language.length() == 0 {
      "<unnamed>"
    } else {
      lang.language
    }
    guard lang.language.length() > 0 else {
      raise TaintSpecError(
        message="taint.json: language entry without 'language'",
      )
    }
    guard !contains_string(seen_languages, lang.language) else {
      raise TaintSpecError(message="taint.json: duplicate language '\{label}'")
    }
    seen_languages.push(lang.language)
    let seen_sources : Array[String] = []
    for s in lang.sources {
      guard s.name.length() > 0 else {
        raise TaintSpecError(
          message="taint.json: \{label}: source without 'name'",
        )
      }
      guard s.node_kind.length() > 0 else {
        raise TaintSpecError(
          message="taint.json: \{label}: source '\{s.name}' without 'node_kind'",
        )
      }
      // The trust class is a WORD the analysis branches on, so a typo in it
      // would silently mean something else: "Operator" would read as
      // untrusted, and an unknown word would read as the default. That is the
      // same silent-disable this file exists to prevent, so it is an error.
      match s.trust {
        None => ()
        Some(value) =>
          if !contains_string([TRUST_UNTRUSTED, TRUST_OPERATOR], value) {
            raise TaintSpecError(
              message="taint.json: \{label}: source '\{s.name}' has an unknown trust '\{value}'",
            )
          }
      }
      guard !contains_string(seen_sources, s.name) else {
        raise TaintSpecError(
          message="taint.json: \{label}: duplicate source name '\{s.name}'",
        )
      }
      seen_sources.push(s.name)
    }
    match lang.exported_param_trust {
      None => ()
      Some(value) =>
        if !contains_string(
            [TRUST_UNKNOWN, TRUST_OPERATOR, TRUST_UNTRUSTED],
            value,
          ) {
          raise TaintSpecError(
            message="taint.json: \{label}: unknown exported_param_trust '\{value}'",
          )
        }
    }
    let seen_sanitizers : Array[String] = []
    for t in lang.sanitizers {
      guard t.name.length() > 0 else {
        raise TaintSpecError(
          message="taint.json: \{label}: sanitizer without 'name'",
        )
      }
      guard t.callee_contains.length() > 0 else {
        raise TaintSpecError(
          message="taint.json: \{label}: sanitizer '\{t.name}' without 'callee_contains'",
        )
      }
      guard !contains_string(seen_sanitizers, t.name) else {
        raise TaintSpecError(
          message="taint.json: \{label}: duplicate sanitizer name '\{t.name}'",
        )
      }
      seen_sanitizers.push(t.name)
    }
    let seen_sinks : Array[String] = []
    for k in lang.sinks {
      guard k.rule_id.length() > 0 else {
        raise TaintSpecError(
          message="taint.json: \{label}: sink without 'rule_id'",
        )
      }
      guard contains_string(rule_ids, k.rule_id) else {
        raise TaintSpecError(
          message="taint.json: \{label}: sink references unknown rule '\{k.rule_id}'",
        )
      }
      // A sink's trust says WHAT a source has to be for it to be confirmed:
      // `any` takes the default, `untrusted` refuses the operator's value.
      // An unknown word would read as `any`, which is the looser of the two,
      // so a typo here would loosen the rule without anyone noticing.
      match k.trust {
        None => ()
        Some(value) =>
          if !contains_string([SINK_ANY, TRUST_UNTRUSTED], value) {
            raise TaintSpecError(
              message="taint.json: \{label}: sink for rule '\{k.rule_id}' has an unknown trust '\{value}'",
            )
          }
      }
      guard !contains_string(seen_sinks, k.rule_id) else {
        raise TaintSpecError(
          message="taint.json: \{label}: duplicate sink for rule '\{k.rule_id}'",
        )
      }
      seen_sinks.push(k.rule_id)
    }
  }
}
