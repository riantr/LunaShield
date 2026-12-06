// P2-S4b-2: intra-function taint confirmation.
//
// This is a deliberately small, explainable v0: given a rule hit that the
// manifest declares as a sink, look for a user-controlled source *inside the
// same function*, in source order before the sink, whose value (by variable
// name) reaches the sink argument, and check whether a sanitizer sits between
// them. It is an approximation, not dataflow: no CFG, no path sensitivity, no
// inter-procedural reasoning (see P2_污点接口设计.md §1).
//
// The most important invariant is unchanged from S4a: a rule that is not a
// sink, a missing tree, or a language block without sources always yields
// `NotApplicable`, so an unfinished or partially configured analysis can never
// prune a finding by accident.

///|
fn contains_substring(text : String, needle : String) -> Bool {
  match text.find(needle) {
    Some(_) => true
    None => false
  }
}

///|
fn is_ident_char(c : Char) -> Bool {
  ('a' <= c && c <= 'z') ||
  ('A' <= c && c <= 'Z') ||
  ('0' <= c && c <= '9') ||
  c == '_' ||
  c == '$'
}

///|
/// Extract ASCII identifier tokens in source order, deduplicated.
/// Used for the "same variable name" approximation: a source bound to `x`
/// reaches a sink argument that mentions `x`.
fn identifiers(text : String) -> Array[String] {
  let out : Array[String] = []
  let mut acc = ""
  let mut active = false
  for c in text {
    if is_ident_char(c) {
      acc = acc + "\{c}"
      active = true
    } else if active {
      out.push(acc)
      acc = ""
      active = false
    }
  }
  if active {
    out.push(acc)
  }
  let uniq : Array[String] = []
  for token in out {
    if !uniq.contains(token) {
      uniq.push(token)
    }
  }
  uniq
}

///|
fn simple_identifier(text : String) -> Bool {
  let tokens = identifiers(text)
  tokens.length() == 1 && tokens[0] == text
}

///|
fn intersects(a : Array[String], b : Array[String]) -> Bool {
  for x in a {
    for y in b {
      if x == y {
        return true
      }
    }
  }
  false
}

///|
fn is_function_kind(kind : String) -> Bool {
  contains_substring(kind, "function") ||
  contains_substring(kind, "method") ||
  kind == "arrow_function" ||
  kind == "lambda_expression" ||
  kind == "constructor_declaration"
}

///|
fn is_call_kind(kind : String) -> Bool {
  contains_substring(kind, "call") ||
  kind == "method_invocation" ||
  kind == "object_creation_expression" ||
  kind == "new_expression"
}

///|
/// The call/assignment statement that owns the primary capture. `primary` is
/// usually the callee identifier (smallest capture index), so walking up to the
/// enclosing call gives us a byte range that also covers inline sources such
/// as `eval(req.query.x)`.
fn sink_statement(node : @treesitter.Node) -> @treesitter.Node {
  let kind = node.kind()
  if is_call_kind(kind) || contains_substring(kind, "assignment") {
    node
  } else {
    match node.parent() {
      Some(parent) => sink_statement(parent)
      None => node
    }
  }
}

///|
/// Nearest enclosing function (or the root when the sink is at top level).
fn enclosing_function(node : @treesitter.Node) -> @treesitter.Node {
  if is_function_kind(node.kind()) {
    node
  } else {
    match node.parent() {
      Some(parent) => enclosing_function(parent)
      None => node
    }
  }
}

///|
/// Variable a source expression is bound to, if the declaration/assignment is
/// visible in the tree. Falls back to the first identifier inside the source
/// text (`req.query.x` -> `req`) so that inline sources such as
/// `eval(req.query.x)` can still be matched against the sink argument.
fn bound_variable(node : @treesitter.Node, source : Bytes) -> String {
  let text = @parser.text_of_node(node, source)
  let mut cur = node.parent()
  let mut depth = 0
  while depth < 4 {
    match cur {
      None => break
      Some(ancestor) => {
        let kind = ancestor.kind()
        if contains_substring(kind, "declarator") ||
          contains_substring(kind, "assignment") {
          for field in ["name", "left"] {
            match ancestor.child_by_field_name(field) {
              Some(target) => {
                let name = @parser.text_of_node(target, source)
                if simple_identifier(name) {
                  return name
                }
              }
              None => ()
            }
          }
          return ""
        }
        cur = ancestor.parent()
        depth += 1
      }
    }
  }
  let tokens = identifiers(text)
  if tokens.length() > 0 {
    tokens[0]
  } else {
    ""
  }
}

///|
/// One source occurrence found inside the enclosing function.
priv struct SourceEvent {
  loc : @core.SourceLoc
  start : Int32
  end : Int32
  name : String
  bound : String
  tokens : Array[String]
}

///|
/// One sanitizer call found inside the enclosing function.
priv struct SanitizerEvent {
  loc : @core.SourceLoc
  start : Int32
  end : Int32
  name : String
  tokens : Array[String]
}

///|
/// The child of a node that the first of these fields names.
fn child_by_fields(
  node : @treesitter.Node,
  fields : Array[String],
) -> @treesitter.Node? {
  for field in fields {
    match node.child_by_field_name(field) {
      Some(target) => return Some(target)
      None => ()
    }
  }
  None
}

///|
/// The first direct child whose kind contains the needle.
fn first_child_with_kind(
  node : @treesitter.Node,
  needle : String,
) -> @treesitter.Node? {
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) =>
        if contains_substring(child.kind(), needle) {
          return Some(child)
        }
      None => ()
    }
    i += 1
  }
  None
}

///|
/// The variable a node names, if it names exactly one.
///
/// The name is often not a bare identifier in the text: a C declarator is
/// `*name` or `**name`, and the pointers are part of the declaration, not
/// of the name. The identifiers of the text are taken, and a node that names
/// more than one thing is not a name.
fn single_name(text : String) -> String {
  let ids = identifiers(text)
  if ids.length() == 1 {
    ids[0]
  } else {
    ""
  }
}

///|
/// The variable an assignment binds, if it binds a plain name.
///
/// The grammars name the two sides differently: `left`/`right` for an
/// assignment expression, `name`/`value` for a declarator, `declarator`/
/// `value` for a C initialiser. The MoonBit grammar has no fields at all --
/// `let x = e` is a flat `let_expression` whose name is a PATTERN -- so the
/// name is the first identifier or pattern child.
fn assignment_target(node : @treesitter.Node, source : Bytes) -> String {
  let target = match child_by_fields(node, ["left", "name", "declarator"]) {
    Some(found) => Some(found)
    None =>
      match first_child_with_kind(node, "identifier") {
        Some(found) => Some(found)
        None => first_child_with_kind(node, "pattern")
      }
  }
  match target {
    None => ""
    Some(found) => single_name(@parser.text_of_node(found, source))
  }
}

///|
/// The value an assignment binds, as text.
///
/// The value is the LAST child of the node: the grammars put it last, and
/// the MoonBit one puts a type annotation BEFORE it, so "the last child" is
/// the value and not the type.
fn assignment_value(node : @treesitter.Node, source : Bytes) -> String {
  let value = match child_by_fields(node, ["right", "value"]) {
    Some(found) => Some(found)
    None => {
      let count = node.child_count()
      if count == 0 {
        None
      } else {
        node.child(count - 1)
      }
    }
  }
  match value {
    None => ""
    Some(found) => @parser.text_of_node(found, source)
  }
}

///|
/// The variables the function assigns FROM one of its parameters.
///
/// The analysis binds a source to the variable it is assigned to, and that
/// is one hop. A parameter needs the same hop: `command = user` makes
/// `command` another name for the caller's value, and without the hop the
/// parameter never reaches a sink that names the copy.
fn collect_aliases(
  node : @treesitter.Node,
  source : Bytes,
  param_names : Array[String],
  out : Array[String],
) -> Unit {
  let kind = node.kind()
  if kind == "value_definition" ||
    kind == "let_expression" ||
    kind == "let_mut_expression" ||
    contains_substring(kind, "assignment") ||
    contains_substring(kind, "declarator") {
    let value = assignment_value(node, source)
    if value.length() > 0 && intersects(identifiers(value), param_names) {
      let target = assignment_target(node, source)
      if target.length() > 0 && !out.contains(target) {
        out.push(target)
      }
    }
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => collect_aliases(child, source, param_names, out)
      None => ()
    }
    i += 1
  }
}

///|
/// Walk the function subtree in source order (pre-order DFS) and collect the
/// events that matter for the approximation.
fn collect_events(
  node : @treesitter.Node,
  lang : LanguageTaint,
  parsed : @parser.ParsedFile,
  sources : Array[SourceEvent],
  sanitizers : Array[SanitizerEvent],
) -> Unit {
  let text = @parser.text_of_node(node, parsed.source)
  let kind = node.kind()
  for rule in lang.sources {
    if kind == rule.node_kind &&
      (
        rule.text_contains.length() == 0 ||
        contains_substring(text, rule.text_contains)
      ) {
      sources.push({
        loc: @parser.loc_of_node(parsed.path, node),
        start: node.start_byte(),
        end: node.end_byte(),
        name: rule.name,
        bound: bound_variable(node, parsed.source),
        tokens: identifiers(text),
      })
      break
    }
  }
  if is_call_kind(kind) {
    for rule in lang.sanitizers {
      if contains_substring(text, rule.callee_contains) {
        sanitizers.push({
          loc: @parser.loc_of_node(parsed.path, node),
          start: node.start_byte(),
          end: node.end_byte(),
          name: rule.name,
          tokens: identifiers(text),
        })
        break
      }
    }
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => collect_events(child, lang, parsed, sources, sanitizers)
      None => ()
    }
    i += 1
  }
}

///|
/// The parameter list of the enclosing function, if it has one.
///
/// The list is the FIRST node whose kind names VALUE parameters --
/// `parameters` (Python, MoonBit), `formal_parameters` (JavaScript, Java,
/// TypeScript), `parameter_list` (C, C++, Go) -- and the search stops at the
/// first one, because a parameter LIST always comes before the parameters
/// inside it. The search is bounded to the signature: a function's own list
/// precedes every lambda and nested function in its body.
///
/// A list of TYPE parameters (`type_parameters`, `template_parameters`) also
/// names parameters, and it comes FIRST in the signature -- so it has to be
/// skipped, or a generic function's value parameters are never seen.
/// MEASURED: `fn f[T](u : T) { let c = u; @process.run(c, args=[]) }` was
/// read as a value the function built, and the parameter never reached the
/// sink.
fn find_parameter_list(
  node : @treesitter.Node,
  depth : Int32,
) -> @treesitter.Node? {
  if depth > 4 {
    return None
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => {
        let kind = child.kind()
        if contains_substring(kind, "parameter") &&
          !contains_substring(kind, "type_parameter") &&
          !contains_substring(kind, "template_parameter") {
          return Some(child)
        }
        match find_parameter_list(child, depth + 1) {
          Some(found) => return Some(found)
          None => ()
        }
      }
      None => ()
    }
    i += 1
  }
  None
}

///|
/// The parameters of the function the sink sits in, as a source event.
///
/// A value that ENTERS a function from outside is untrusted by definition:
/// the caller supplied it, and the callee did not choose it. The analysis
/// is intra-function, so it cannot see where a parameter came from, and a
/// parameter whose NAME the source list does not know was invisible to it --
/// which turned a real finding into a false negative.
///
/// MEASURED: `def handle(user): command = user; eval(command)` reported
/// NOTHING under `--taint strict`, while the same code with the parameter
/// named `user_input` reported the finding. The difference between a true
/// positive and a false negative was the spelling of a parameter.
///
/// The identifiers of the WHOLE list are used, so a parameter whose name
/// collides with a type in the signature is also a source. That errs towards
/// KEEPING a finding, which is the safe direction for a mode whose job is
/// to prune.
fn parameter_source(
  scope : @treesitter.Node,
  parsed : @parser.ParsedFile,
) -> SourceEvent? {
  // The scope is the ROOT when the sink is at the top level: there is no
  // function, and a search from the root would find some NESTED function's
  // parameters instead.
  if scope.parent() is None {
    return None
  }
  match find_parameter_list(scope, 0) {
    None => None
    Some(list) => {
      let text = @parser.text_of_node(list, parsed.source)
      let names = identifiers(text)
      let aliases : Array[String] = []
      collect_aliases(scope, parsed.source, names, aliases)
      let tokens = names.copy()
      for copy_name in aliases {
        if !tokens.contains(copy_name) {
          tokens.push(copy_name)
        }
      }
      Some({
        loc: @parser.loc_of_node(parsed.path, list),
        start: list.start_byte(),
        end: list.end_byte(),
        name: "parameter",
        bound: if aliases.is_empty() {
          ""
        } else {
          aliases[0]
        },
        tokens,
      })
    }
  }
}

///|
/// Confirm (or refute) one hit using the taint manifest of its language.
///
/// - `NotApplicable` -> no language block, no tree, or rule is not a sink.
/// - `Confirmed`     -> source reaches the sink argument un-sanitized.
/// - `Sanitized`     -> a sanitizer sits between the reaching source and sink.
/// - `NoSource`      -> no source reaches the sink argument in this function.
pub fn analyze(
  parsed : @parser.ParsedFile,
  hit : @core.RawHit,
  lang : LanguageTaint,
) -> TaintResult {
  let sink = match sink_for(lang, hit.rule_id) {
    None =>
      return no_opinion(
        "rule '\{hit.rule_id}' is not a taint sink for '\{lang.language}'",
      )
    Some(found) => found
  }
  let tree = match parsed.tree {
    None => return no_opinion("no syntax tree available for taint analysis")
    Some(found) => found
  }
  let sink_node = match
    tree
    .root_node()
    .descendant_for_byte_range(
      hit.primary.byte_offset,
      hit.primary.byte_offset + 1,
    ) {
    None => return no_opinion("sink node not found in syntax tree")
    Some(found) => found
  }
  let scope = enclosing_function(sink_node)
  let sources : Array[SourceEvent] = []
  let sanitizers : Array[SanitizerEvent] = []
  collect_events(scope, lang, parsed, sources, sanitizers)
  // The parameters are added LAST, so a source inside the body still comes
  // first in `reaching` and the sanitizer logic keeps the order it had.
  match parameter_source(scope, parsed) {
    Some(event) => sources.push(event)
    None => ()
  }

  let sink_arg = if sink.capture.length() == 0 {
    hit.snippet
  } else {
    match hit.captures.get(sink.capture) {
      Some(value) => value
      None => hit.snippet
    }
  }
  let sink_tokens = identifiers(sink_arg)
  let sink_end = sink_statement(sink_node).end_byte()

  // A source reaches the sink when it sits inside the same function before the
  // end of the sink statement (inline sources are nested in the sink argument,
  // so their start byte is still below `sink_end`) and its names intersect the
  // sink argument's identifiers (the "same variable name" approximation).
  let reaching : Array[SourceEvent] = []
  for source in sources {
    if source.start >= sink_end {
      continue
    }
    let names : Array[String] = []
    if source.bound.length() > 0 {
      names.push(source.bound)
    }
    for token in source.tokens {
      names.push(token)
    }
    if intersects(names, sink_tokens) {
      reaching.push(source)
    }
  }

  if reaching.length() == 0 {
    return {
      verdict: NoSource,
      source: None,
      sanitizer: None,
      detail: "no taint source reaches '\{sink_arg}' for rule '\{hit.rule_id}'",
    }
  }

  // A sanitizer neutralizes a reaching source when it mentions the same name
  // and either wraps the source (`escapeHtml(req.query.x)`) or appears after
  // it but before the sink (`const x = src; eval(escapeHtml(x))`). Both are
  // source-order facts, so they fit the v0 approximation.
  let first = reaching[0]
  let names : Array[String] = []
  if first.bound.length() > 0 {
    names.push(first.bound)
  }
  for token in first.tokens {
    names.push(token)
  }
  for san in sanitizers {
    let wraps = san.start <= first.start && san.end >= first.end
    let follows = san.start >= first.end && san.end <= sink_end
    if (wraps || follows) && intersects(san.tokens, names) {
      return {
        verdict: Sanitized,
        source: Some(first.loc),
        sanitizer: Some(san.loc),
        detail: "sanitizer '\{san.name}' neutralizes source '\{first.name}' before rule '\{hit.rule_id}'",
      }
    }
  }

  {
    verdict: Confirmed,
    source: Some(first.loc),
    sanitizer: None,
    detail: "source '\{first.name}' reaches '\{sink_arg}' for rule '\{hit.rule_id}'",
  }
}

///|
/// Convenience wrapper used by the orchestrator: resolve the language block first,
/// and treat "language not configured" as no opinion.
pub fn analyze_with_spec(
  parsed : @parser.ParsedFile,
  hit : @core.RawHit,
  spec : TaintSpec,
) -> TaintResult {
  match for_language(spec, parsed.language) {
    None =>
      no_opinion("no taint configuration for language '\{parsed.language}'")
    Some(lang) => analyze(parsed, hit, lang)
  }
}
