// Query execution: compile one Query per rule, walk matches, evaluate the fixed
// host-side predicate set, and emit RawHits. Grammar failures never abort a scan.

///|
/// A rule that could not run (query failed to compile). Reported per file so the
/// CLI can surface it without aborting the scan.
#derive(Debug, Eq)
pub(all) struct RuleFailure {
  rule_id : String
  message : String
}

///|
/// Output of running every applicable rule against one parsed file.
pub struct RunResult {
  hits : Array[@core.RawHit]
  failures : Array[RuleFailure]
}

///|
fn contains_substring(text : String, needle : String) -> Bool {
  match text.find(needle) {
    Some(_) => true
    None => false
  }
}

///|
/// Fold ASCII uppercase on both sides. Locale-independent by design: rule
/// packs must produce the same findings on every target, and String::to_lower
/// leaves non-ASCII code units untouched.
fn lowercase_ascii(text : String) -> String {
  text.to_lower()
}

///|
/// Evaluate one host-side predicate against a captured node's source text.
pub fn eval_predicate(p : @rule.PredicateSpec, text : String) -> Bool {
  match p.kind {
    @rule.TextEquals => text == p.value
    @rule.TextNotEquals => text != p.value
    @rule.HasPrefix => text.has_prefix(p.value)
    @rule.NotHasPrefix => !text.has_prefix(p.value)
    @rule.HasSuffix => text.has_suffix(p.value)
    @rule.NotHasSuffix => !text.has_suffix(p.value)
    @rule.Contains => contains_substring(text, p.value)
    @rule.NotContains => !contains_substring(text, p.value)
    @rule.TextEqualsIgnoreCase =>
      lowercase_ascii(text) == lowercase_ascii(p.value)
    @rule.TextNotEqualsIgnoreCase =>
      lowercase_ascii(text) != lowercase_ascii(p.value)
    @rule.HasPrefixIgnoreCase =>
      lowercase_ascii(text).has_prefix(lowercase_ascii(p.value))
    @rule.NotHasPrefixIgnoreCase =>
      !lowercase_ascii(text).has_prefix(lowercase_ascii(p.value))
    @rule.HasSuffixIgnoreCase =>
      lowercase_ascii(text).has_suffix(lowercase_ascii(p.value))
    @rule.NotHasSuffixIgnoreCase =>
      !lowercase_ascii(text).has_suffix(lowercase_ascii(p.value))
    @rule.ContainsIgnoreCase =>
      contains_substring(lowercase_ascii(text), lowercase_ascii(p.value))
    @rule.NotContainsIgnoreCase =>
      !contains_substring(lowercase_ascii(text), lowercase_ascii(p.value))
  }
}

///|
/// All predicates must pass. A predicate whose capture is absent from the match
/// fails closed (no finding): rules-validate guarantees the capture exists in the
/// query, so a miss here means this particular match did not bind it.
pub fn eval_predicates(
  preds : Array[@rule.PredicateSpec],
  captures : Map[String, String],
) -> Bool {
  for p in preds {
    let text = match captures.get(p.capture) {
      Some(t) => t
      None => return false
    }
    if !eval_predicate(p, text) {
      return false
    }
  }
  true
}

///|
/// Local string constants of one function scope (or the file root).
///
/// A rule's `not_has_prefix "\""` predicate checks the CAPTURE's text. When
/// the capture is a local variable bound to a string literal -- `let path =
/// "/safe"; @fs.read_file(path)` -- the text is the variable name, not the
/// literal, so the predicate passed and every constant-in-a-variable produced
/// a false positive. Folding the local binding restores what the predicate
/// was asking: the value is a literal, not an untrusted expression.
priv struct ConstScope {
  values : Map[String, String]
  starts : Map[String, Int32]
  invalid : Map[String, Bool]
}

///|
fn is_ascii_ident_char(c : Char) -> Bool {
  ('a' <= c && c <= 'z') ||
  ('A' <= c && c <= 'Z') ||
  ('0' <= c && c <= '9') ||
  c == '_' ||
  c == '$'
}

///|
/// The text as one bare identifier, or "" when it is anything else.
fn const_identifier(text : String) -> String {
  let t = text.trim().to_owned()
  if t.length() == 0 {
    return ""
  }
  for c in t {
    if !is_ascii_ident_char(c) {
      return ""
    }
  }
  t
}

///|
fn const_is_function_kind(kind : String) -> Bool {
  contains_substring(kind, "function") ||
  contains_substring(kind, "method") ||
  kind == "arrow_function" ||
  kind == "lambda_expression" ||
  kind == "constructor_declaration"
}

///|
fn const_scope_key(node : @treesitter.Node) -> String {
  node.start_byte().to_string() +
  ":" +
  node.end_byte().to_string() +
  ":" +
  node.kind()
}

///|
/// The scope key of the nearest function (or the root) containing `node`.
fn const_scope_of(node : @treesitter.Node) -> String {
  let mut cur = node
  while true {
    if const_is_function_kind(cur.kind()) || cur.parent() is None {
      return const_scope_key(cur)
    }
    cur = cur.parent().unwrap()
  }
  const_scope_key(node)
}

///|
fn const_binding_kind(kind : String) -> Bool {
  kind == "assignment" ||
  kind == "augmented_assignment" ||
  kind == "assignment_expression" ||
  kind == "let_expression" ||
  kind == "let_mut_expression" ||
  kind == "value_definition" ||
  kind == "const_definition" ||
  kind == "let_declaration" ||
  kind == "variable_declarator" ||
  kind == "init_declarator" ||
  kind == "short_var_declaration"
}

///|
fn const_child_text(node : @treesitter.Node, source : Bytes) -> String {
  @parser.text_of_node(node, source)
}

///|
/// The target/value pair of a binding node, when both are recognizable.
fn const_binding_parts(
  node : @treesitter.Node,
  source : Bytes,
) -> (String, String) {
  let mut target = ""
  let fields : Array[String] = ["left", "name", "declarator", "pattern"]
  for field in fields {
    match node.child_by_field_name(field) {
      Some(child) => {
        target = const_identifier(const_child_text(child, source))
        if target.length() > 0 {
          break
        }
      }
      None => ()
    }
  }
  if target.length() == 0 {
    let count = node.child_count()
    let mut i = 0
    while i < count {
      match node.child(i) {
        Some(child) => {
          let kind = child.kind()
          if contains_substring(kind, "identifier") || kind == "pattern" {
            target = const_identifier(const_child_text(child, source))
            if target.length() > 0 {
              break
            }
          }
        }
        None => ()
      }
      i += 1
    }
  }
  if target.length() == 0 {
    return ("", "")
  }
  let mut value = ""
  for field in ["right", "value"] {
    match node.child_by_field_name(field) {
      Some(child) => {
        value = const_child_text(child, source)
        break
      }
      None => ()
    }
  }
  if value.length() == 0 {
    let kind = node.kind()
    if kind == "let_expression" ||
      kind == "let_mut_expression" ||
      kind == "value_definition" ||
      kind == "const_definition" {
      let count = node.child_count()
      if count > 0 {
        match node.child(count - 1) {
          Some(child) => value = const_child_text(child, source)
          None => ()
        }
      }
    }
  }
  (target, value)
}

///|
/// A string-literal value, normalized so its outer quote is `"` (the prefix
/// the rule predicates test for). `None` for anything that is not a plain
/// literal: an expression, a template with interpolation, a number.
fn const_string_literal(text : String) -> String? {
  let t = text.trim().to_owned()
  let n = t.length()
  if n < 2 {
    return None
  }
  let first = t[0]
  if (first != '"' && first != '\'' && first != '`') || t[n - 1] != first {
    return None
  }
  if first == '`' && contains_substring(t, "${") {
    return None
  }
  Some("\"" + t[1:n - 1].to_owned() + "\"")
}

///|
fn const_record_binding(
  node : @treesitter.Node,
  source : Bytes,
  scopes : Map[String, ConstScope],
) -> Unit {
  let (name, value_text) = const_binding_parts(node, source)
  if name.length() == 0 {
    return
  }
  let key = const_scope_of(node)
  let scope = match scopes.get(key) {
    Some(s) => s
    None => {
      let s : ConstScope = {
        values: Map([]),
        starts: Map([]),
        invalid: Map([]),
      }
      scopes.set(key, s)
      s
    }
  }
  match scope.invalid.get(name) {
    Some(_) => return
    None => ()
  }
  match const_string_literal(value_text) {
    None => scope.invalid.set(name, true)
    Some(literal) =>
      match scope.values.get(name) {
        Some(previous) =>
          if previous != literal {
            scope.invalid.set(name, true)
          }
        None => {
          scope.values.set(name, literal)
          scope.starts.set(name, node.start_byte())
        }
      }
  }
}

///|
fn const_collect(
  node : @treesitter.Node,
  source : Bytes,
  scopes : Map[String, ConstScope],
) -> Unit {
  if const_binding_kind(node.kind()) {
    const_record_binding(node, source, scopes)
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => const_collect(child, source, scopes)
      None => ()
    }
    i += 1
  }
}

///|
fn collect_const_scopes(
  root : @treesitter.Node,
  source : Bytes,
) -> Map[String, ConstScope] {
  let scopes : Map[String, ConstScope] = Map([])
  const_collect(root, source, scopes)
  scopes
}

///|
/// The folded value of a capture node when it is a bare identifier bound to
/// a single string literal in its enclosing scope (before the use). A name
/// reassigned to anything else, or assigned two different literals, is NOT
/// folded: conservative on purpose, since folding must never hide a finding
/// whose value could have changed.
fn const_value_for(
  node : @treesitter.Node,
  source : Bytes,
  scopes : Map[String, ConstScope],
) -> String? {
  let name = const_identifier(@parser.text_of_node(node, source))
  if name.length() == 0 {
    return None
  }
  let use_at = node.start_byte()
  let mut cur = node
  while true {
    if const_is_function_kind(cur.kind()) || cur.parent() is None {
      let key = const_scope_key(cur)
      match scopes.get(key) {
        Some(scope) => {
          match scope.invalid.get(name) {
            Some(_) => return None
            None => ()
          }
          match scope.values.get(name) {
            Some(value) =>
              match scope.starts.get(name) {
                Some(start) => if start <= use_at { return Some(value) }
                None => ()
              }
            None => ()
          }
        }
        None => ()
      }
    }
    match cur.parent() {
      Some(parent) => cur = parent
      None => return None
    }
  }
  None
}

///|
/// Whether a predicate asks about the LITERAL SHAPE of the captured value.
///
/// Only a quote-prefix test (`not_has_prefix "\""`, the rule pack's "not a
/// string literal" predicate) may read the folded constant. A predicate such
/// as `text_equals "apiKey"` names an IDENTIFIER: folding that identifier to
/// the string it holds would test the value instead of the name and silently
/// disable every hardcoded-secret rule (MEASURED: JS006, PY007, MB003,
/// JAVA003, C007, CPP006 and TS004 all dropped to 0 hits).
fn predicate_folds_literal(p : @rule.PredicateSpec) -> Bool {
  let is_prefix_check = match p.kind {
    @rule.HasPrefix => true
    @rule.NotHasPrefix => true
    _ => false
  }
  is_prefix_check && (p.value == "\"" || p.value == "'")
}

///|
/// Evaluate predicates against capture *nodes*, decoding a capture's text only
/// when a predicate actually references it.
///
/// Semantics are identical to `eval_predicates` (all must pass, a missing
/// capture fails closed); the difference is cost, since most matches are
/// rejected by one predicate and never need the other captures' text.
fn predicates_hold(
  preds : Array[@rule.PredicateSpec],
  bindings : Array[(@treesitter.Node, String)],
  source : Bytes,
  const_scopes : Map[String, ConstScope],
) -> Bool {
  for p in preds {
    let mut found : String? = None
    for pair in bindings {
      let (n, name) = pair
      if name == p.capture {
        let text = if predicate_folds_literal(p) {
          match const_value_for(n, source, const_scopes) {
            Some(v) => v
            None => @parser.text_of_node(n, source)
          }
        } else {
          @parser.text_of_node(n, source)
        }
        found = Some(text)
        break
      }
    }
    match found {
      None => return false
      Some(text) => if !eval_predicate(p, text) { return false }
    }
  }
  true
}

///|
/// Process-wide Query cache.
///
/// Compiling a tree-sitter query costs milliseconds while matching it on a
/// small file costs microseconds, and one scan re-compiles every rule once per
/// file. The rule set and grammar build are fixed for the whole scan, so the
/// compiled query can be shared across files. The key includes the grammar
/// identity (name + node/field counts), never the grammar alone, so a cache hit
/// can only ever reuse a query compiled against exactly the same grammar.
let query_cache : Map[String, @treesitter.Query] = Map([])

///|
/// Number of Query compilations since process start. A resident daemon exposes
/// this alongside `grammar_loads` so clients can verify cache reuse across
/// requests (both counters must stay flat on an identical second scan).
let query_compile_count : Ref[Int32] = Ref::new(0)

///|
pub fn query_compiles() -> Int32 {
  query_compile_count.val
}

///|
fn query_cache_key(
  language : @treesitter.Language,
  query_text : String,
) -> String {
  let name = match language.name() {
    Some(n) => n
    None => "?"
  }
  name +
  "\u{0}" +
  language.field_count().to_string() +
  "\u{0}" +
  language.node_kind_count().to_string() +
  "\u{0}" +
  query_text
}

///|
fn query_for(
  language : @treesitter.Language,
  query_text : String,
) -> @treesitter.Query raise @treesitter.QueryError {
  let key = query_cache_key(language, query_text)
  match query_cache.get(key) {
    Some(q) => q
    None => {
      let q = @treesitter.Query::new(language, query_text)
      query_cache.set(key, q)
      query_compile_count.val += 1
      q
    }
  }
}

///|
/// Run every enabled rule whose language matches `parsed` against `parsed`'s tree.
///
/// The grammar is taken from `tree.language()` so a rule's Query is always
/// compiled against exactly the grammar that produced the tree.
pub fn run_rules(
  parsed : @parser.ParsedFile,
  rules : Array[@rule.Rule],
) -> RunResult {
  let hits : Array[@core.RawHit] = []
  let failures : Array[RuleFailure] = []
  let tree = match parsed.tree {
    Some(t) => t
    None => return { hits, failures, }
  }
  let root = tree.root_node()
  let language = tree.language()
  let const_scopes = collect_const_scopes(root, parsed.source)
  for rule in rules {
    if !rule.enabled || rule.language != parsed.language {
      continue
    }
    let query = query_for(language, rule.query) catch {
      @treesitter.QueryError(row~, column~, message~, ..) => {
        failures.push({
          rule_id: rule.id,
          message: "query failed to compile at line \{row}, column \{column}: \{message}",
        })
        continue
      }
    }
    let names = query.capture_names()
    let cursor = @treesitter.QueryCursor::new()
    let matches = cursor.matches(query, root, parsed.source)
    while matches.next() is Some(m) {
      // Collect nodes first, decode text only when a predicate (or the hit
      // itself) asks for it: most matches die on a predicate, and decoding
      // every capture's text just to discard the match dominates matching time
      // for broad patterns.
      let bindings : Array[(@treesitter.Node, String)] = []
      let mut primary : @treesitter.Node? = None
      let mut primary_index : Int32 = 2147483647
      for c in m.captures() {
        let idx = c.index
        if idx >= 0 && idx.to_int() < names.length() {
          let name = names[idx.to_int()]
          bindings.push((c.node, name))
          if idx < primary_index {
            primary_index = idx
            primary = Some(c.node)
          }
        }
      }
      match primary {
        None => ()
        Some(node) =>
          if predicates_hold(
              rule.predicates,
              bindings,
              parsed.source,
              const_scopes,
            ) {
            let captures : Map[String, String] = Map([])
            for pair in bindings {
              let (n, name) = pair
              captures.set(name, @parser.text_of_node(n, parsed.source))
            }
            // The snippet is a NAMED capture when the rule names one. The
            // primary location stays the lowest-index capture, because the
            // taint analysis finds the enclosing flow by its byte offset --
            // moving the primary would change what the analysis confirms.
            let snippet = if rule.snippet_capture.length() == 0 {
              @parser.text_of_node(node, parsed.source)
            } else {
              match captures.get(rule.snippet_capture) {
                Some(text) => text
                None => @parser.text_of_node(node, parsed.source)
              }
            }
            hits.push({
              rule_id: rule.id,
              language: parsed.language,
              severity: rule.severity,
              cwe: rule.cwe,
              owasp: rule.owasp,
              message: rule.message,
              primary: @parser.loc_of_node(parsed.path, node),
              snippet,
              captures,
              taint: @core.NotApplicable,
            })
          }
      }
    }
  }
  { hits, failures, }
}
