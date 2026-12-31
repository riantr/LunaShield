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
/// Whether a node is a CALL, in the sense the analysis needs one.
///
/// MoonBit spells a call `apply_expression` -- `f(..)`, `@pkg.f(..)` and
/// `obj.f(..)` are `apply_expression`, `dot_apply_expression` and
/// `dot_dot_apply_expression` -- and none of those names holds "call" or
/// "method_invocation". The MoonBit calls were therefore invisible to the
/// analysis in three places at once: a sanitizer was never seen, a call
/// never propagated its argument, and the sink's boundary ran PAST the call
/// instead of stopping at it.
///
/// MEASURED: `fn f(user : String) { let c = escape_shell(user); @process.run(c, args=[]) }`
/// reported the finding as CONFIRMED, because the sanitizer that was applied
/// to the value was never collected -- MoonBit's `escape_shell` call is not a
/// "call" by name.
fn is_call_kind(kind : String) -> Bool {
  contains_substring(kind, "call") ||
  kind == "method_invocation" ||
  kind == "object_creation_expression" ||
  kind == "new_expression" ||
  kind == "apply_expression" ||
  kind == "dot_apply_expression" ||
  kind == "dot_dot_apply_expression"
}

///|
/// Whether a call argument is POSITIONAL -- one the call takes by position.
///
/// A LABELLED argument names its parameter (`args=[..]`, `key=value`,
/// `..?`), so the engine has no evidence that the call WRITES into it, and
/// no evidence that a value inside it lands in a sibling argument.
///
/// MEASURED: `@process.run(git, args=["clone", url, path])` marked `git` --
/// the COMMAND, which the program built itself with `find_tool("git")` -- as
/// carrying the tainted `url`, and the finding on that command was confirmed
/// because of it. The Python shape is the same: `eval(cmd, globals=user)`
/// marked the built `cmd` as carrying the user's value.
///
/// A POSITIONAL argument still counts: `memcpy(name, path, len)` writes the
/// tainted `path` into `name`, and `name` is what reaches the sink. That is
/// the shape the copy hop exists for, and it must keep working.
///
/// WHAT IT COSTS: a call that receives a tainted value in a labelled
/// argument no longer carries it into a sibling, so `f(dst, src=tainted)`
/// does not mark `dst`. That is a false negative bought on purpose, and it
/// is the only shape this rule loses.
fn is_positional_argument(node : @treesitter.Node) -> Bool {
  let kind = node.kind()
  if kind == "comment" ||
    kind == "keyword_argument" ||
    kind == "labelled_argument" ||
    kind == "forwarded_labelled_argument" ||
    kind == "optional_argument" ||
    kind == "forwarded_optional_argument" {
    return false
  }
  // MoonBit wraps a labelled argument in an `argument` node, so the label is
  // a CHILD of the argument rather than the argument itself.
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => {
        let child_kind = child.kind()
        if child_kind == "keyword_argument" ||
          child_kind == "labelled_argument" ||
          child_kind == "forwarded_labelled_argument" ||
          child_kind == "optional_argument" ||
          child_kind == "forwarded_optional_argument" {
          return false
        }
      }
      None => ()
    }
    i += 1
  }
  true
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
///
/// The binding is read with the SAME rules as an assignment's target, so a
/// C declaration (`char *p = getenv(..)`) and a MoonBit `let` bind the same
/// way in every grammar. MEASURED: with the old field list (`name`, `left`
/// only) a C declaration bound nothing, and a source that the spec DOES name
/// -- `getenv`, `get_user_path` -- was found but never reached its sink.
fn bound_variable(node : @treesitter.Node, source : Bytes) -> String {
  let text = @parser.text_of_node(node, source)
  let mut cur = node.parent()
  let mut depth = 0
  while depth < 4 {
    match cur {
      None => break
      Some(ancestor) => {
        let kind = ancestor.kind()
        if kind == "value_definition" ||
          kind == "let_expression" ||
          kind == "let_mut_expression" ||
          contains_substring(kind, "declarator") ||
          contains_substring(kind, "assignment") {
          return assignment_target(ancestor, source)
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
  /// WHO controls the value: `untrusted` or `operator`.
  trust : String
}

///|
/// One sanitizer call found inside the enclosing function.
priv struct SanitizerEvent {
  loc : @core.SourceLoc
  start : Int32
  end : Int32
  name : String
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
/// The name an indexed target writes into: `name[n]` -> `name`.
///
/// A byte-by-byte copy is a copy: `name[n] = path[n]` puts the caller's
/// value into `name`, and `fopen(name, ..)` then opens it. MEASURED on
/// riantr/moonbit_KernelHWAddressSanitizer: `internal/nativemem/stub.c`
/// copies the caller's path into a buffer one byte at a time, and the
/// finding was pruned as if the program had built the name itself.
fn base_name(node : @treesitter.Node, source : Bytes) -> String {
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => {
        let name = single_name(@parser.text_of_node(child, source))
        if name.length() > 0 {
          return name
        }
      }
      None => ()
    }
    i += 1
  }
  ""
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
    Some(found) => {
      let name = single_name(@parser.text_of_node(found, source))
      if name.length() > 0 {
        name
      } else {
        base_name(found, source)
      }
    }
  }
}

///|
/// The node of the value an assignment binds.
///
/// The value is the field the grammar names (`right`, `value`), and the
/// MoonBit grammar names none -- its `let x = e` is flat, and the value is
/// its last child. The "last child" rule is NOT general: a C
/// `function_declarator` also ends with its parameter list, and reading that
/// as a value made the function's own name an alias of a parameter.
fn assignment_value_node(node : @treesitter.Node) -> @treesitter.Node? {
  match child_by_fields(node, ["right", "value"]) {
    Some(found) => Some(found)
    None => {
      let kind = node.kind()
      if kind == "let_expression" ||
        kind == "let_mut_expression" ||
        kind == "value_definition" {
        let count = node.child_count()
        if count > 0 {
          return node.child(count - 1)
        }
      }
      None
    }
  }
}

///|
/// The value an assignment binds, as text.
fn assignment_value(node : @treesitter.Node, source : Bytes) -> String {
  match assignment_value_node(node) {
    Some(found) => @parser.text_of_node(found, source)
    None => ""
  }
}

///|
/// The identifiers of every TYPE under the node.
fn collect_type_identifiers(
  node : @treesitter.Node,
  source : Bytes,
  out : Array[String],
) -> Unit {
  if contains_substring(node.kind(), "type") {
    for id in identifiers(@parser.text_of_node(node, source)) {
      if !out.contains(id) {
        out.push(id)
      }
    }
    return
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => collect_type_identifiers(child, source, out)
      None => ()
    }
    i += 1
  }
}

///|
/// The names the parameter list DECLARES.
///
/// The identifiers of the list are not the names: a signature carries the
/// TYPES as well (`const char *path`), and a type is not a value the caller
/// supplied.
///
/// MEASURED: with the types included, every local whose declaration mentions
/// the type -- `char *copy = ..` -- was taken to be an alias of the
/// parameter, so the parameter source claimed the function's own name and
/// every global besides, and the analysis confirmed findings it had no
/// business confirming.
fn parameter_names(list : @treesitter.Node, source : Bytes) -> Array[String] {
  let types : Array[String] = []
  collect_type_identifiers(list, source, types)
  let names : Array[String] = []
  for id in identifiers(@parser.text_of_node(list, source)) {
    if types.contains(id) {
      continue
    }
    // The receiver is not caller-supplied data: it is the object the method
    // was called on.
    if id == "self" || id == "this" || id == "cls" {
      continue
    }
    if !names.contains(id) {
      names.push(id)
    }
  }
  names
}

///|
/// The POSITIONAL arguments of a call.
///
/// A labelled argument is not one: it names its parameter, and the engine
/// has no evidence that the call writes into it. See `is_positional_argument`
/// for what that costs and what it saves.
fn call_argument_nodes(node : @treesitter.Node) -> Array[@treesitter.Node] {
  let out : Array[@treesitter.Node] = []
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) =>
        if contains_substring(child.kind(), "argument") {
          let n = child.child_count()
          let mut j = 0
          while j < n {
            match child.child(j) {
              Some(arg) => if is_positional_argument(arg) { out.push(arg) }
              None => ()
            }
            j += 1
          }
          return out
        }
      None => ()
    }
    i += 1
  }
  out
}

///|
/// The arguments of a call, as text.
fn call_arguments(node : @treesitter.Node, source : Bytes) -> Array[String] {
  let out : Array[String] = []
  for arg in call_argument_nodes(node) {
    out.push(@parser.text_of_node(arg, source))
  }
  out
}

///|
/// The node whose text is the given text, searched depth-first.
///
/// The capture holds TEXT, and the analysis needs the POSITION of that
/// text inside the sink's expression: a sanitizer covers the sink's
/// argument when the sanitizer's own expression contains it. Text alone
/// cannot decide that -- the text of `escape(user)` CONTAINS the text of
/// the argument `user`, so a text test would say that `eval(user)` is
/// sanitized by an `escape(user)` two lines above it. The NODE says
/// otherwise.
fn find_text_node(
  node : @treesitter.Node,
  source : Bytes,
  text : String,
) -> @treesitter.Node? {
  if @parser.text_of_node(node, source) == text {
    return Some(node)
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) =>
        match find_text_node(child, source, text) {
          Some(found) => return Some(found)
          None => ()
        }
      None => ()
    }
    i += 1
  }
  None
}

///|
/// Whether the text is exactly one identifier and nothing else -- a NAME,
/// not a literal and not an expression.
///
/// A call argument is a name only when it IS one: `"r"` is a string, and
/// reading it as a name would make every literal in a call an alias of
/// whatever that call carries.
fn is_bare_name(text : String) -> Bool {
  let ids = identifiers(text)
  ids.length() == 1 && ids[0] == text
}

///|
/// The variables that carry a tainted value into the function body.
///
/// Two shapes carry it:
///
/// - a BINDING: `command = user` makes `command` another name for the
///   caller's value. This is the same one hop the engine already took for a
///   named source. A binding is spelled differently in every grammar --
///   `assignment` (Python), `assignment_expression` (JavaScript),
///   `init_declarator` (C), `let_expression` (MoonBit) -- so the DECLARATOR
///   kinds are read as bindings too. MEASURED: with the assignment kinds
///   only, `const c = user` (JavaScript) and `char *c = u` (C) were not
///   bindings at all, and the copy of the caller's value never reached the
///   sink.
/// - an ARGUMENT of a call that receives a tainted value:
///   `memcpy(name, path, len)` -- the call may WRITE into `name`, and the
///   value it writes is the tainted `path`. The engine does not know which
///   argument a call writes into, so every variable the call is given is
///   carried. That is conservative on purpose: it errs towards KEEPING a
///   finding. A literal argument is not a variable and is not carried.
///
/// MEASURED on riantr/moonbit_AddressSanitizer: `internal/nativemem/stub.c`
/// fills a buffer with `memcpy(name, path, len)` where `path` is a
/// PARAMETER, and opens `fopen(name, "ab")`. The path is the caller's, and
/// without this hop the finding was pruned as if the program had built it.
fn collect_aliases(
  node : @treesitter.Node,
  source : Bytes,
  tainted : Array[String],
  out : Array[String],
) -> Unit {
  let kind = node.kind()
  if kind == "value_definition" ||
    kind == "let_expression" ||
    kind == "let_mut_expression" ||
    contains_substring(kind, "assignment") ||
    contains_substring(kind, "declarator") {
    let value = assignment_value(node, source)
    if value.length() > 0 && intersects(identifiers(value), tainted) {
      let target = assignment_target(node, source)
      if target.length() > 0 && !out.contains(target) {
        out.push(target)
      }
    }
  }
  if is_call_kind(kind) {
    let args = call_arguments(node, source)
    let mut carries = false
    for arg in args {
      if intersects(identifiers(arg), tainted) {
        carries = true
        break
      }
    }
    if carries {
      for arg in args {
        if !is_bare_name(arg) {
          continue
        }
        if !out.contains(arg) {
          out.push(arg)
        }
      }
    }
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => collect_aliases(child, source, tainted, out)
      None => ()
    }
    i += 1
  }
}

///|
/// Whether the node is the DECLARED NAME of a function or a class -- a name
/// the program defines, not a value that enters it.
///
/// The identifier sources are heuristics over names (`cmd`, `user_path`,
/// `userInput`), and a declaration's OWN name is not a value: `fn cmd_infer`
/// declares a function called `cmd_infer`, it does not read attacker input.
/// MEASURED on riantr/moonbit_causalnex (2026-12-15): the file's functions
/// are named `cmd_learn` / `cmd_infer` / `cmd_discretise` / `cmd_generate`,
/// every one of them matched the MoonBit `var_cmd` source, and that anchored
/// the whole file as "shows an untrusted source" -- so the `@argparse.Matches`
/// parameter of `cmd_infer` was read as an attacker's value and
/// `option_or(matches, "graph", "")` -> `@fs.read_file_to_string(graph_path)`
/// was CONFIRMED (`--taint strict` kept it). The CLI path is the operator's.
///
/// What it looks at: MoonBit wraps a function name in `function_identifier`,
/// C/C++ in `function_declarator`, and the field-named grammars (Python,
/// JavaScript, Java) put the name in the `name` field of the definition.
///
/// The `name` field is read ONLY on a declaration kind. A `name` field is not
/// a declaration by itself: Python's `keyword_argument` carries one
/// (`shell=True` -> field `name` is `shell`), and so does Java's
/// `method_invocation` (the method being CALLED). MEASURED 2026-12-09: with
/// the `name` field read on every parent, the Python `shell_flag` source in
/// `tests/fixtures/PY005/positive.py` (`subprocess.run(cmd, shell=True)`) was
/// read as a declaration, the sink lost its source, and `--taint strict`
/// pruned a declared positive -- gate step 11 failed with
/// "strict pruned declared positives: ['PY005/positive.py']".
fn is_declaration_name(node : @treesitter.Node) -> Bool {
  match node.parent() {
    None => false
    Some(parent) => {
      let kind = parent.kind()
      if kind == "function_identifier" || kind == "function_declarator" {
        return true
      }
      if !is_declaration_kind(kind) {
        return false
      }
      match parent.child_by_field_name("name") {
        Some(name) =>
          name.start_byte() == node.start_byte() &&
          name.end_byte() == node.end_byte()
        None => false
      }
    }
  }
}

///|
/// Whether the node is the CALLEE of a call -- a function the program calls.
/// (A callee is not unconditionally a source; see `source_matches`.)
///
/// The callee is the `function` / `name` field of the call in the grammars
/// that carry fields (Python, JavaScript, Java, Go, Rust, PHP, C), and the
/// first named child in the grammars that do not (MoonBit's
/// `apply_expression` is `callee arguments`).
///
/// MoonBit wraps EVERY name in a `qualified_identifier` (even a bare one:
/// `cmd_learn(n)` is `apply_expression > qualified_identifier >
/// lowercase_identifier`), so a wrapper that spans exactly the same bytes as
/// the node is transparent. A `@pkg.name` wrapper spans more than the name
/// and is not transparent; neither is a wrapper around an argument, whose
/// parent is `argument`, not a call.
fn is_callee_name(node : @treesitter.Node) -> Bool {
  let mut callee = node
  match node.parent() {
    Some(parent) =>
      if parent.kind() == "qualified_identifier" &&
        parent.start_byte() == node.start_byte() &&
        parent.end_byte() == node.end_byte() {
        callee = parent
      }
    None => ()
  }
  match callee.parent() {
    None => false
    Some(parent) => {
      if !is_call_kind(parent.kind()) {
        return false
      }
      for field in ["function", "name"] {
        match parent.child_by_field_name(field) {
          Some(callee_node) =>
            if callee_node.start_byte() == callee.start_byte() &&
              callee_node.end_byte() == callee.end_byte() {
              return true
            }
          None => ()
        }
      }
      match parent.named_child(0) {
        Some(first) =>
          first.start_byte() == callee.start_byte() &&
          first.end_byte() == callee.end_byte()
        None => false
      }
    }
  }
}

///|
/// Whether a node kind DECLARES something (a function, method, class, type,
/// struct, enum, interface, trait, constructor, record). Only on such a node
/// does the `name` field name a declaration.
fn is_declaration_kind(kind : String) -> Bool {
  // Java spells a method call `method_invocation` and gives it a `name` field
  // -- the callee, not a declaration.
  if kind == "method_invocation" || kind == "method_call" {
    return false
  }
  contains_substring(kind, "function") ||
  contains_substring(kind, "method") ||
  contains_substring(kind, "class") ||
  contains_substring(kind, "constructor") ||
  contains_substring(kind, "interface") ||
  contains_substring(kind, "trait") ||
  contains_substring(kind, "struct") ||
  contains_substring(kind, "enum") ||
  contains_substring(kind, "record") ||
  contains_substring(kind, "type_definition") ||
  contains_substring(kind, "type_alias") ||
  contains_substring(kind, "type_item") ||
  contains_substring(kind, "type_spec") ||
  contains_substring(kind, "union_specifier")
}

///|
/// Whether a node is a SOURCE under a rule.
///
/// The identifier sources are heuristics over names (`cmd`, `user_path`,
/// `userInput`), and a call's callee is special:
///
/// - A getter whose name ENDS with the data noun returns that data:
///   `get_user_path()` (`text.has_suffix("user_path")`) is the accessor the
///   `var_user_path` rule is for (`scripts/qa/taint` has C/Python getter
///   probes that must stay confirmed).
/// - A callee whose name merely CONTAINS the needle mid-name is a different
///   verb about the data: `cmd_learn(...)` / `cmd_infer(...)` are CLI command
///   handlers, not attacker input. MEASURED on riantr/moonbit_causalnex
///   (2026-12-15): the callee identifiers matched the MoonBit `var_cmd`
///   source, anchored the whole file as "shows an untrusted source", and the
///   private helper `emit(text, path)` then had its `path` parameter promoted
///   from operator-trust to untrusted, confirming
///   `@fs.write_string_to_file(target, text)` at run.mbt:220. The same file
///   with the helpers named `learn` / `infer` was refuted as
///   `operator-trust` (measured with a minimal probe).
///
/// Only the callee ITSELF is constrained: a source nested inside the callee
/// expression (`req.query` inside `req.query.f()`) is still a source, and an
/// argument/variable keeps the plain `text_contains` match.
fn source_matches(
  node : @treesitter.Node,
  rule : TaintSourceRule,
  text : String,
) -> Bool {
  if node.kind() != rule.node_kind {
    return false
  }
  if rule.text_contains.length() > 0 &&
    !contains_substring(text, rule.text_contains) {
    return false
  }
  if is_declaration_name(node) {
    return false
  }
  if is_callee_name(node) &&
    rule.text_contains.length() > 0 &&
    !text.has_suffix(rule.text_contains) {
    return false
  }
  true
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
    if source_matches(node, rule, text) {
      sources.push({
        loc: @parser.loc_of_node(parsed.path, node),
        start: node.start_byte(),
        end: node.end_byte(),
        name: rule.name,
        bound: bound_variable(node, parsed.source),
        tokens: identifiers(text),
        trust: source_trust(rule),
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
/// The names the parameter list DECLARES are the sources, and every name
/// the body copies them into is a source too. A type in the signature is
/// not a name the caller supplied, and the receiver (`self`, `this`,
/// `cls`) is not caller-supplied data either -- both are excluded, or a
/// local declared with that type would carry the parameter's taint.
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
      let names = parameter_names(list, parsed.source)
      // The alias set grows until it stops growing. A copy can be TWO hops
      // away -- `a = user; b = a; eval(b)` -- and a single pass over the
      // tree cannot see that when the second copy comes later in the
      // source. The fixpoint is what makes the hop count irrelevant.
      let tainted = names.copy()
      let mut rounds = 0
      let mut grew = true
      while grew && rounds < 8 {
        grew = false
        let found : Array[String] = []
        collect_aliases(scope, parsed.source, tainted, found)
        for name in found {
          if !tainted.contains(name) {
            tainted.push(name)
            grew = true
          }
        }
        rounds += 1
      }
      Some({
        loc: @parser.loc_of_node(parsed.path, list),
        start: list.start_byte(),
        end: list.end_byte(),
        name: "parameter",
        bound: "",
        tokens: tainted,
        // The caller decides: the parameter is untrusted until the file's
        // trust anchor says that no attacker's value can reach it.
        trust: TRUST_UNTRUSTED,
      })
    }
  }
}

///|
/// The names a sanitizer's RESULT is bound to inside the function.
///
/// The sanitizer's result is what reaches the sink when the program keeps
/// it: `safe = escape(user); use(safe)`. The binding's VALUE node contains
/// the sanitizer's node, and the binding's TARGET is the name the sink
/// then names.
fn sanitizer_result_names(
  node : @treesitter.Node,
  source : Bytes,
  sanitizer : SanitizerEvent,
  out : Array[String],
) -> Unit {
  let kind = node.kind()
  if kind == "value_definition" ||
    kind == "let_expression" ||
    kind == "let_mut_expression" ||
    contains_substring(kind, "assignment") ||
    contains_substring(kind, "declarator") {
    match assignment_value_node(node) {
      Some(value) =>
        if sanitizer.start <= value.start_byte() &&
          sanitizer.end >= value.end_byte() {
          let target = assignment_target(node, source)
          if target.length() > 0 && !out.contains(target) {
            out.push(target)
          }
        }
      None => ()
    }
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => sanitizer_result_names(child, source, sanitizer, out)
      None => ()
    }
    i += 1
  }
}

///|
/// The sanitizer that neutralizes a source, if one does.
///
/// A sanitizer neutralizes a source when it is applied to the value that
/// REACHES THE SINK. There are three ways that can be true:
///
/// - the sanitizer is applied to the source itself:
///   `eval(escapeHtml(req.query.x))`;
/// - the sink's argument IS the sanitized expression, or is part of it:
///   `eval(escapeHtml(x))`, `eval(escapeHtml(x).trim())`;
/// - the sanitizer's result is what the sink names:
///   `safe = escape(user); eval(safe)`.
///
/// MEASURED: the older rule -- "a sanitizer between the source and the sink
/// that mentions the same NAME" -- also cleared the case where the program
/// escaped a COPY and then used the raw value: `safe = escape(user);
/// eval(user)` was pruned, and the value that reached `eval` was the
/// caller's, unsanitized. That is a true positive, and it was a false
/// negative.
fn neutralizing_sanitizer(
  source : SourceEvent,
  sanitizers : Array[SanitizerEvent],
  result_names : Array[Array[String]],
  sink_arg_node : @treesitter.Node?,
  sink_tokens : Array[String],
) -> SanitizerEvent? {
  let mut i = 0
  while i < sanitizers.length() {
    let san = sanitizers[i]
    // The sanitizer is applied to the source itself.
    if san.start <= source.start && san.end >= source.end {
      return Some(san)
    }
    // The sink's argument IS the sanitized expression, or is part of it.
    match sink_arg_node {
      Some(arg) => {
        let arg_start = arg.start_byte()
        let arg_end = arg.end_byte()
        let inside = san.start <= arg_start && san.end >= arg_end
        let around = arg_start <= san.start && san.end <= arg_end
        if inside || around {
          return Some(san)
        }
      }
      None => ()
    }
    // The sanitizer's result is what the sink names.
    for name in result_names[i] {
      if sink_tokens.contains(name) {
        return Some(san)
      }
    }
    i += 1
  }
  None
}

///|
/// A guard call: a call applied to the sink's value inside the condition of an
/// `if` whose body leaves the function when the check fails.
priv struct GuardEvent {
  name : String
  loc : @core.SourceLoc
  start : Int32
}

///|
fn is_if_kind(kind : String) -> Bool {
  kind == "if_expression" || kind == "if_statement"
}

///|
/// Whether a call is one that leaves the current function or loop iteration:
/// the shapes a failed guard takes (`return`, `exit(...)`, `panic`, `throw`).
fn is_exit_call(kind : String, text : String) -> Bool {
  if !is_call_kind(kind) {
    return false
  }
  contains_substring(text, "exit") ||
  contains_substring(text, "abort") ||
  contains_substring(text, "panic") ||
  contains_substring(text, "throw") ||
  contains_substring(text, "longjmp")
}

///|
/// Whether the subtree contains a statement or expression that leaves the
/// enclosing function (or the current loop iteration).
fn diverges(node : @treesitter.Node, source : Bytes) -> Bool {
  let kind = node.kind()
  if contains_substring(kind, "return") ||
    contains_substring(kind, "throw_statement") ||
    kind == "break_statement" ||
    kind == "continue_statement" ||
    kind == "break_expression" ||
    kind == "continue_expression" ||
    kind == "raise_expression" {
    return true
  }
  if is_exit_call(kind, @parser.text_of_node(node, source)) {
    return true
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => if diverges(child, source) { return true }
      None => ()
    }
    i += 1
  }
  false
}

///|
/// The function a call node names: the text before its `(`, trimmed.
fn call_callee_name(node : @treesitter.Node, source : Bytes) -> String {
  let text = @parser.text_of_node(node, source)
  match text.find("(") {
    Some(i) => text[:i].trim().to_owned()
    None => text.trim().to_owned()
  }
}

///|
/// Collect the calls inside a guard condition that mention the sink's value.
fn collect_guard_calls(
  node : @treesitter.Node,
  source : Bytes,
  path : String,
  sink_tokens : Array[String],
  out : Array[GuardEvent],
) -> Unit {
  if is_call_kind(node.kind()) {
    let text = @parser.text_of_node(node, source)
    if intersects(identifiers(text), sink_tokens) {
      let name = call_callee_name(node, source)
      let mut seen = false
      for g in out {
        if g.name == name && g.start == node.start_byte() {
          seen = true
        }
      }
      if name.length() > 0 && !seen {
        out.push({
          name,
          loc: @parser.loc_of_node(path, node),
          start: node.start_byte(),
        })
      }
    }
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => collect_guard_calls(child, source, path, sink_tokens, out)
      None => ()
    }
    i += 1
  }
}

///|
/// Walk the enclosing function for guard calls: `if !guard(x) { return }`.
///
/// The condition and the consequence are found by FIELD NAME when the grammar
/// has them (`if_statement` in C, JavaScript, Java, Python) and by their
/// position in the named children when it does not (MoonBit's `if_expression`
/// has no fields: the keyword is anonymous, so the first named child is the
/// condition and the second is the block).
fn collect_guards(
  node : @treesitter.Node,
  source : Bytes,
  path : String,
  sink_tokens : Array[String],
  out : Array[GuardEvent],
) -> Unit {
  if is_if_kind(node.kind()) {
    let named = node.named_child_count()
    let cond = match node.child_by_field_name("condition") {
      Some(c) => Some(c)
      None => if named > 0 { node.named_child(0) } else { None }
    }
    let body = match node.child_by_field_name("consequence") {
      Some(c) => Some(c)
      None => if named > 1 { node.named_child(1) } else { None }
    }
    match (cond, body) {
      (Some(cond_node), Some(body_node)) =>
        if diverges(body_node, source) {
          collect_guard_calls(cond_node, source, path, sink_tokens, out)
        }
      _ => ()
    }
  }
  let count = node.child_count()
  let mut i = 0
  while i < count {
    match node.child(i) {
      Some(child) => collect_guards(child, source, path, sink_tokens, out)
      None => ()
    }
    i += 1
  }
}

///|
/// The first guard call, if the manifest declares one of its callees as a
/// sanitizer. A declared guard clears the flow (Sanitized).
fn declared_guard_sanitizer(
  guards : Array[GuardEvent],
  sanitizers : Array[SanitizerRule],
) -> (GuardEvent, String)? {
  for g in guards {
    for san in sanitizers {
      if san.callee_contains.length() > 0 &&
        contains_substring(g.name, san.callee_contains) {
        return Some((g, san.name))
      }
    }
  }
  None
}

///|
/// The trust a source rule carries.
///
/// A manifest that does not say is the default: untrusted. That is what every
/// manifest said before the trust classes existed, so a manifest written then
/// reads the same way it always did.
fn source_trust(rule : TaintSourceRule) -> String {
  match rule.trust {
    Some(value) =>
      if value == TRUST_OPERATOR {
        TRUST_OPERATOR
      } else {
        TRUST_UNTRUSTED
      }
    None => TRUST_UNTRUSTED
  }
}

///|
/// The trust a sink demands of a source.
///
/// A sink that does not say takes any source's word for it, which is what
/// every sink did before the trust classes existed.
fn sink_trust(sink : SinkRule) -> String {
  match sink.trust {
    Some(value) => value
    None => SINK_ANY
  }
}

///|
/// Whether a sink refuses the operator's value.
///
/// A sink that does not say takes any source's word for it, which is what
/// every sink did before the trust classes existed.
fn sink_needs_untrusted(sink : SinkRule) -> Bool {
  sink_trust(sink) == TRUST_UNTRUSTED
}

///|
/// Whether the file shows an attacker input of its own.
///
/// This is the trust anchor. A function's parameters are a source by
/// definition -- a value that enters a function from outside was chosen by
/// the caller -- and that definition is what read a local tool's own path as
/// an attacker's value. The file is the boundary the analysis can see: a file
/// with no untrusted source in it has no way for an attacker's value to
/// arrive, so what enters its functions is the operator's.
///
/// The anchor is per FILE and not per function on purpose. A helper that
/// receives attacker data from another file sits in a file of its own, and
/// that file may well have no source of its own -- so a per-function anchor
/// would refuse a value that came from a request.
///
/// MEASURED on the 70-tree corpus: the path-traversal rule fired 41 times
/// there and all 41 were false positives; 24 of them sat in files with no
/// untrusted source of their own.
pub fn file_has_untrusted_source(
  parsed : @parser.ParsedFile,
  lang : LanguageTaint,
) -> Bool {
  match parsed.tree {
    None => false
    Some(tree) => {
      let found : Array[SourceEvent] = []
      let sanitizers : Array[SanitizerEvent] = []
      collect_events(tree.root_node(), lang, parsed, found, sanitizers)
      for s in found {
        if s.trust == TRUST_UNTRUSTED {
          return true
        }
      }
      false
    }
  }
}

///|
/// Whether the function is EXPORTED: callable from outside the file, so a
/// parameter may carry attacker input supplied by a caller the analysis
/// cannot see.
///
/// MEASURED: a MoonBit `pub fn scan(root : String)` that passes `root` to
/// `@fs.read_file` was read as the operator's value because the file had no
/// untrusted source anchor, and `--taint strict` pruned it. The function is
/// a library entry point: its caller can pass attacker input. The analysis
/// cannot prove the flow safe from the absence of a source in THIS file, so
/// an exported function's parameter is `unknown`, not `operator`.
///
/// The markers detected are explicit visibility keywords: MoonBit / Rust
/// `pub` (MoonBit's `visibility` field, Rust's visibility node), Java / C# /
/// PHP `public`, JavaScript / TypeScript `export` (keyword in the node text
/// or an enclosing `export_statement`), and Go's upper-case function name.
/// Python and C have no visibility keyword and keep the operator-trust
/// policy; that limit is stated in the README rather than implied.
fn is_exported_function(
  scope : @treesitter.Node,
  parsed : @parser.ParsedFile,
) -> Bool {
  if scope.parent() is None {
    return false
  }
  // MoonBit: `pub fn` / `pub(all) fn` carries a `visibility` field.
  match scope.child_by_field_name("visibility") {
    Some(_) => return true
    None => ()
  }
  // Rust: `pub fn` carries a `visibility_modifier` child.
  match first_child_with_kind(scope, "visibility") {
    Some(_) => return true
    None => ()
  }
  // Visibility keyword in the signature prefix (`pub`, `public`, `export`).
  // Only the part before the first `(` is inspected, and identifiers are
  // matched whole, so a function named `publish` is not `pub`.
  let text = @parser.text_of_node(scope, parsed.source)
  let prefix_end = match text.find("(") {
    Some(i) => if i > 160 { 160 } else { i }
    None => if text.length() > 160 { 160 } else { text.length() }
  }
  let words = identifiers(text[:prefix_end].to_owned())
  if words.contains("pub") ||
    words.contains("public") ||
    words.contains("export") {
    return true
  }
  // JavaScript / TypeScript: `export function f(){}` wraps the declaration in
  // an `export_statement`, and `export const f = () => {}` wraps the arrow.
  // Stop at an enclosing function so an inner helper of an exported function
  // is not itself read as exported.
  let mut cur = scope.parent()
  let mut depth = 0
  while depth < 4 {
    match cur {
      None => break
      Some(anc) => {
        let kind = anc.kind()
        if contains_substring(kind, "export") {
          return true
        }
        if is_function_kind(kind) {
          break
        }
        cur = anc.parent()
      }
    }
    depth += 1
  }
  // Go: an exported identifier starts with an upper-case letter.
  if parsed.language == "go" {
    match child_by_fields(scope, ["name"]) {
      Some(name_node) => {
        let name = @parser.text_of_node(name_node, parsed.source)
        for c in name {
          return c >= 'A' && c <= 'Z'
        }
        return false
      }
      None => ()
    }
  }
  false
}

///|
/// Confirm (or refute) one hit using the taint manifest of its language.
///
/// - `NotApplicable` -> no language block, no tree, or rule is not a sink.
/// - `Confirmed`     -> a source reaches the sink argument un-sanitized.
/// - `Sanitized`     -> every source that reaches the sink is neutralized.
/// - `NoSource`      -> no source reaches the sink argument in this function,
///                     or only the operator's value reaches it and the sink
///                     refuses the operator's value.

///|
pub fn analyze(
  parsed : @parser.ParsedFile,
  hit : @core.RawHit,
  lang : LanguageTaint,
) -> TaintResult {
  analyze_with_anchor(
    parsed,
    hit,
    lang,
    file_has_untrusted_source(parsed, lang),
  )
}

///|
/// The same, with the trust anchor already computed.
///
/// The anchor is a fact about the FILE, and the file is read once and then
/// analysed hit by hit. A caller that has many hits in one file computes the
/// anchor once and passes it in, rather than walking the file's tree again
/// for every hit.
pub fn analyze_with_anchor(
  parsed : @parser.ParsedFile,
  hit : @core.RawHit,
  lang : LanguageTaint,
  anchored : Bool,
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
  // first in `reaching` and is the one the verdict names. The verdict itself
  // does not depend on the order: one source that survives is enough.
  //
  // The parameter's trust is the ANCHOR's: a file with no untrusted source of
  // its own has no way for an attacker's value to arrive, so what enters a
  // PRIVATE function is the operator's. An EXPORTED function is different:
  // its caller lives in another file and may pass attacker input, so the
  // parameter is `unknown` -- neither confirmed nor refuted.
  // A repository can declare the trust boundary of its exported API in the
  // manifest (`exported_param_trust`: unknown | operator | untrusted);
  // `unknown` is the conservative default.
  let exported = is_exported_function(scope, parsed)
  let exported_trust = match lang.exported_param_trust {
    Some(value) =>
      if value == TRUST_OPERATOR || value == TRUST_UNTRUSTED {
        value
      } else {
        TRUST_UNKNOWN
      }
    None => TRUST_UNKNOWN
  }
  match parameter_source(scope, parsed) {
    Some(event) =>
      sources.push({
        ..event,
        trust: if anchored {
          TRUST_UNTRUSTED
        } else if exported {
          exported_trust
        } else {
          TRUST_OPERATOR
        },
      })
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
  let sink_call = sink_statement(sink_node)
  let sink_end = sink_call.end_byte()
  // Guard calls that check the sink's value in a condition whose body leaves
  // the function: `if !program_matches(m, program) { exit_with(1); return }`.
  let guards_all : Array[GuardEvent] = []
  collect_guards(scope, parsed.source, parsed.path, sink_tokens, guards_all)
  let guards = guards_all.filter(fn(g) { g.start < sink_end })
  // The node of the argument the rule captured, so that a sanitizer can be
  // matched against the VALUE that reaches the sink and not against the
  // text that merely mentions the same word.
  let sink_arg_node = find_text_node(sink_call, parsed.source, sink_arg)
  // The names each sanitizer's RESULT is bound to, so that a sanitizer can
  // be matched against a value the program kept.
  let result_names : Array[Array[String]] = []
  for san in sanitizers {
    let names : Array[String] = []
    sanitizer_result_names(scope, parsed.source, san, names)
    result_names.push(names)
  }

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
      reason: REASON_NO_SOURCE,
      trust: TRUST_NONE,
    }
  }

  // A sink that needs an attacker's value is not confirmed by the operator's.
  // The operator's command line and the operator's environment are the
  // operator's own, and a PATH the operator named is the operator's file.
  //
  // MEASURED on the 70-tree corpus: the path-traversal rule fired 41 times
  // and all 41 were false positives. The values that reached the sink were
  // the ones the operator's own command line carried.
  let needs_untrusted = sink_needs_untrusted(sink)
  let eligible : Array[SourceEvent] = if needs_untrusted {
    reaching.filter(fn(s) {
      s.trust == TRUST_UNTRUSTED || s.trust == TRUST_UNKNOWN
    })
  } else {
    reaching
  }
  if eligible.length() == 0 {
    // Every source that reaches here is the operator's, so the list names
    // them all rather than pretending there was only one.
    let names = reaching.map(fn(s) { s.name }).join(", ")
    return {
      verdict: NoSource,
      source: None,
      sanitizer: None,
      detail: "only the operator's value reaches '\{sink_arg}' for rule '\{hit.rule_id}': \{names}",
      reason: REASON_OPERATOR_TRUST,
      trust: TRUST_OPERATOR,
    }
  }

  // A sanitizer neutralizes ONE source. It does not clear the others: a
  // sanitizer that covers `a` says nothing about `b`, and a sanitizer for
  // the FIRST source that reaches the sink cannot prove that a DIFFERENT
  // source is safe. The verdict is Confirmed as soon as ONE reaching source
  // survives, and Sanitized only when every one of them is covered.
  //
  // MEASURED: `x = escape(user_input); eval(user_input)` was pruned as
  // Sanitized, because the first reaching source was the escaped copy and
  // the raw `user_input` that reached the sink was never asked about.
  let mut survivor : SourceEvent? = None
  let mut neutralizer : SanitizerEvent? = None
  for source in eligible {
    let san = neutralizing_sanitizer(
      source, sanitizers, result_names, sink_arg_node, sink_tokens,
    )
    if san is None {
      survivor = Some(source)
      break
    }
    if neutralizer is None {
      neutralizer = san
    }
  }
  match survivor {
    Some(source) => {
      if needs_untrusted && source.trust == TRUST_UNKNOWN {
        return {
          verdict: Unresolved,
          source: None,
          sanitizer: None,
          detail: "exported function parameter '\{source.name}' reaches '\{sink_arg}' for rule '\{hit.rule_id}'; caller may supply attacker input",
          reason: REASON_UNRESOLVED,
          trust: TRUST_UNKNOWN,
        }
      }
      // A guard call on the sink's value sits between the source and the
      // sink. Declared as a sanitizer in the manifest it clears the flow;
      // undeclared, the engine cannot tell a real validation from a check
      // that does not clear the flow, so the verdict is UNRESOLVED rather
      // than a confirmation.
      match declared_guard_sanitizer(guards, lang.sanitizers) {
        Some(pair) => {
          let gd = pair.0
          let san_name = pair.1
          return {
            verdict: Sanitized,
            source: Some(source.loc),
            sanitizer: Some(gd.loc),
            detail: "guard sanitizer '\{san_name}' checks '\{sink_arg}' before rule '\{hit.rule_id}'",
            reason: REASON_SANITIZED,
            trust: source.trust,
          }
        }
        None => ()
      }
      if guards.length() > 0 {
        let g = guards[0]
        return {
          verdict: Unresolved,
          source: Some(source.loc),
          sanitizer: None,
          detail: "unmodelled guard '\{g.name}' checks '\{sink_arg}' before rule '\{hit.rule_id}'; declare it in taint.json sanitizers (callee_contains: \"\{g.name}\") to clear this flow",
          reason: REASON_UNMODELLED_GUARD,
          trust: source.trust,
        }
      }
      return {
        verdict: Confirmed,
        source: Some(source.loc),
        sanitizer: None,
        detail: "source '\{source.name}' reaches '\{sink_arg}' for rule '\{hit.rule_id}'",
        reason: REASON_CONFIRMED,
        trust: source.trust,
      }
    }
    None => ()
  }
  let first = eligible[0]
  let sanitizer_loc = match neutralizer {
    Some(san) => Some(san.loc)
    None => None
  }
  let sanitizer_name = match neutralizer {
    Some(san) => san.name
    None => ""
  }
  {
    verdict: Sanitized,
    source: Some(first.loc),
    sanitizer: sanitizer_loc,
    detail: "sanitizer '\{sanitizer_name}' neutralizes source '\{first.name}' before rule '\{hit.rule_id}'",
    reason: REASON_SANITIZED,
    trust: first.trust,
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
  analyze_with_spec_anchored(
    parsed,
    hit,
    spec,
    spec_has_untrusted_source(spec, parsed),
  )
}

///|
/// The same, with the trust anchor already computed.
///
/// The anchor is a fact about the file, and a file is read once and then
/// analysed hit by hit. The orchestrator computes it once per file and
/// passes it in, rather than walking the file's tree again for every hit.
pub fn analyze_with_spec_anchored(
  parsed : @parser.ParsedFile,
  hit : @core.RawHit,
  spec : TaintSpec,
  anchored : Bool,
) -> TaintResult {
  match for_language(spec, parsed.language) {
    None =>
      no_opinion("no taint configuration for language '\{parsed.language}'")
    Some(lang) => analyze_with_anchor(parsed, hit, lang, anchored)
  }
}

///|
/// Whether the file shows an attacker input of its own, under a manifest.
///
/// A language the manifest does not configure has no sources, so it has no
/// untrusted one either.
pub fn spec_has_untrusted_source(
  spec : TaintSpec,
  parsed : @parser.ParsedFile,
) -> Bool {
  match for_language(spec, parsed.language) {
    Some(lang) => file_has_untrusted_source(parsed, lang)
    None => false
  }
}
