///|
/// C IR analysis backed by the vendored MCIL fork.
///
/// Only the two IR-only rules are handled here. All syntax/taint rules stay in
/// `query-engine`; this module converts MCIL CFG facts into `RawHit` values so
/// the existing scoring, taint and report pipeline remains unchanged.
pub struct CAnalysis {
  hits : Array[@core.RawHit]
  warnings : Array[@core.ParseWarning]
}

///|
fn find_rule(rules : Array[@rule.Rule], id : String) -> @rule.Rule? {
  for r in rules {
    if r.id == id {
      return Some(r)
    }
  }
  None
}

///|
fn empty_analysis() -> CAnalysis {
  { hits: [], warnings: [], }
}

///|
fn warning(path : String, message : String) -> @core.ParseWarning {
  { path, line: 1, column: 1, message, }
}

///|
fn lval_var_id(lv : @cil.LVal) -> Int32? {
  match lv.host {
    @cil.LHost::Var(vi) => Some(vi.vid)
    _ => None
  }
}

///|
fn lval_uses_var(lv : @cil.LVal, vid : Int32) -> Bool {
  match lv.host {
    @cil.LHost::Var(vi) => vi.vid == vid
    @cil.LHost::Mem(addr) => exp_uses_var(addr, vid)
  }
}

///|
fn exp_var_id(exp : @cil.Exp) -> Int32? {
  match exp {
    @cil.Exp::Lval(lv) => lval_var_id(lv)
    @cil.Exp::CastE(_, inner) => exp_var_id(inner)
    _ => None
  }
}

///|
fn call_name(exp : @cil.Exp) -> String? {
  match exp {
    @cil.Exp::Lval(lv) =>
      match lv.host {
        @cil.LHost::Var(vi) => Some(vi.vname)
        _ => None
      }
    @cil.Exp::CastE(_, inner) => call_name(inner)
    _ => None
  }
}

///|
fn exp_uses_var(exp : @cil.Exp, vid : Int32) -> Bool {
  match exp {
    @cil.Exp::Lval(lv) => lval_uses_var(lv, vid)
    @cil.Exp::UnOp(_, inner, _) => exp_uses_var(inner, vid)
    @cil.Exp::BinOp(_, left, right, _) =>
      exp_uses_var(left, vid) || exp_uses_var(right, vid)
    @cil.Exp::Question(a, b, c, _) =>
      exp_uses_var(a, vid) || exp_uses_var(b, vid) || exp_uses_var(c, vid)
    @cil.Exp::CastE(_, inner) => exp_uses_var(inner, vid)
    @cil.Exp::SizeOfE(inner) => exp_uses_var(inner, vid)
    @cil.Exp::AddrOf(lv) => lval_uses_var(lv, vid)
    @cil.Exp::StartOf(lv) => lval_uses_var(lv, vid)
    _ => false
  }
}

///|
/// Whether the lval is a DEREFERENCE of the variable -- the memory the
/// variable points at, not the variable itself.
fn lval_derefs_var(lv : @cil.LVal, vid : Int32) -> Bool {
  match lv.host {
    @cil.LHost::Mem(addr) => exp_uses_var(addr, vid)
    _ => false
  }
}

///|
/// Whether the expression ACCESSES the memory the variable points at. A
/// dereference (`*p`, `p[i]`, `p->f`) is an access; reading the pointer's
/// own value is not -- `p = NULL` after `free(p)` is the idiom that clears
/// the pointer, and reporting it was a false positive on
/// riantr/moonbit_openssh@0.2.4.
fn exp_derefs_var(exp : @cil.Exp, vid : Int32) -> Bool {
  match exp {
    @cil.Exp::Lval(lv) => lval_derefs_var(lv, vid)
    @cil.Exp::CastE(_, inner) => exp_derefs_var(inner, vid)
    @cil.Exp::UnOp(_, inner, _) => exp_derefs_var(inner, vid)
    @cil.Exp::BinOp(_, a, b, _) =>
      exp_derefs_var(a, vid) || exp_derefs_var(b, vid)
    @cil.Exp::AddrOf(lv) => lval_derefs_var(lv, vid)
    @cil.Exp::StartOf(lv) => lval_derefs_var(lv, vid)
    _ => false
  }
}

///|
/// Whether the instruction accesses the memory the variable points at.
fn instr_derefs_var(instr : @cil.Instr, vid : Int32) -> Bool {
  match instr {
    @cil.Instr::Set(lv, exp, _) =>
      exp_derefs_var(exp, vid) || lval_derefs_var(lv, vid)
    @cil.Instr::Call(lvopt, _, args, _) => {
      let ret_used = match lvopt {
        Some(lv) => lval_derefs_var(lv, vid)
        None => false
      }
      if ret_used {
        return true
      }
      for arg in args {
        if exp_derefs_var(arg, vid) {
          return true
        }
      }
      false
    }
    _ => false
  }
}

///|
/// A null pointer constant: the literal `0`, or the name `NULL`. In C both
/// are null pointer constants, and `NULL` is what almost every C file
/// writes. MEASURED on riantr/moonbit_openssh@0.2.4: with the literal alone,
/// the rule reported four mallocs that the NEXT LINE checks against NULL.
fn is_null_const(exp : @cil.Exp) -> Bool {
  match exp {
    @cil.Exp::Const(@cil.Constant::CInt64(0, _, _)) => true
    @cil.Exp::Lval(lv) =>
      match lv.host {
        @cil.LHost::Var(vi) => vi.vname == "NULL" || vi.vname == "__null"
        _ => false
      }
    @cil.Exp::CastE(_, inner) => is_null_const(inner)
    _ => false
  }
}

///|
/// Whether the expression is the lval itself.
fn exp_is_lval(exp : @cil.Exp, target : @cil.LVal) -> Bool {
  match exp {
    @cil.Exp::Lval(lv) => @cil.compare_lval(lv, target)
    @cil.Exp::CastE(_, inner) => exp_is_lval(inner, target)
    _ => false
  }
}

///|
/// Whether the condition of an `if` IS the pointer, with no comparison in it.
///
/// C's truthiness rule makes `if (p)` the SAME test as `if (p != NULL)`: a
/// pointer used as a condition is true exactly when it is not null, so the
/// comparison is IMPLICIT. There is no `BinOp` to read and no `NULL` to
/// match -- the condition IS the lval.
///
/// MEASURED on riantr/moonbit_TCPViewer: `src/native.c` reads
/// `char *p = (char *)malloc((size_t)fsz + 1);` and guards the result with
/// `if (p) {`, and C009 reported the allocation as unchecked. It is the
/// commonest way a C file checks an allocation, and the golden fixture only
/// covered `if (p != 0)`.
///
/// This is the CONDITION of an `if` and nothing else. A plain copy
/// (`q = p`) is not a check: it says nothing about whether `p` is null, and
/// a rule that read it as one would cancel the finding on every allocation
/// that is copied around.
fn is_truthiness_guard(cond : @cil.Exp, target : @cil.LVal) -> Bool {
  exp_is_lval(cond, target)
}

///|
/// Whether the expression compares the lval with a null pointer constant
/// anywhere inside it. The comparison can be the WHOLE condition
/// (`if (p == NULL)`) or NESTED in it (`if ((p = malloc(..)) == NULL || ..)`),
/// and the nested one is the case a top-level check misses.
///
/// The comparison can also be a NEGATION of the lval (`if (!p)`), which is
/// the same check written the other way round: for a pointer, "not p" is
/// "p is NULL". That is the commonest way a C file checks an allocation, so
/// a rule that does not read it reports a checked malloc as unchecked.
/// MEASURED on riantr/moonbit_PlatformIO@0.1.0: `process/native.c` writes
/// `WCHAR *quoted = (WCHAR *)malloc(capacity * sizeof(WCHAR)); if (!quoted)
/// return NULL;` and the rule reported it anyway.
///
/// The comparison is made on the LVAL, not on the variable name, because
/// the place a malloc lands in is not always a plain variable:
/// `*valp = malloc(..)` lands in the memory `valp` points at, and
/// `handles[i].path = malloc(..)` lands in a struct member. MEASURED on
/// riantr/moonbit_openssh@0.2.4: with the variable name alone, the rule
/// reported six checked mallocs as unchecked.
fn has_null_comparison(exp : @cil.Exp, target : @cil.LVal) -> Bool {
  match exp {
    @cil.Exp::BinOp(op, a, b, _) => {
      let direct = match op {
        @cil.BinOp::Eq | @cil.BinOp::Ne =>
          (exp_is_lval(a, target) && is_null_const(b)) ||
          (exp_is_lval(b, target) && is_null_const(a))
        _ => false
      }
      direct || has_null_comparison(a, target) || has_null_comparison(b, target)
    }
    @cil.Exp::UnOp(op, inner, _) => {
      let negated = match op {
        @cil.UnOp::LNot => true
        _ => false
      }
      (negated && exp_is_lval(inner, target)) ||
      has_null_comparison(inner, target)
    }
    @cil.Exp::CastE(_, inner) => has_null_comparison(inner, target)
    @cil.Exp::Question(a, b, c, _) =>
      has_null_comparison(a, target) ||
      has_null_comparison(b, target) ||
      has_null_comparison(c, target)
    _ => false
  }
}

///|
/// Whether the lval names one of the CIL's own temporaries. They are the
/// `__call_result_N` and `__retval_N` the conversion creates; a name the
/// SOURCE wrote is never one of them.
fn is_temp_lval(lv : @cil.LVal) -> Bool {
  match lv.host {
    @cil.LHost::Var(vi) => vi.vname.has_prefix("__")
    _ => false
  }
}

///|
/// The place the malloc's result ended up in.
///
/// CIL assigns the result to a TEMPORARY first (`__call_result_N`) and then
/// into the place the source names, and the place is what the guard is
/// written against: `p = malloc(..)` is checked as `p`, `*valp = malloc(..)`
/// as `*valp`.
///
/// The chain is followed only through the CIL's own temporaries, and it
/// stops at the FIRST assignment of the value. The value is often copied on
/// afterwards (`*out = p`), and that copy is not where the allocation
/// landed. MEASURED on riantr/moonbit_openssh@0.2.4: following the value
/// past the first variable made the rule report a checked malloc as
/// unchecked.
fn malloc_destination(
  stmts : Array[@cil.Stmt],
  stmt : @cil.Stmt,
  tmp : @cil.LVal,
) -> @cil.LVal {
  let mut current = tmp
  let mut hops = 0
  while hops < 4 {
    let mut next = None
    for later in stmts {
      if later.sid >= stmt.sid {
        match later.skind {
          @cil.StmtKind::Instr(instrs) =>
            for li in instrs {
              match li {
                @cil.Instr::Set(dst, exp, _) =>
                  if exp_is_lval(exp, current) {
                    next = Some(dst)
                    break
                  }
                _ => ()
              }
            }
          _ => ()
        }
      }
      if next is Some(_) {
        break
      }
    }
    match next {
      Some(dst) => {
        current = dst
        if !is_temp_lval(dst) {
          break
        }
        hops = hops + 1
      }
      None => break
    }
  }
  current
}

///|
/// The statements reachable from `start` through the CFG.
///
/// With `stop_at_return` the walk does not go past a `return`: a return ends
/// the path, so the code after it is not reachable from there. That is the
/// difference between a real use-after-free and the common C shape
///
///     if (bad) { free(p); return NULL; }
///     p[0] = x;
///
/// where the free is on the error path and the function returns.
fn reachable_from(start : @cil.Stmt, stop_at_return : Bool) -> Array[@cil.Stmt] {
  let out : Array[@cil.Stmt] = []
  let work : Array[@cil.Stmt] = [start]
  let seen : Array[Int32] = []
  while !work.is_empty() {
    let s = work.remove(0)
    if seen.contains(s.sid) {
      continue
    }
    seen.push(s.sid)
    if stop_at_return {
      match s.skind {
        @cil.StmtKind::Return(_, _) => continue
        _ => ()
      }
    }
    out.push(s)
    for next in s.succs {
      work.push(next)
    }
  }
  out
}

///|
/// Whether the place is compared with a null pointer constant on a path
/// that leaves the statement. This is what makes a malloc CHECKED.
fn has_null_guard(start : @cil.Stmt, target : @cil.LVal) -> Bool {
  for s in reachable_from(start, false) {
    match s.skind {
      @cil.StmtKind::If(cond, _, _, _) =>
        if has_null_comparison(cond, target) ||
          is_truthiness_guard(cond, target) {
          return true
        }
      @cil.StmtKind::Instr(instrs) =>
        for li in instrs {
          match li {
            @cil.Instr::Set(_, e, _) =>
              if has_null_comparison(e, target) {
                return true
              }
            _ => ()
          }
        }
      _ => ()
    }
  }
  false
}

///|
/// Whether the memory the pointer points at is accessed on a path that
/// leaves the free. The walk starts at the free's SUCCESSORS and stops at
/// a `return`.
fn use_after_free(free_stmt : @cil.Stmt, vid : Int32) -> Bool {
  for next in free_stmt.succs {
    for s in reachable_from(next, true) {
      match s.skind {
        @cil.StmtKind::Instr(instrs) =>
          for li in instrs {
            if instr_derefs_var(li, vid) {
              return true
            }
          }
        @cil.StmtKind::If(cond, _, _, _) =>
          if exp_derefs_var(cond, vid) {
            return true
          }
        _ => ()
      }
    }
  }
  false
}

///|
fn sort_by_sid(stmts : Array[@cil.Stmt]) -> Array[@cil.Stmt] {
  let out : Array[@cil.Stmt] = []
  for s in stmts {
    out.push(s)
  }
  for i in 0..<out.length() {
    for j in (i + 1)..<out.length() {
      if out[j].sid < out[i].sid {
        let tmp = out[i]
        out[i] = out[j]
        out[j] = tmp
      }
    }
  }
  out
}

///|
fn make_hit(
  path : String,
  rule : @rule.Rule,
  loc : @cil.Location,
) -> @core.RawHit {
  @core.RawHit::{
    rule_id: rule.id,
    language: "c",
    severity: rule.severity,
    cwe: rule.cwe,
    owasp: rule.owasp,
    message: rule.message,
    primary: {
      path,
      line: if loc.line > 0 {
        loc.line
      } else {
        1
      },
      column: 1,
      byte_offset: if loc.byte > 0 {
        loc.byte
      } else {
        0
      },
    },
    snippet: "",
    captures: Map([]),
    taint: @core.TaintVerdict::NotApplicable,
  }
}

///|
/// Find `p = malloc(...)` with no later null guard.
fn scan_unchecked_malloc(
  path : String,
  fundec : @cil.FunDec,
  rule : @rule.Rule,
  hits : Array[@core.RawHit],
) -> Unit {
  let (all_stmts, _) = @cil.find_stmts(fundec)
  let stmts = sort_by_sid(all_stmts)
  for stmt in stmts {
    match stmt.skind {
      @cil.StmtKind::Instr(instrs) =>
        for instr in instrs {
          match instr {
            @cil.Instr::Call(Some(lv), fn_exp, _, loc) =>
              if call_name(fn_exp) == Some("malloc") {
                // The place the result lands in is what the guard is
                // written against, so the temporary is followed to it.
                let dest = malloc_destination(stmts, stmt, lv)
                // The null check is looked for on the paths that LEAVE the
                // statement, not in the statements that follow it in the
                // source: the check may be the condition of the next `if`,
                // and it may be nested in that condition
                // (`if ((p = malloc(..)) == NULL)`).
                if !has_null_guard(stmt, dest) {
                  hits.push(make_hit(path, rule, loc))
                }
              }
            _ => ()
          }
        }
      _ => ()
    }
  }
}

///|
/// Find `free(p)` followed by any use of `p`.
fn scan_use_after_free(
  path : String,
  fundec : @cil.FunDec,
  rule : @rule.Rule,
  hits : Array[@core.RawHit],
) -> Unit {
  let (all_stmts, _) = @cil.find_stmts(fundec)
  let stmts = sort_by_sid(all_stmts)
  for stmt in stmts {
    match stmt.skind {
      @cil.StmtKind::Instr(instrs) =>
        for instr in instrs {
          match instr {
            @cil.Instr::Call(None, fn_exp, args, loc) =>
              if call_name(fn_exp) == Some("free") && args.length() > 0 {
                match exp_var_id(args[0]) {
                  Some(vid) =>
                    if use_after_free(stmt, vid) {
                      hits.push(make_hit(path, rule, loc))
                    }
                  None => ()
                }
              }
            _ => ()
          }
        }
      _ => ()
    }
  }
}

///|
/// Entry point used by the orchestrator for `language == "c"`.
pub fn analyze(
  path : String,
  text : String,
  rules : Array[@rule.Rule],
) -> CAnalysis {
  let c9 = find_rule(rules, "C009")
  let c10 = find_rule(rules, "C010")
  if c9 is None && c10 is None {
    return empty_analysis()
  }
  // Which IR rules the file actually skipped. A warning that says only
  // "MCIL parse failed" leaves the reader asking whether the file was
  // analysed partially or not at all; naming the rules says exactly which
  // analysis this file did not get.
  let skipped : Array[String] = []
  match c9 {
    Some(r) => skipped.push(r.id)
    None => ()
  }
  match c10 {
    Some(r) => skipped.push(r.id)
    None => ()
  }
  let skipped_note = if skipped.length() > 0 {
    "; IR rules skipped: " + skipped.join(", ")
  } else {
    ""
  }
  let cabs = @frontc.parse_c_source(text, path) catch {
    @frontc.ParseError(msg) =>
      return {
        hits: [],
        warnings: [warning(path, "MCIL parse failed: \{msg}\{skipped_note}")],
      }
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) =>
      return {
        hits: [],
        warnings: [
          warning(path, "MCIL conversion failed: \{msg}\{skipped_note}"),
        ],
      }
  }
  @cil.compute_file_cfg(cil_file)
  let hits : Array[@core.RawHit] = []
  for global in cil_file.globals {
    match global {
      @cil.GFun(fundec, _) => {
        match c9 {
          Some(rule) => scan_unchecked_malloc(path, fundec, rule, hits)
          None => ()
        }
        match c10 {
          Some(rule) => scan_use_after_free(path, fundec, rule, hits)
          None => ()
        }
      }
      _ => ()
    }
  }
  { hits, warnings: [], }
}
