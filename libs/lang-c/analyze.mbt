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
fn instr_uses_var(instr : @cil.Instr, vid : Int32) -> Bool {
  match instr {
    @cil.Instr::Set(lv, exp, _) =>
      lval_uses_var(lv, vid) || exp_uses_var(exp, vid)
    @cil.Instr::Call(lvopt, fn_exp, args, _) => {
      let ret_used = match lvopt {
        Some(lv) => lval_uses_var(lv, vid)
        None => false
      }
      if ret_used || exp_uses_var(fn_exp, vid) {
        return true
      }
      for arg in args {
        if exp_uses_var(arg, vid) {
          return true
        }
      }
      false
    }
    _ => false
  }
}

///|
fn is_zero(exp : @cil.Exp) -> Bool {
  match exp {
    @cil.Exp::Const(@cil.Constant::CInt64(0, _, _)) => true
    _ => false
  }
}

///|
fn is_null_guard(cond : @cil.Exp, vid : Int32) -> Bool {
  match cond {
    @cil.Exp::BinOp(@cil.BinOp::Eq, a, b, _) =>
      (exp_var_id(a) == Some(vid) && is_zero(b)) ||
      (exp_var_id(b) == Some(vid) && is_zero(a))
    @cil.Exp::BinOp(@cil.BinOp::Ne, a, b, _) =>
      (exp_var_id(a) == Some(vid) && is_zero(b)) ||
      (exp_var_id(b) == Some(vid) && is_zero(a))
    _ => false
  }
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
                match lval_var_id(lv) {
                  Some(vid) => {
                    // CIL assigns malloc's result to a temporary first, then
                    // casts it into the user variable. Follow that assignment
                    // so the null guard is matched against the user variable.
                    let mut target = vid
                    for later in stmts {
                      if later.sid >= stmt.sid {
                        match later.skind {
                          @cil.StmtKind::Instr(later_instrs) =>
                            for li in later_instrs {
                              match li {
                                @cil.Instr::Set(dst, exp, _) =>
                                  if exp_var_id(exp) == Some(vid) {
                                    match lval_var_id(dst) {
                                      Some(user_vid) => target = user_vid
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
                    let mut guarded = false
                    for later in stmts {
                      if later.sid > stmt.sid {
                        match later.skind {
                          @cil.StmtKind::If(cond, _, _, _) =>
                            if is_null_guard(cond, target) {
                              guarded = true
                            }
                          _ => ()
                        }
                      }
                    }
                    if !guarded {
                      hits.push(make_hit(path, rule, loc))
                    }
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
                  Some(vid) => {
                    let mut used_later = false
                    for later in stmts {
                      if later.sid > stmt.sid {
                        match later.skind {
                          @cil.StmtKind::Instr(later_instrs) =>
                            for li in later_instrs {
                              if instr_uses_var(li, vid) {
                                used_later = true
                              }
                            }
                          _ => ()
                        }
                      }
                    }
                    if used_later {
                      hits.push(make_hit(path, rule, loc))
                    }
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
  let cabs = @frontc.parse_c_source(text, path) catch {
    @frontc.ParseError(msg) =>
      return {
        hits: [],
        warnings: [warning(path, "MCIL parse failed: \{msg}")],
      }
  }
  let cil_file = @frontc.conv_file(cabs) catch {
    @frontc.ConversionError(msg) =>
      return {
        hits: [],
        warnings: [warning(path, "MCIL conversion failed: \{msg}")],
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
