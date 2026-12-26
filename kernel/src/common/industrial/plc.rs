//! Soft-PLC scan engine: deterministic read-inputs -> execute ->
//! write-outputs, tag database, Structured Text subset, ladder
//! subset, TON/CTU/R_TRIG function blocks, watchdog, scan stats.
//! Rust port of industrial/plc.py (26 Dec 2026); Python never ships.
//! NOT certified, NOT safety-rated. LLM output never writes outputs:
//! this deterministic engine is the sole output writer.
//!
//! GUID 9ee0ecca-441b-43f2-9ccf-e3be6c27aeb5 (industrial)
//! Clauses (industrial/CONTRACTS.md, UNPROVED until Rattle port):
//! requires { scan_ms > 0 }
//! ensures { llm_writes_outputs ≡ false }
//! ensures { watchdog_trips >= old(watchdog_trips) }

#[cfg(test)]
extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Value { Bool(bool), Real(f64), Int(i64) }
impl Value {
    pub fn as_bool(self) -> bool {
        match self { Value::Bool(b) => b, Value::Real(r) => r != 0.0, Value::Int(i) => i != 0 }
    }
    pub fn as_real(self) -> f64 {
        match self { Value::Bool(b) => if b { 1.0 } else { 0.0 }, Value::Real(r) => r, Value::Int(i) => i as f64 }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Io { Input, Output, Memory }
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Quality { Good, Bad, Stale }

pub struct Tag {
    pub name: String,
    pub value: Value,
    pub io: Io,
    pub quality: Quality,
}

pub struct TagDb { tags: Vec<Tag> }
impl Default for TagDb { fn default() -> Self { Self::new() } }
impl TagDb {
    pub fn new() -> Self { TagDb { tags: Vec::new() } }
    pub fn define(&mut self, name: &str, io: Io, init: Value) {
        let n = name.to_ascii_uppercase();
        if let Some(t) = self.tags.iter_mut().find(|t| t.name == n) {
            t.value = init; t.io = io; t.quality = Quality::Good; return;
        }
        self.tags.push(Tag { name: n, value: init, io, quality: Quality::Good });
    }
    pub fn get(&self, name: &str) -> Option<Value> {
        let n = name.to_ascii_uppercase();
        self.tags.iter().find(|t| t.name == n).map(|t| t.value)
    }
    /// Write fails closed on unknown tag (no silent creation/coercion).
    pub fn set(&mut self, name: &str, v: Value) -> bool {
        let n = name.to_ascii_uppercase();
        match self.tags.iter_mut().find(|t| t.name == n) {
            Some(t) => { t.value = v; t.quality = Quality::Good; true }
            None => false,
        }
    }
    pub fn mark_bad(&mut self, name: &str) {
        let n = name.to_ascii_uppercase();
        if let Some(t) = self.tags.iter_mut().find(|t| t.name == n) { t.quality = Quality::Bad; }
    }
    pub fn tags(&self) -> &[Tag] { &self.tags }
}

// ---- Structured Text subset ----
// Statements: name := expr;  IF expr THEN .. ELSIF .. ELSE .. END_IF;
// Expressions: AND OR NOT, comparisons, + - * /, parentheses, literals, tags.
#[derive(Clone, Debug, PartialEq)]
enum Tok { Num(f64), Id(String), Op(&'static str) }

fn tokenize(s: &str) -> Result<Vec<Tok>, String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_whitespace() { i += 1; continue; }
        if s[i..].starts_with("(*") {
            match s[i + 2..].find("*)") {
                Some(j) => { i += 2 + j + 2; continue; }
                None => return Err(String::from("ST: unterminated comment")),
            }
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && ((b[i] as char).is_ascii_digit() || b[i] == b'.') { i += 1; }
            let v: f64 = s[start..i].parse().map_err(|_| String::from("ST: bad number"))?;
            out.push(Tok::Num(v));
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < b.len() && ((b[i] as char).is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
            out.push(Tok::Id(s[start..i].to_ascii_uppercase()));
            continue;
        }
        let two = if i + 1 < b.len() { &s[i..i + 2] } else { "" };
        let op = match two {
            ":=" => Some(":="), "<=" => Some("<="), ">=" => Some(">="), "<>" => Some("<>"),
            _ => match c {
                '(' => Some("("), ')' => Some(")"), '+' => Some("+"), '-' => Some("-"),
                '*' => Some("*"), '/' => Some("/"), '<' => Some("<"), '>' => Some(">"),
                '=' => Some("="), ';' => Some(";"), _ => None,
            },
        };
        match op {
            Some(o) => { out.push(Tok::Op(o)); i += o.len(); }
            None => return Err(alloc::format!("ST: bad char at {:?}", &s[i..core::cmp::min(i + 12, s.len())])),
        }
    }
    Ok(out)
}

#[derive(Clone, Debug)]
enum Expr {
    Lit(Value), Tag(String), Not(alloc::boxed::Box<Expr>), Neg(alloc::boxed::Box<Expr>),
    And(alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
    Or(alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
    Cmp(&'static str, alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
    Bin(&'static str, alloc::boxed::Box<Expr>, alloc::boxed::Box<Expr>),
}
#[derive(Clone, Debug)]
enum Stmt {
    Assign(String, Expr),
    If(Vec<(Expr, Vec<Stmt>)>, Vec<Stmt>),
}

pub struct StProgram { prog: Vec<Stmt> }

struct Parser { toks: Vec<Tok>, i: usize }
impl Parser {
    fn peek(&self) -> Option<&Tok> { self.toks.get(self.i) }
    fn next(&mut self) -> Option<Tok> { let t = self.toks.get(self.i).cloned(); if t.is_some() { self.i += 1; } t }
    fn expect_op(&mut self, v: &str) -> Result<(), String> {
        match self.next() {
            Some(Tok::Op(o)) if o == v => Ok(()),
            t => Err(alloc::format!("ST: expected {} got {:?}", v, t)),
        }
    }
    fn at_id(&self, v: &str) -> bool { matches!(self.peek(), Some(Tok::Id(id)) if id == v) }
    fn block(&mut self, stops: &[&str]) -> Result<Vec<Stmt>, String> {
        let mut out = Vec::new();
        while let Some(Tok::Id(id)) = self.peek() {
            if stops.contains(&id.as_str()) { break; }
            out.push(self.stmt()?);
        }
        while self.peek().is_some() && !matches!(self.peek(), Some(Tok::Id(id)) if stops.contains(&id.as_str())) {
            out.push(self.stmt()?);
        }
        Ok(out)
    }
    fn stmt(&mut self) -> Result<Stmt, String> {
        if self.at_id("IF") {
            self.next();
            let cond = self.expr()?;
            if !self.at_id("THEN") { return Err(String::from("ST: expected THEN")); }
            self.next();
            let mut arms = alloc::vec![(cond, self.block(&["ELSIF", "ELSE", "END_IF"])?)];
            while self.at_id("ELSIF") {
                self.next();
                let c = self.expr()?;
                if !self.at_id("THEN") { return Err(String::from("ST: expected THEN")); }
                self.next();
                arms.push((c, self.block(&["ELSIF", "ELSE", "END_IF"])?));
            }
            let mut els = Vec::new();
            if self.at_id("ELSE") { self.next(); els = self.block(&["END_IF"])?; }
            if !self.at_id("END_IF") { return Err(String::from("ST: expected END_IF")); }
            self.next();
            self.expect_op(";")?;
            return Ok(Stmt::If(arms, els));
        }
        match self.next() {
            Some(Tok::Id(name)) => {
                self.expect_op(":=")?;
                let e = self.expr()?;
                self.expect_op(";")?;
                Ok(Stmt::Assign(name, e))
            }
            t => Err(alloc::format!("ST: expected tag got {:?}", t)),
        }
    }
    fn expr(&mut self) -> Result<Expr, String> { self.or() }
    fn or(&mut self) -> Result<Expr, String> {
        let mut n = self.and()?;
        while self.at_id("OR") { self.next(); n = Expr::Or(alloc::boxed::Box::new(n), alloc::boxed::Box::new(self.and()?)); }
        Ok(n)
    }
    fn and(&mut self) -> Result<Expr, String> {
        let mut n = self.cmp()?;
        while self.at_id("AND") { self.next(); n = Expr::And(alloc::boxed::Box::new(n), alloc::boxed::Box::new(self.cmp()?)); }
        Ok(n)
    }
    fn cmp(&mut self) -> Result<Expr, String> {
        let n = self.add()?;
        if let Some(Tok::Op(o)) = self.peek() {
            if ["<", ">", "<=", ">=", "=", "<>"].contains(o) {
                let op = *o; self.next();
                return Ok(Expr::Cmp(op, alloc::boxed::Box::new(n), alloc::boxed::Box::new(self.add()?)));
            }
        }
        Ok(n)
    }
    fn add(&mut self) -> Result<Expr, String> {
        let mut n = self.mul()?;
        while matches!(self.peek(), Some(Tok::Op("+")) | Some(Tok::Op("-"))) {
            let op = match self.next() { Some(Tok::Op(o)) => o, _ => unreachable!() };
            n = Expr::Bin(op, alloc::boxed::Box::new(n), alloc::boxed::Box::new(self.mul()?));
        }
        Ok(n)
    }
    fn mul(&mut self) -> Result<Expr, String> {
        let mut n = self.unary()?;
        while matches!(self.peek(), Some(Tok::Op("*")) | Some(Tok::Op("/"))) {
            let op = match self.next() { Some(Tok::Op(o)) => o, _ => unreachable!() };
            n = Expr::Bin(op, alloc::boxed::Box::new(n), alloc::boxed::Box::new(self.unary()?));
        }
        Ok(n)
    }
    fn unary(&mut self) -> Result<Expr, String> {
        if self.at_id("NOT") { self.next(); return Ok(Expr::Not(alloc::boxed::Box::new(self.unary()?))); }
        if matches!(self.peek(), Some(Tok::Op("-"))) { self.next(); return Ok(Expr::Neg(alloc::boxed::Box::new(self.unary()?))); }
        self.atom()
    }
    fn atom(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Num(v)) => Ok(Expr::Lit(Value::Real(v))),
            Some(Tok::Id(id)) if id == "TRUE" => Ok(Expr::Lit(Value::Bool(true))),
            Some(Tok::Id(id)) if id == "FALSE" => Ok(Expr::Lit(Value::Bool(false))),
            Some(Tok::Id(id)) => Ok(Expr::Tag(id)),
            Some(Tok::Op("(")) => { let e = self.expr()?; self.expect_op(")")?; Ok(e) }
            t => Err(alloc::format!("ST: unexpected {:?}", t)),
        }
    }
}

impl StProgram {
    pub fn compile(src: &str) -> Result<Self, String> {
        let mut p = Parser { toks: tokenize(src)?, i: 0 };
        let prog = p.block(&[])?;
        if p.i < p.toks.len() { return Err(String::from("ST: trailing tokens")); }
        Ok(StProgram { prog })
    }
    fn eval(&self, e: &Expr, db: &TagDb) -> Result<Value, String> {
        Ok(match e {
            Expr::Lit(v) => *v,
            Expr::Tag(n) => db.get(n).ok_or_else(|| alloc::format!("ST: unknown tag {}", n))?,
            Expr::Not(a) => Value::Bool(!self.eval(a, db)?.as_bool()),
            Expr::Neg(a) => Value::Real(-self.eval(a, db)?.as_real()),
            Expr::And(a, b) => Value::Bool(self.eval(a, db)?.as_bool() && self.eval(b, db)?.as_bool()),
            Expr::Or(a, b) => Value::Bool(self.eval(a, db)?.as_bool() || self.eval(b, db)?.as_bool()),
            Expr::Cmp(op, a, b) => {
                let (x, y) = (self.eval(a, db)?.as_real(), self.eval(b, db)?.as_real());
                Value::Bool(match *op {
                    "<" => x < y, ">" => x > y, "<=" => x <= y, ">=" => x >= y,
                    "=" => x == y, _ => x != y,
                })
            }
            Expr::Bin(op, a, b) => {
                let (x, y) = (self.eval(a, db)?.as_real(), self.eval(b, db)?.as_real());
                Value::Real(match *op {
                    "+" => x + y, "-" => x - y, "*" => x * y,
                    _ => if y != 0.0 { x / y } else { 0.0 },
                })
            }
        })
    }
    fn run_block(&self, stmts: &[Stmt], db: &mut TagDb) -> Result<(), String> {
        for s in stmts {
            match s {
                Stmt::Assign(name, e) => {
                    let v = self.eval(e, db)?;
                    if !db.set(name, v) { return Err(alloc::format!("ST: assign unknown tag {}", name)); }
                }
                Stmt::If(arms, els) => {
                    let mut done = false;
                    for (cond, body) in arms {
                        if self.eval(cond, db)?.as_bool() { self.run_block(body, db)?; done = true; break; }
                    }
                    if !done { self.run_block(els, db)?; }
                }
            }
        }
        Ok(())
    }
    pub fn run(&self, db: &mut TagDb) -> Result<(), String> { self.run_block(&self.prog, db) }
}

// ---- Ladder subset ----
// Rungs: (parallel branches, coil); branch = series contacts (tag, normally_closed).
pub struct Ladder { pub rungs: Vec<(Vec<Vec<(String, bool)>>, String)> }
impl Ladder {
    pub fn run(&self, db: &mut TagDb) -> Result<(), String> {
        for (branches, coil) in &self.rungs {
            let mut power = false;
            for branch in branches {
                let mut all = true;
                for (tag, nc) in branch {
                    let v = db.get(tag).ok_or_else(|| alloc::format!("ladder: unknown tag {}", tag))?.as_bool();
                    if v == *nc { all = false; break; }
                }
                if all { power = true; break; }
            }
            if !db.set(coil, Value::Bool(power)) {
                return Err(alloc::format!("ladder: unknown coil {}", coil));
            }
        }
        Ok(())
    }
}

// ---- Function blocks ----
pub struct Ton { pub pt: u32, pub et: u32, pub q: bool }
impl Ton {
    pub fn new(preset_scans: u32) -> Self { Ton { pt: preset_scans, et: 0, q: false } }
    pub fn call(&mut self, input: bool) -> bool {
        self.et = if input { self.et.saturating_add(1) } else { 0 };
        self.q = self.et >= self.pt;
        self.q
    }
}
pub struct Ctu { pub pv: u32, pub cv: u32, pub q: bool, prev: bool }
impl Ctu {
    pub fn new(preset: u32) -> Self { Ctu { pv: preset, cv: 0, q: false, prev: false } }
    pub fn call(&mut self, cu: bool, reset: bool) -> bool {
        if reset { self.cv = 0; } else if cu && !self.prev { self.cv = self.cv.saturating_add(1); }
        self.prev = cu;
        self.q = self.cv >= self.pv;
        self.q
    }
}
pub struct RTrig { prev: bool }
impl Default for RTrig { fn default() -> Self { Self::new() } }
impl RTrig {
    pub fn new() -> Self { RTrig { prev: false } }
    pub fn call(&mut self, input: bool) -> bool {
        let q = input && !self.prev;
        self.prev = input;
        q
    }
}

// ---- Scan engine ----
pub enum Program { St(StProgram), Ladder(Ladder) }
impl Program {
    fn run(&self, db: &mut TagDb) -> Result<(), String> {
        match self { Program::St(p) => p.run(db), Program::Ladder(l) => l.run(db) }
    }
}

pub struct Plc {
    pub db: TagDb,
    pub scan_ms: u32,
    pub watchdog_ms: u32,
    programs: Vec<Program>,
    pub scan_count: u64,
    pub watchdog_trips: u64,
    pub fault: Option<String>,
    total_us: u64,
    max_us: u64,
}
impl Plc {
    pub fn new(scan_ms: u32, watchdog_ms: u32) -> Self {
        Plc { db: TagDb::new(), scan_ms, watchdog_ms, programs: Vec::new(),
              scan_count: 0, watchdog_trips: 0, fault: None, total_us: 0, max_us: 0 }
    }
    pub fn add(&mut self, p: Program) { self.programs.push(p); }
    /// One scan. `now_us` is a monotonic microsecond clock supplied by
    /// the caller (kernel timer / host test clock): inputs are read by
    /// the caller into the tag DB before, outputs read back after --
    /// execute is the only writer in between.
    pub fn scan(&mut self, now_us: &dyn Fn() -> u64) -> Result<u64, String> {
        let t0 = now_us();
        for p in &self.programs {
            if let Err(e) = p.run(&mut self.db) {
                self.fault = Some(e.clone());
                return Err(e);
            }
        }
        let dt = now_us().saturating_sub(t0);
        self.total_us += dt;
        if dt > self.max_us { self.max_us = dt; }
        self.scan_count += 1;
        if dt > (self.watchdog_ms as u64) * 1000 { self.watchdog_trips += 1; }
        Ok(dt)
    }
    pub fn mean_us(&self) -> u64 { if self.scan_count == 0 { 0 } else { self.total_us / self.scan_count } }
    pub fn max_us(&self) -> u64 { self.max_us }
}

/// Tank-fill demo program (same logic as the Python prototype/HMI).
pub const TANK_ST: &str = "
  HIGH := LEVEL >= 90.0;
  IF STOP OR HIGH THEN RUNNING := FALSE;
  ELSIF START THEN RUNNING := TRUE; END_IF;
  PUMP := RUNNING AND NOT HIGH;
  ALARM := LEVEL >= 95.0;
";

pub fn tank_plc() -> Result<Plc, String> {
    let mut plc = Plc::new(10, 50);
    plc.db.define("LEVEL", Io::Input, Value::Real(20.0));
    plc.db.define("START", Io::Input, Value::Bool(true));
    plc.db.define("STOP", Io::Input, Value::Bool(false));
    plc.db.define("PUMP", Io::Output, Value::Bool(false));
    plc.db.define("ALARM", Io::Output, Value::Bool(false));
    plc.db.define("RUNNING", Io::Memory, Value::Bool(false));
    plc.db.define("HIGH", Io::Memory, Value::Bool(false));
    plc.add(Program::St(StProgram::compile(TANK_ST)?));
    Ok(plc)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tank_demo() {
        let mut plc = tank_plc().unwrap();
        let clock = || 0u64;
        for _ in 0..30 {
            plc.scan(&clock).unwrap();
            if plc.db.get("PUMP").unwrap().as_bool() {
                let l = plc.db.get("LEVEL").unwrap().as_real();
                plc.db.set("LEVEL", Value::Real(l + 3.0));
            }
        }
        assert!(!plc.db.get("PUMP").unwrap().as_bool());
        assert!(plc.db.get("LEVEL").unwrap().as_real() >= 90.0);
        assert_eq!(plc.scan_count, 30);
    }
    #[test]
    fn st_arith_and_errors() {
        let mut db = TagDb::new();
        db.define("A", Io::Memory, Value::Real(0.0));
        StProgram::compile("A := (2.0 + 3.0) * 4.0;").unwrap().run(&mut db).unwrap();
        assert_eq!(db.get("A").unwrap().as_real(), 20.0);
        assert!(StProgram::compile("A := ;").is_err());
        assert!(StProgram::compile("NOPE := 1.0;").unwrap().run(&mut db).is_err());
        assert!(!db.set("GHOST", Value::Bool(true)));
    }
    #[test]
    fn ladder_seal_in() {
        let mut db = TagDb::new();
        for n in ["START", "STOP", "RUN"] { db.define(n, Io::Memory, Value::Bool(false)); }
        let lad = Ladder { rungs: alloc::vec![(
            alloc::vec![
                alloc::vec![(String::from("START"), false), (String::from("STOP"), true)],
                alloc::vec![(String::from("RUN"), false), (String::from("STOP"), true)],
            ],
            String::from("RUN"))] };
        db.set("START", Value::Bool(true)); lad.run(&mut db).unwrap();
        assert!(db.get("RUN").unwrap().as_bool());
        db.set("START", Value::Bool(false)); lad.run(&mut db).unwrap();
        assert!(db.get("RUN").unwrap().as_bool()); // sealed in
        db.set("STOP", Value::Bool(true)); lad.run(&mut db).unwrap();
        assert!(!db.get("RUN").unwrap().as_bool());
    }
    #[test]
    fn function_blocks() {
        let mut ton = Ton::new(3);
        assert!(!ton.call(true)); assert!(!ton.call(true)); assert!(ton.call(true));
        assert!(!ton.call(false));
        let mut ctu = Ctu::new(2);
        assert!(!ctu.call(true, false)); assert!(!ctu.call(true, false));
        assert!(ctu.call(false, false) == false); assert!(ctu.call(true, false));
        let mut rt = RTrig::new();
        assert!(rt.call(true)); assert!(!rt.call(true)); assert!(!rt.call(false)); assert!(rt.call(true));
    }
    #[test]
    fn watchdog_trips() {
        let mut plc = tank_plc().unwrap();
        // clock jumps 60ms per call -> over 50ms watchdog
        let cell = core::cell::Cell::new(0u64);
        let c2 = || { cell.set(cell.get() + 60_000); cell.get() };
        plc.scan(&c2).unwrap();
        assert_eq!(plc.watchdog_trips, 1);
    }
}
