//! Turns stack-machine code (Java and .NET) into statements. Shared by both decompilers.
use crate::decompile::{Kind, Line};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub enum Ty { #[default] Unknown, Bool, Char, Number, Object }

/// One value on the stack, written as source code.
#[derive(Clone, Default)]
pub struct E {
    pub t: String,
    /// Needs no brackets inside a larger expression.
    pub atom: bool,
    /// Reads nothing that a statement could change, apart from local variables.
    pub pure: bool,
    pub ty: Ty,
    /// The opposite, for conditions.
    pub neg: Option<String>,
    /// Two values compared by a three-way compare instruction.
    pub cmp: Option<(String, String)>,
    /// Marks an object that was created but not constructed yet.
    pub fresh: Option<u64>,
    /// Takes two places on the Java stack.
    pub wide: bool,
}
/// Marks a new array that may still get its first values.
pub const ARRAY: u64 = u64::MAX - 1;
impl E {
    pub fn atom(t: impl Into<String>, ty: Ty) -> E { E { t: t.into(), atom: true, pure: true, ty, ..E::default() } }
    /// A field, call or array element.
    pub fn read(t: impl Into<String>, ty: Ty) -> E { E { t: t.into(), atom: true, ty, ..E::default() } }
    pub fn sum(t: String, ty: Ty, pure: bool) -> E { E { t, pure, ty, ..E::default() } }
    pub fn p(&self) -> String { if self.atom { self.t.clone() } else { format!("({})", self.t) } }
    pub fn compare(a: &E, op: &str, b: &E) -> E {
        let not = match op { "==" => "!=", "!=" => "==", "<" => ">=", ">=" => "<", ">" => "<=", _ => ">" };
        // x == false is written as !x.
        if a.ty == Ty::Bool && matches!(op, "==" | "!=") && matches!(b.t.as_str(), "0" | "1" | "false" | "true") {
            let same = matches!(b.t.as_str(), "1" | "true") == (op == "==");
            let (y, n) = (a.yes(), a.no());
            return E { t: if same { y.clone() } else { n.clone() }, neg: Some(if same { n } else { y }), pure: a.pure, ty: Ty::Bool, ..E::default() };
        }
        let b = if a.ty == Ty::Char { b.to(Ty::Char) } else { b.clone() };
        E { t: format!("{} {op} {}", a.p(), b.p()), neg: Some(format!("{} {not} {}", a.p(), b.p())), pure: a.pure && b.pure, ty: Ty::Bool, ..E::default() }
    }
    /// Not constructed yet, so it cannot be put into a variable.
    fn held(&self) -> bool { self.fresh.is_some_and(|f| f != ARRAY) }
    fn zero(&self) -> &'static str { if self.ty == Ty::Object { "null" } else { "0" } }
    /// As a condition.
    pub fn yes(&self) -> String { if self.ty == Ty::Bool { self.t.clone() } else { format!("{} != {}", self.p(), self.zero()) } }
    pub fn no(&self) -> String {
        if let Some(n) = &self.neg { return n.clone() }
        if self.ty == Ty::Bool { format!("!{}", self.p()) } else { format!("{} == {}", self.p(), self.zero()) }
    }
    /// Numbers are used for true, false and letters. This writes them the way the receiver sees them.
    pub fn to(&self, ty: Ty) -> E {
        let v = match (ty, self.t.as_str()) {
            (Ty::Bool, "0") => "false".to_string(),
            (Ty::Bool, "1") => "true".to_string(),
            (Ty::Char, t) => match t.parse::<u32>().ok().and_then(char::from_u32) {
                Some('\'') => "'\\''".into(), Some('\\') => "'\\\\'".into(), Some('\n') => "'\\n'".into(), Some('\r') => "'\\r'".into(), Some('\t') => "'\\t'".into(), Some('\0') => "'\\0'".into(),
                Some(c) if !c.is_control() => format!("'{c}'"),
                _ => return self.clone(),
            },
            _ => return self.clone(),
        };
        E::atom(v, ty)
    }
}

pub fn quote(t: &str) -> String {
    let mut o = String::from("\"");
    for (n, c) in t.chars().enumerate() {
        if n >= 400 { o.push_str("..."); break }
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"), '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"),
            c if c.is_control() || matches!(c as u32, 0x200b..=0x200f | 0x202a..=0x202e | 0xd800..=0xf8ff | 0xfffd) => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o + "\""
}

/// Names in hostile files can hold anything. Odd letters are replaced, so code cannot be faked.
pub fn clean(n: &str) -> String {
    let odd = |c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '<' | '>' | '-' | '`' | '/' | '[' | ']'));
    if n.is_empty() { return "_".into() }
    if n.chars().count() <= 120 && !n.contains(odd) { return n.into() }
    n.chars().take(120).map(|c| if odd(c) { format!("_{:x}", c as u32) } else { c.to_string() }).collect()
}

fn mentions(t: &str, var: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '$'));
    t.match_indices(var).any(|(i, _)| !word(t[..i].chars().next_back()) && !word(t[i + var.len()..].chars().next()))
}

/// Runs the code symbolically, one straight pass.
#[derive(Default)]
pub struct Sim { pub stack: Vec<E>, pub lines: Vec<Line>, pub ip: u64, pub targets: HashSet<u64>, depth: HashMap<u64, usize>, temps: usize, ended: bool }

impl Sim {
    pub fn push(&mut self, mut e: E) {
        if e.t.len() > 1500 { e = self.temp(e) }
        // Real programs need far less.
        if self.stack.len() > 1000 { self.stack.remove(0); }
        self.stack.push(e);
    }
    pub fn pop(&mut self) -> E { self.stack.pop().unwrap_or_else(|| E::atom("stack", Ty::Unknown)) }
    pub fn pops(&mut self, n: usize) -> Vec<E> { let mut v: Vec<E> = (0..n).map(|_| self.pop()).collect(); v.reverse(); v }
    fn raw(&mut self, text: String, kind: Kind) {
        let text = if text.contains('\u{1}') { text.replace('\u{1}', "") } else { text };
        self.lines.push(Line { ip: self.ip, text, kind, gone: false }) }
    fn temp(&mut self, e: E) -> E {
        self.temps += 1;
        let n = format!("t{}", self.temps);
        self.raw(format!("{n} = {};", e.t), Kind::Plain);
        E { wide: e.wide, ..E::atom(n, e.ty) }
    }
    /// Puts one waiting value into a variable. Copies of a new array share it.
    fn save(&mut self, i: usize) {
        let e = self.stack[i].clone();
        let t = self.temp(e.clone());
        if e.fresh == Some(ARRAY) { for o in &mut self.stack[i + 1..] { if o.fresh == e.fresh && o.t == e.t { *o = t.clone() } } }
        self.stack[i] = t;
    }
    /// `new int[] {1, 2, 3}` is stored as one step for each value. False when this is an ordinary store.
    pub fn element(&mut self, a: &E, at: &E, v: &E) -> bool {
        let Some(top) = self.stack.last_mut().filter(|e| e.fresh == Some(ARRAY) && a.fresh == e.fresh && a.t == e.t) else { return false };
        let n = top.t.matches('\u{1}').count();
        if at.t != n.to_string() || top.t.len() > 1200 || v.t.contains('\u{1}') {
            // The array gets a name, and both copies use it.
            let i = self.stack.len() - 1;
            self.save(i);
            let name = self.stack[i].t.clone();
            self.emit(format!("{name}[{}] = {};", at.t, v.t));
            return true;
        }
        top.t = if n == 0 { let b = top.t.rfind(|c: char| c.is_ascii_digit()).map_or(0, |e| e + 1); let s = top.t[..b].rfind('[').map_or(b, |s| s + 1); format!("{}{} {{\u{1}{}}}", &top.t[..s], &top.t[b..], v.t) } else { format!("{}, \u{1}{}}}", &top.t[..top.t.len() - 1], v.t) };
        true
    }
    /// Waiting values must be worked out before something changes what they read.
    fn settle(&mut self, var: Option<&str>) {
        for i in 0..self.stack.len() {
            let e = &self.stack[i];
            if !e.held() && (!e.pure || var.is_some_and(|v| mentions(&e.t, v))) { self.save(i) }
        }
    }
    pub fn emit(&mut self, text: String) { self.settle(None); self.raw(text, Kind::Plain) }
    pub fn store(&mut self, var: &str, e: E) {
        self.settle(Some(var));
        self.raw(format!("{var} = {};", e.t), Kind::Plain);
    }
    /// Adds to a local variable.
    pub fn change(&mut self, var: &str, text: String) { self.settle(Some(var)); self.raw(text, Kind::Plain) }
    pub fn dup(&mut self) {
        let e = self.pop();
        let e = if e.fresh.is_some() || (e.pure && e.atom) { e } else { self.settle(None); self.temp(e) };
        self.stack.push(e.clone());
        self.stack.push(e);
    }
    /// Makes every waiting value safe to reorder.
    pub fn fix(&mut self) {
        for i in 0..self.stack.len() { let e = &self.stack[i]; if !e.held() && !(e.pure && e.atom) { self.save(i) } }
    }
    /// Values that stay on the stack across a jump live in variables named after their place.
    fn slots(&mut self) {
        for i in 0..self.stack.len() {
            let n = format!("s{i}");
            if self.stack[i].fresh == Some(ARRAY) { self.save(i) }
            let e = &self.stack[i];
            if e.t == n || e.held() { continue }
            if self.stack[i + 1..].iter().any(|o| mentions(&o.t, &n)) { for k in i + 1..self.stack.len() { let o = self.stack[k].clone(); if mentions(&o.t, &n) { self.stack[k] = self.temp(o) } } }
            let e = self.stack[i].clone();
            self.raw(format!("{n} = {};", e.t), Kind::Plain);
            self.stack[i] = E { wide: e.wide, ..E::atom(n, e.ty) };
        }
    }
    /// Call before each instruction.
    pub fn enter(&mut self, ip: u64) {
        if self.ended {
            self.stack.clear();
            for i in 0..self.depth.get(&ip).copied().unwrap_or(0) { self.stack.push(E::atom(format!("s{i}"), Ty::Unknown)) }
            self.ended = false;
            self.ip = ip;
        } else if self.targets.contains(&ip) {
            self.slots();
            self.ip = ip;
        } else { self.ip = ip }
    }
    /// An exception handler starts here with the exception on the stack.
    pub fn handler(&mut self, name: Option<&str>) { self.stack.clear(); if let Some(n) = name { self.stack.push(E::atom(n, Ty::Object)) } self.ended = false }
    fn leaves(&mut self, to: u64) { let n = self.stack.len(); self.depth.entry(to).or_insert(n); }
    pub fn branch(&mut self, c: E, to: u64) {
        // The condition is worked out first when saving the other values would change it.
        let c = if self.stack.is_empty() { c } else if c.pure { c } else { self.settle(None); let y = c.yes(); let t = self.temp(E { t: y, ty: Ty::Bool, ..E::default() }); E { ty: Ty::Bool, ..t } };
        self.slots();
        self.leaves(to);
        self.raw(String::new(), Kind::If(c.yes(), c.no(), to));
    }
    pub fn jump(&mut self, to: u64) { self.slots(); self.leaves(to); self.raw(String::new(), Kind::Jump(to)); self.ended = true }
    pub fn leave(&mut self, to: u64) { self.stack.clear(); self.raw(String::new(), Kind::Jump(to)); self.ended = true }
    pub fn switch(&mut self, on: E, cases: Vec<(String, u64)>, ends: bool) {
        self.slots();
        for c in &cases { self.leaves(c.1) }
        self.raw(format!("switch ({}) {{", on.t), Kind::Switch(cases));
        self.ended = ends;
    }
    pub fn end(&mut self, text: String) { self.emit(text); self.lines.last_mut().unwrap().kind = Kind::End; self.ended = true }
    /// The code ends here without a statement of its own.
    pub fn stop(&mut self) { self.ended = true }
}

/// What a program is able to do, judged by the functions and texts it uses.
/// A pattern is `Type.method`, or a piece of text when it starts with a quote.
pub fn abilities(list: &[(&str, &str, &[&str])], calls: &std::collections::BTreeSet<String>, texts: &HashSet<String>) -> Vec<(String, String, String)> {
    list.iter().filter_map(|(name, text, api)| {
        let hit: Vec<&str> = api.iter().copied().filter(|p| match p.strip_prefix('"') { Some(p) => texts.iter().any(|t| t.contains(p)), None => calls.contains(*p) }).map(|p| p.trim_start_matches('"')).collect();
        (!hit.is_empty()).then(|| (name.to_string(), text.to_string(), hit.join(", ")))
    }).collect()
}
