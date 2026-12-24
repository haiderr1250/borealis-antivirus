//! Decompiles .NET programs into C#-like source. Reads the tables itself and never runs or loads the program.
use crate::decompile::{Kind, Line, Output, structure};
use crate::stack::{ARRAY, E, Sim, Ty, clean, quote};
use borealis_pe::Clr;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

const MAX_LINES: usize = 150_000;
const MAX_INSTRUCTIONS: usize = 8_000;
const TIME: Duration = Duration::from_secs(20);

fn u16_at(d: &[u8], o: usize) -> Option<u32> { Some(u16::from_le_bytes(d.get(o..o.checked_add(2)?)?.try_into().ok()?) as u32) }
fn u32_at(d: &[u8], o: usize) -> Option<u32> { Some(u32::from_le_bytes(d.get(o..o.checked_add(4)?)?.try_into().ok()?)) }

// ---------------------------------------------------------------- tables

/// Columns of each table: w and d are numbers, s text, g and b other heaps, two hex digits a row of that table, x and a letter a coded index.
const SCHEMA: [&str; 0x2d] = [
    "w s g g g", "xl s s", "d s s xa 04 06", "04", "w s b", "06", "d w w s b 08", "08", "w w s", "02 xa", "xf s b", "w xb b", "xc xk b", "xd b", "w xe b", "w d 02",
    "d 04", "b", "02 14", "14", "w s xa", "02 17", "17", "w s b", "w 06 xg", "02 xh xh", "s", "b", "w xi s 1a", "d 04", "d d", "d",
    "d w w w w d b s s", "d", "d d d", "w w w w d b s s b", "d 23", "d d d 23", "d s b", "d d s s xj", "d d s xj", "02 02", "w w xm s", "xh b", "2a xa",
];
const NONE: u8 = 0xff;
fn coded(c: u8) -> (u32, &'static [u8]) {
    match c {
        b'a' => (2, &[2, 1, 0x1b]), b'b' => (2, &[4, 8, 0x17]),
        b'c' => (5, &[6, 4, 1, 2, 8, 9, 0xa, 0, 0xe, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b]),
        b'd' => (1, &[4, 8]), b'e' => (2, &[2, 6, 0x20]), b'f' => (3, &[2, 1, 0x1a, 6, 0x1b]), b'g' => (1, &[0x14, 0x17]), b'h' => (1, &[6, 0xa]),
        b'i' => (1, &[4, 6]), b'j' => (2, &[0x26, 0x23, 0x27]), b'k' => (3, &[NONE, NONE, 6, 0xa]), b'l' => (2, &[0, 0x1a, 0x23, 1]), _ => (1, &[2, 6]),
    }
}

#[derive(Default, Clone, Copy)]
struct Table { at: usize, rows: u32, size: usize }
struct Meta<'a> { tables: &'a [u8], t: Vec<Table>, cols: Vec<Vec<(usize, usize)>>, strings: &'a [u8], blobs: &'a [u8], user: &'a [u8] }

fn packed(d: &[u8], at: &mut usize) -> Option<u32> {
    let b = *d.get(*at)? as u32;
    let (v, n) = if b < 0x80 { (b, 1) } else if b < 0xc0 { ((b & 0x3f) << 8 | *d.get(*at + 1)? as u32, 2) } else { ((b & 0x1f) << 24 | (*d.get(*at + 1)? as u32) << 16 | (*d.get(*at + 2)? as u32) << 8 | *d.get(*at + 3)? as u32, 4) };
    *at += n;
    Some(v)
}

impl<'a> Meta<'a> {
    fn read(d: &'a [u8]) -> Option<Meta<'a>> {
        if u32_at(d, 0)? != 0x424a_5342 { return None }
        let mut at = 16usize.checked_add(u32_at(d, 12)? as usize)?;
        let count = u16_at(d, at + 2)?;
        at += 4;
        let mut m = Meta { tables: &[], t: vec![Table::default(); 64], cols: vec![vec![]; 64], strings: &[], blobs: &[], user: &[] };
        for _ in 0..count.min(64) {
            let (o, n) = (u32_at(d, at)? as usize, u32_at(d, at + 4)? as usize);
            let name = &d[at + 8..(at + 40).min(d.len())];
            let len = name.iter().position(|b| *b == 0)?;
            let body = &d[o.min(d.len())..o.saturating_add(n).min(d.len())];
            match &name[..len] { b"#~" | b"#-" => m.tables = body, b"#Strings" => m.strings = body, b"#Blob" => m.blobs = body, b"#US" => m.user = body, _ => {} }
            at += 8 + (len / 4 + 1) * 4;
        }
        let h = m.tables;
        let (heaps, valid) = (*h.get(6)?, u32_at(h, 8)? as u64 | (u32_at(h, 12)? as u64) << 32);
        let mut at = 24;
        for i in 0..64 { if valid >> i & 1 != 0 { m.t[i].rows = u32_at(h, at)?; at += 4 } }
        if heaps & 0x40 != 0 { at += 4 }
        let rows: Vec<u32> = m.t.iter().map(|t| t.rows).collect();
        for (i, s) in SCHEMA.iter().enumerate() {
            let mut o = 0;
            for c in s.split(' ') {
                let n = match c {
                    "w" => 2, "d" => 4,
                    "s" => if heaps & 1 != 0 { 4 } else { 2 }, "g" => if heaps & 2 != 0 { 4 } else { 2 }, "b" => if heaps & 4 != 0 { 4 } else { 2 },
                    c if c.starts_with('x') => { let (bits, list) = coded(c.as_bytes()[1]); if list.iter().any(|t| *t != NONE && rows[*t as usize] >= 1 << (16 - bits)) { 4 } else { 2 } }
                    c => if rows[usize::from_str_radix(c, 16).unwrap()] > 0xffff { 4 } else { 2 },
                };
                m.cols[i].push((o, n));
                o += n;
            }
            m.t[i].at = at;
            m.t[i].size = o;
            // A false row count cannot be bigger than the file.
            m.t[i].rows = rows[i].min((h.len().saturating_sub(at) / o) as u32);
            at = at.saturating_add(rows[i] as usize * o);
        }
        Some(m)
    }
    fn rows(&self, t: usize) -> u32 { self.t[t].rows }
    /// Rows count from 1. Anything outside reads as 0.
    fn get(&self, t: usize, row: u32, col: usize) -> u32 {
        let x = &self.t[t];
        if row == 0 || row > x.rows { return 0 }
        let (o, n) = self.cols[t][col];
        let at = x.at + (row as usize - 1) * x.size + o;
        (if n == 2 { u16_at(self.tables, at) } else { u32_at(self.tables, at) }).unwrap_or(0)
    }
    /// A coded index as table and row.
    fn code(&self, kind: u8, v: u32) -> (usize, u32) {
        let (bits, list) = coded(kind);
        match list.get((v & ((1 << bits) - 1)) as usize) { Some(t) if *t != NONE => (*t as usize, v >> bits), _ => (0, 0) }
    }
    fn text(&self, at: u32) -> String {
        let s = self.strings.get(at as usize..).unwrap_or(&[]);
        String::from_utf8_lossy(&s[..s.iter().take(1000).position(|b| *b == 0).unwrap_or(s.len().min(1000))]).into_owned()
    }
    fn heap(d: &'a [u8], at: u32) -> &'a [u8] {
        let mut o = at as usize;
        match packed(d, &mut o) { Some(n) => &d[o.min(d.len())..o.saturating_add(n as usize).min(d.len())], None => &[] }
    }
    fn blob(&self, at: u32) -> &'a [u8] { Self::heap(self.blobs, at) }
    fn string(&self, at: u32) -> String {
        let b = Self::heap(self.user, at);
        String::from_utf16_lossy(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
    }
    /// The rows of `list` that belong to one row of `t`.
    fn range(&self, t: usize, row: u32, col: usize, list: usize) -> std::ops::Range<u32> {
        let from = self.get(t, row, col).max(1);
        let to = if row < self.rows(t) { self.get(t, row + 1, col) } else { u32::MAX }.min(self.rows(list) + 1);
        from..to.max(from)
    }
}

// ---------------------------------------------------------------- names and signatures

type Type = (String, Ty);
#[derive(Clone, Default)]
struct Sig { this: bool, generic: u32, ret: Type, params: Vec<Type> }
#[derive(Clone, Default)]
struct Method { owner: String, name: String, sig: Sig, args: String }

struct Names<'m, 'a> { m: &'m Meta<'a>, using: RefCell<BTreeSet<String>>, generics: HashMap<(usize, u32), Vec<String>>, budget: Cell<u32>, own: Cell<(u32, u32)>, fields: Vec<u32>, methods: Vec<u32> }

fn plain(n: &str) -> String {
    // The hidden field behind an automatic property.
    if let Some(p) = n.strip_prefix('<').and_then(|n| n.strip_suffix(">k__BackingField")) { return clean(p) }
    clean(n)
}

impl Names<'_, '_> {
    fn known(&self, space: &str, name: &str) -> String {
        if space == "System" {
            let k = match name { "Int32" => "int", "String" => "string", "Boolean" => "bool", "Object" => "object", "Void" => "void", "Byte" => "byte", "Char" => "char", "Int64" => "long", "UInt32" => "uint", "Double" => "double", "Single" => "float", "Int16" => "short", "UInt16" => "ushort", "UInt64" => "ulong", "SByte" => "sbyte", "Decimal" => "decimal", _ => "" };
            if !k.is_empty() { return k.into() }
        }
        if !space.is_empty() { self.using.borrow_mut().insert(clean(space)); }
        let n = name.split_once('`').map_or(name, |n| n.0);
        clean(n)
    }
    fn class(&self, t: usize, row: u32) -> String {
        match t {
            1 | 2 if row != 0 && row <= self.m.rows(t) => self.known(&self.m.text(self.m.get(t, row, 2)), &self.m.text(self.m.get(t, row, 1))),
            0x1b => self.ty(self.m.blob(self.m.get(0x1b, row, 0)), &mut 0).0,
            _ => "unknown".into(),
        }
    }
    fn ty(&self, d: &[u8], at: &mut usize) -> Type {
        // References can lead back to themselves. The budget ends that.
        let left = self.budget.get();
        let none = || ("unknown".to_string(), Ty::Unknown);
        if left == 0 { return none() }
        self.budget.set(left - 1);
        let Some(b) = d.get(*at).copied() else { return none() };
        *at += 1;
        let n = |t: &str| (t.to_string(), Ty::Number);
        match b {
            1 => ("void".into(), Ty::Unknown), 2 => ("bool".into(), Ty::Bool), 3 => ("char".into(), Ty::Char),
            4 => n("sbyte"), 5 => n("byte"), 6 => n("short"), 7 => n("ushort"), 8 => n("int"), 9 => n("uint"), 0xa => n("long"), 0xb => n("ulong"), 0xc => n("float"), 0xd => n("double"),
            0xe => ("string".into(), Ty::Object), 0x1c => ("object".into(), Ty::Object), 0x18 => ("IntPtr".into(), Ty::Unknown), 0x19 => ("UIntPtr".into(), Ty::Unknown),
            0xf => (self.ty(d, at).0 + "*", Ty::Unknown), 0x10 => ("ref ".to_string() + &self.ty(d, at).0, Ty::Unknown),
            0x11 | 0x12 => { let (t, r) = self.m.code(b'a', packed(d, at).unwrap_or(0)); (self.class(t, r), if b == 0x12 { Ty::Object } else { Ty::Unknown }) }
            0x13 | 0x1e => {
                let i = packed(d, at).unwrap_or(0);
                let (t, m) = self.own.get();
                let key = if b == 0x13 { (2, t) } else { (6, m) };
                (self.generics.get(&key).and_then(|g| g.get(i as usize)).cloned().unwrap_or_else(|| format!("T{i}")), Ty::Unknown)
            }
            0x14 => {
                let t = self.ty(d, at).0;
                let rank = packed(d, at).unwrap_or(1).clamp(1, 32);
                for _ in 0..2 { for _ in 0..packed(d, at).unwrap_or(0).min(32) { packed(d, at); } }
                (format!("{t}[{}]", ",".repeat(rank as usize - 1)), Ty::Object)
            }
            0x15 => {
                let base = self.ty(d, at);
                let count = packed(d, at).unwrap_or(0).min(64);
                let args: Vec<String> = (0..count).map(|_| self.ty(d, at).0).collect();
                if base.0 == "Nullable" && args.len() == 1 { return (format!("{}?", args[0]), Ty::Unknown) }
                (format!("{}<{}>", base.0, args.join(", ")), base.1)
            }
            0x1d => (self.ty(d, at).0 + "[]", Ty::Object),
            0x1f | 0x20 => { packed(d, at); self.ty(d, at) }
            0x41 | 0x45 => self.ty(d, at),
            0x1b => { self.sig(d, at); ("delegate*".into(), Ty::Unknown) }
            _ => none(),
        }
    }
    fn sig(&self, d: &[u8], at: &mut usize) -> Sig {
        let c = d.get(*at).copied().unwrap_or(0);
        *at += 1;
        let generic = if c & 0x10 != 0 { packed(d, at).unwrap_or(0) } else { 0 };
        let count = packed(d, at).unwrap_or(0).min(256);
        let ret = self.ty(d, at);
        let mut params = vec![];
        for _ in 0..count { if *at >= d.len() { break } params.push(self.ty(d, at)) }
        Sig { this: c & 0x20 != 0, generic, ret, params }
    }
    fn fresh(&self) { self.budget.set(600) }
    fn type_token(&self, tok: u32) -> String { self.fresh(); self.class((tok >> 24) as usize, tok & 0xff_ffff) }
    fn method(&self, tok: u32) -> Method {
        self.fresh();
        let (mut t, mut r, mut args) = ((tok >> 24) as usize, tok & 0xff_ffff, String::new());
        if t == 0x2b {
            let b = self.m.blob(self.m.get(0x2b, r, 1));
            let mut at = 1;
            let list: Vec<String> = (0..packed(b, &mut at).unwrap_or(0).min(32)).map(|_| self.ty(b, &mut at).0).collect();
            args = format!("<{}>", list.join(", "));
            (t, r) = self.m.code(b'h', self.m.get(0x2b, r, 0));
        }
        match t {
            6 => Method { owner: self.class(2, owner(&self.methods, r)), name: self.m.text(self.m.get(6, r, 3)), sig: self.sig(self.m.blob(self.m.get(6, r, 4)), &mut 0), args },
            0xa => {
                let (pt, pr) = self.m.code(b'f', self.m.get(0xa, r, 0));
                let o = match pt { 6 => self.class(2, owner(&self.methods, pr)), 0x1a => clean(&self.m.text(self.m.get(0x1a, pr, 0))), _ => self.class(pt, pr) };
                Method { owner: o, name: self.m.text(self.m.get(0xa, r, 1)), sig: self.sig(self.m.blob(self.m.get(0xa, r, 2)), &mut 0), args }
            }
            _ => Method { owner: "unknown".into(), name: "unknown".into(), ..Method::default() },
        }
    }
    /// Owner, name and type of a field.
    fn field(&self, tok: u32) -> (String, String, Type) {
        self.fresh();
        let r = tok & 0xff_ffff;
        match tok >> 24 {
            4 => (self.class(2, owner(&self.fields, r)), plain(&self.m.text(self.m.get(4, r, 1))), self.ty(self.m.blob(self.m.get(4, r, 2)), &mut 1)),
            0xa => { let (t, p) = self.m.code(b'f', self.m.get(0xa, r, 0)); (self.class(t, p), plain(&self.m.text(self.m.get(0xa, r, 1))), self.ty(self.m.blob(self.m.get(0xa, r, 2)), &mut 1)) }
            _ => ("unknown".into(), "unknown".into(), ("unknown".into(), Ty::Unknown)),
        }
    }
}
/// The type that a field or method belongs to: the last one whose list starts at or before it.
fn owner(starts: &[u32], row: u32) -> u32 { starts.partition_point(|s| *s <= row) as u32 }

// ---------------------------------------------------------------- instructions

/// All instructions in order of their code. The letter after `:` is the kind of operand.
const OPS: &str = "nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3 ldarg:b ldarga:b starg:b ldloc:b ldloca:b stloc:b ldnull ldc.i4.m1 ldc.i4.0 ldc.i4.1 ldc.i4.2 ldc.i4.3 ldc.i4.4 ldc.i4.5 ldc.i4.6 ldc.i4.7 ldc.i4.8 ldc.i4:c ldc.i4:i ldc.i8:l ldc.r4:f ldc.r8:d ? dup pop jmp:t call:t calli:t ret br:j brfalse:j brtrue:j beq:j bge:j bgt:j ble:j blt:j bne.un:j bge.un:j bgt.un:j ble.un:j blt.un:j br:J brfalse:J brtrue:J beq:J bge:J bgt:J ble:J blt:J bne.un:J bge.un:J bgt.un:J ble.un:J blt.un:J switch:s ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8 add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 conv.r8 conv.u4 conv.u8 callvirt:t cpobj:t ldobj:t ldstr:t newobj:t castclass:t isinst:t conv.r.un ? ? unbox:t throw ldfld:t ldflda:t stfld:t ldsfld:t ldsflda:t stsfld:t stobj:t conv.ovf.i1.un conv.ovf.i2.un conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un conv.ovf.u.un box:t newarr:t ldlen ldelema:t ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref ldelem:t stelem:t unbox.any:t ? ? ? ? ? ? ? ? ? ? ? ? ? conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8 ? ? ? ? ? ? ? refanyval:t ckfinite ? ? mkrefany:t ? ? ? ? ? ? ? ? ? ldtoken:t conv.u2 conv.u1 conv.i conv.ovf.i conv.ovf.u add.ovf add.ovf.un mul.ovf mul.ovf.un sub.ovf sub.ovf.un endfinally leave:J leave:j stind.i conv.u";
const OPS2: &str = "arglist ceq cgt cgt.un clt clt.un ldftn:t ldvirtftn:t ? ldarg:w ldarga:w starg:w ldloc:w ldloca:w stloc:w localloc ? endfilter unaligned.:b volatile. tail. initobj:t constrained.:t cpblk initblk no.:b rethrow ? sizeof:t refanytype readonly.";

struct Ins { at: u64, op: &'static str, a: i64, real: f64, to: Vec<(String, u64)> }

struct Ops { one: Vec<(&'static str, u8)>, two: Vec<(&'static str, u8)> }
impl Ops {
    fn new() -> Ops {
        let read = |t: &'static str| t.split(' ').map(|o| o.split_once(':').map_or((o, b' '), |(n, k)| (n, k.as_bytes()[0]))).collect();
        Ops { one: read(OPS), two: read(OPS2) }
    }
    /// The instructions, and whether all of the code made sense.
    fn decode(&self, d: &[u8]) -> (Vec<Ins>, bool) {
        let (mut out, mut at) = (vec![], 0);
        while at < d.len() {
            if out.len() >= MAX_INSTRUCTIONS { return (out, false) }
            match self.next(d, &mut at) { Some(i) => out.push(i), None => return (out, false) }
        }
        (out, true)
    }
    fn next(&self, d: &[u8], at: &mut usize) -> Option<Ins> {
        let start = *at as u64;
        let mut b = d[*at];
        *at += 1;
        let list = if b == 0xfe { b = *d.get(*at)?; *at += 1; &self.two } else { &self.one };
        let (op, kind) = *list.get(b as usize).filter(|o| o.0 != "?")?;
        let mut i = Ins { at: start, op, a: 0, real: 0.0, to: vec![] };
        let n = match kind { b' ' => 0, b'b' | b'c' | b'j' => 1, b'w' => 2, b'l' | b'd' => 8, _ => 4 };
        let raw = d.get(*at..*at + n)?;
        *at += n;
        let mut whole = [0u8; 8];
        whole[..n].copy_from_slice(raw);
        let v = u64::from_le_bytes(whole);
        i.a = match kind { b'c' | b'j' => v as i8 as i64, b'i' | b'J' => v as i32 as i64, _ => v as i64 };
        match kind {
            b'f' => i.real = f32::from_bits(v as u32).to_string().parse().unwrap_or(0.0),
            b'd' => i.real = f64::from_bits(v),
            b'j' | b'J' => i.to.push((String::new(), (*at as i64 + i.a) as u64)),
            b's' => {
                let end = (v as usize).checked_mul(4).and_then(|n| n.checked_add(*at)).filter(|e| *e <= d.len())?;
                for (n, t) in d[*at..end].as_chunks::<4>().0.iter().enumerate() { i.to.push((n.to_string(), (end as i64 + i32::from_le_bytes(*t) as i64) as u64)) }
                *at = end;
            }
            _ => {}
        }
        Some(i)
    }
}

struct Clause { flags: u32, from: u64, to: u64, handler: u64, end: u64, token: u32 }
struct Body<'a> { code: &'a [u8], locals: u32, clauses: Vec<Clause> }

fn body<'a>(clr: &Clr<'a>, rva: u32) -> Option<Body<'a>> {
    let d = clr.at(rva)?;
    if d[0] & 3 == 2 { return Some(Body { code: d.get(1..1 + (d[0] >> 2) as usize)?, locals: 0, clauses: vec![] }) }
    let flags = u16_at(d, 0)?;
    let start = (flags >> 12) as usize * 4;
    let end = start.checked_add(u32_at(d, 4)? as usize)?;
    let mut b = Body { code: d.get(start..end)?, locals: u32_at(d, 8)?, clauses: vec![] };
    let mut at = end.next_multiple_of(4);
    let mut more = flags & 8 != 0;
    while more && b.clauses.len() < 2000 {
        let Some(head) = u32_at(d, at) else { break };
        let (kind, fat) = (head & 0xff, head & 0x40 != 0);
        let size = (if fat { head >> 8 } else { head >> 8 & 0xff }) as usize;
        if size < 4 { break }
        if kind & 1 != 0 {
            for k in 0..(size - 4) / if fat { 24 } else { 12 } {
                let o = at + 4 + k * if fat { 24 } else { 12 };
                let read = || if fat { Some([u32_at(d, o)?, u32_at(d, o + 4)?, u32_at(d, o + 8)?, u32_at(d, o + 12)?, u32_at(d, o + 16)?, u32_at(d, o + 20)?]) }
                    else { Some([u16_at(d, o)?, u16_at(d, o + 2)?, *d.get(o + 4)? as u32, u16_at(d, o + 5)?, *d.get(o + 7)? as u32, u32_at(d, o + 8)?]) };
                let Some(c) = read() else { break };
                b.clauses.push(Clause { flags: c[0], from: c[1] as u64, to: c[1] as u64 + c[2] as u64, handler: c[3] as u64, end: c[3] as u64 + c[4] as u64, token: c[5] });
            }
        }
        more = kind & 0x80 != 0;
        at = (at + size).next_multiple_of(4);
    }
    Some(b)
}

// ---------------------------------------------------------------- instructions into statements

/// `ref x` stands for the address of x.
fn target(e: &E) -> String { match e.t.strip_prefix("ref ") { Some(t) => t.into(), None => e.p() } }
fn cond(e: &E, yes: bool) -> E {
    let (y, n) = match &e.cmp { Some((x, t)) => (format!("{x} is {t}"), format!("!({x} is {t})")), None => (e.yes(), e.no()) };
    let (t, neg) = if yes { (y, n) } else { (n, y) };
    E { t, neg: Some(neg), pure: e.pure, ty: Ty::Bool, ..E::default() }
}
fn real(v: f64, tail: &str) -> String { if v.is_nan() { "double.NaN".into() } else if v.is_infinite() { if v > 0.0 { "double.PositiveInfinity" } else { "double.NegativeInfinity" }.into() } else { format!("{v}{tail}") } }

struct Lift<'l, 'm, 'a> { n: &'l Names<'m, 'a>, class: String, vars: Vec<Type>, args: Vec<(String, Ty)>, ret: Ty, sim: Sim, used: BTreeSet<usize>, calls: &'l mut BTreeSet<String>, texts: &'l mut HashSet<String> }

impl Lift<'_, '_, '_> {
    fn arg(&self, i: i64) -> (String, Ty) { self.args.get(i as usize).cloned().unwrap_or((format!("arg{i}"), Ty::Unknown)) }
    fn var(&mut self, i: i64) -> (String, Ty) { self.used.insert(i as usize); (format!("v{i}"), self.vars.get(i as usize).map_or(Ty::Unknown, |v| v.1)) }
    fn save(&mut self, (name, ty): (String, Ty)) {
        let e = self.sim.pop().to(ty);
        if e.t == format!("{name} + 1") { self.sim.change(&name, format!("{name}++;")) } else { self.sim.store(&name, e) }
    }
    fn run(&mut self, ins: &[Ins], clauses: &[Clause]) {
        self.sim.targets = ins.iter().flat_map(|i| i.to.iter().map(|t| t.1)).collect();
        let mut tries: BTreeMap<(u64, std::cmp::Reverse<u64>), Vec<(String, u64, u64)>> = BTreeMap::new();
        let mut enters: HashMap<u64, Option<String>> = HashMap::new();
        for c in clauses {
            if c.to <= c.from || c.handler < c.to || c.end <= c.handler { continue }
            let var = format!("e{:x}", c.handler);
            let (head, from) = match c.flags {
                0 => (format!("catch ({} {var})", self.n.type_token(c.token)), c.handler),
                1 => { enters.insert(c.token as u64, Some(var.clone())); (format!("catch (Exception {var})"), (c.token as u64).clamp(c.to, c.handler)) }
                _ => ("finally".to_string(), c.handler),
            };
            enters.insert(c.handler, (c.flags < 2).then_some(var));
            tries.entry((c.from, std::cmp::Reverse(c.to))).or_default().push((head, from, c.end));
        }
        for i in ins {
            self.sim.enter(i.at);
            if let Some(e) = enters.get(&i.at) { self.sim.handler(e.as_deref()) }
            for ((_, to), list) in tries.range((i.at, std::cmp::Reverse(u64::MAX))..=(i.at, std::cmp::Reverse(0))) {
                self.sim.lines.push(Line { ip: i.at, text: String::new(), kind: Kind::Try(to.0, list.clone()), gone: false });
            }
            self.step(i);
        }
    }
    fn binary(&mut self, op: &str) {
        let (b, a) = (self.sim.pop(), self.sim.pop());
        let ty = if a.ty == Ty::Bool && b.ty == Ty::Bool { Ty::Bool } else { Ty::Number };
        self.sim.push(E::sum(format!("{} {op} {}", a.p(), b.p()), ty, a.pure && b.pure && !matches!(op, "/" | "%")));
    }
    fn compare(&mut self, op: &str) -> E {
        let (b, a) = (self.sim.pop(), self.sim.pop());
        if a.cmp.is_some() && b.t == "null" { return cond(&a, matches!(op, "!=" | ">")) }
        // "Greater than null" is how compilers write "is not null".
        E::compare(&a, if op == ">" && b.t == "null" { "!=" } else { op }, &b)
    }
    fn call(&mut self, tok: u32, virt: bool, create: bool) {
        let m = self.n.method(tok);
        let base_name = m.owner.split('<').next().unwrap_or("").to_string();
        self.calls.insert(format!("{base_name}.{}", m.name));
        let raw = self.sim.pops(m.sig.params.len());
        let args: Vec<String> = raw.iter().zip(&m.sig.params).map(|(e, p)| e.to(p.1).t).collect();
        let all = args.join(", ");
        if create {
            // A delegate gets an object and a function.
            if let [obj, f] = raw.as_slice() && let Some(f) = f.t.strip_prefix("&") {
                let f = if obj.t == "null" { f.to_string() } else { format!("{}.{}", obj.p(), f.rsplit('.').next().unwrap_or(f)) };
                return self.sim.push(E::atom(format!("new {}({f})", m.owner), Ty::Object));
            }
            return self.sim.push(E::read(if m.owner.contains('[') { format!("new {}[{all}]", m.owner.split('[').next().unwrap()) } else { format!("new {}({all})", m.owner) }, Ty::Object));
        }
        let me = m.sig.this.then(|| self.sim.pop());
        let on = match &me {
            None => m.owner.clone(),
            Some(e) if e.t == "this" && !virt && m.owner != self.class && !self.class.starts_with(&format!("{}<", m.owner)) => "base".into(),
            Some(e) => target(e),
        };
        let name = m.name.as_str();
        if name == ".ctor" {
            return match me { Some(e) if e.t == "this" => self.sim.emit(format!("{}({all});", if on == "base" { "base" } else { "this" })), _ => self.sim.store(&on, E::read(format!("new {}({all})", m.owner), Ty::Unknown)) };
        }
        let void = m.sig.ret.0 == "void";
        let ty = m.sig.ret.1;
        match (base_name.as_str(), name) {
            ("Type", "GetTypeFromHandle") if raw.len() == 1 => return self.sim.push(E::atom(args[0].clone(), Ty::Object)),
            ("RuntimeHelpers", "InitializeArray") => { if let Some(t) = self.sim.stack.last_mut().filter(|e| e.fresh == Some(ARRAY)) { t.fresh = None; t.t += " /* values stored in the file */" } return }
            ("string", "Concat") if raw.len() > 1 => return self.sim.push(E::sum(raw.iter().map(|e| if e.t.starts_with('"') || e.t.contains(" + \"") || e.t.contains("\" + ") { e.t.clone() } else { e.p() }).collect::<Vec<_>>().join(" + "), Ty::Object, raw.iter().all(|e| e.pure))),
            _ => {}
        }
        if me.is_none() {
            let op = match name { "op_Equality" => "==", "op_Inequality" => "!=", "op_Addition" => "+", "op_Subtraction" => "-", "op_Multiply" => "*", "op_Division" => "/", "op_LessThan" => "<", "op_GreaterThan" => ">", "op_LessThanOrEqual" => "<=", "op_GreaterThanOrEqual" => ">=", _ => "" };
            if !op.is_empty() && raw.len() == 2 {
                if ty == Ty::Bool { let e = E::compare(&raw[0], op, &raw[1]); return self.sim.push(e) }
                return self.sim.push(E::sum(format!("{} {op} {}", raw[0].p(), raw[1].p()), ty, false));
            }
            if name == "op_Implicit" && raw.len() == 1 { return self.sim.push(E { ty, ..raw[0].clone() }) }
            if name == "op_Explicit" && raw.len() == 1 { return self.sim.push(E::sum(format!("({}){}", m.sig.ret.0, raw[0].p()), ty, raw[0].pure)) }
        }
        let n = args.len();
        if let Some(p) = name.strip_prefix("get_").filter(|_| !void) {
            if n == 0 { return self.sim.push(E::read(format!("{on}.{}", clean(p)), ty)) }
            if matches!(p, "Item" | "Chars") { return self.sim.push(E::read(format!("{on}[{all}]"), ty)) }
        }
        if void && n > 0 {
            if let Some(p) = name.strip_prefix("set_") {
                if n == 1 { return self.sim.emit(format!("{on}.{} = {all};", clean(p))) }
                if p == "Item" { return self.sim.emit(format!("{on}[{}] = {};", args[..n - 1].join(", "), args[n - 1])) }
            }
            if n == 1 && let Some(p) = name.strip_prefix("add_") { return self.sim.emit(format!("{on}.{} += {all};", clean(p))) }
            if n == 1 && let Some(p) = name.strip_prefix("remove_") { return self.sim.emit(format!("{on}.{} -= {all};", clean(p))) }
        }
        let t = format!("{on}.{}{}({all})", clean(name), m.args);
        if void { self.sim.emit(format!("{t};")) } else { self.sim.push(E::read(t, ty)) }
    }

    fn step(&mut self, i: &Ins) {
        let tok = i.a as u32;
        let (head, tail) = i.op.split_once('.').unwrap_or((i.op, ""));
        let to = i.to.first().map_or(0, |t| t.1);
        let digit = tail.parse::<i64>();
        match head {
            "ldarg" => { let (n, t) = self.arg(digit.unwrap_or(i.a)); self.sim.push(E::atom(n, t)) }
            "ldarga" => { let n = self.arg(i.a).0; self.sim.push(E::atom(format!("ref {n}"), Ty::Unknown)) }
            "starg" => { let v = self.arg(i.a); self.save(v) }
            "ldloc" => { let (n, t) = self.var(digit.unwrap_or(i.a)); self.sim.push(E::atom(n, t)) }
            "ldloca" => { let n = self.var(i.a).0; self.sim.push(E::atom(format!("ref {n}"), Ty::Unknown)) }
            "stloc" => { let v = self.var(digit.unwrap_or(i.a)); self.save(v) }
            "ldnull" => self.sim.push(E::atom("null", Ty::Object)),
            "ldc" => {
                let e = match tail {
                    "i4" => i.a.to_string(), "i8" => format!("{}L", i.a), "r4" => real(i.real, "f"), "r8" => { let t = real(i.real, ""); if t.contains(['.', 'E']) { t } else { t + ".0" } }
                    "i4.m1" => "-1".into(), t => t[3..].to_string(),
                };
                let atom = !e.starts_with('-');
                self.sim.push(E { atom, ..E::atom(e, Ty::Number) });
            }
            "ldstr" => { let t = self.n.m.string(tok & 0xff_ffff); if self.texts.len() < 50_000 { self.texts.insert(t.chars().take(2000).collect()); } self.sim.push(E::atom(quote(&t), Ty::Object)) }
            "dup" => self.sim.dup(),
            "pop" => { let e = self.sim.pop(); if !e.pure { self.sim.emit(format!("{};", e.t)) } }
            "call" | "callvirt" => self.call(tok, head == "callvirt", false),
            "newobj" => self.call(tok, false, true),
            "calli" => {
                self.n.fresh();
                let s = self.n.sig(self.n.m.blob(self.n.m.get(0x11, tok & 0xff_ffff, 0)), &mut 0);
                let f = self.sim.pop();
                let a = self.sim.pops(s.params.len() + usize::from(s.this)).iter().map(|e| e.t.clone()).collect::<Vec<_>>().join(", ");
                let t = format!("{}({a})", f.p());
                if s.ret.0 == "void" { self.sim.emit(format!("{t};")) } else { self.sim.push(E::read(t, s.ret.1)) }
            }
            "jmp" => { let m = self.n.method(tok); self.sim.end(format!("return {}.{}(...);", m.owner, clean(&m.name))) }
            "ret" => { let t = if self.sim.stack.is_empty() { "return;".into() } else { format!("return {};", self.sim.pop().to(self.ret).t) }; self.sim.end(t) }
            "br" => self.sim.jump(to),
            "leave" => self.sim.leave(to),
            "brtrue" | "brfalse" => { let e = self.sim.pop(); self.sim.branch(cond(&e, head == "brtrue"), to) }
            "beq" | "bne" | "bge" | "bgt" | "ble" | "blt" => { let e = self.compare(match head { "beq" => "==", "bne" => "!=", "bge" => ">=", "bgt" => ">", "ble" => "<=", _ => "<" }); self.sim.branch(e, to) }
            "ceq" | "cgt" | "clt" => { let e = self.compare(match head { "ceq" => "==", "cgt" => ">", _ => "<" }); self.sim.push(e) }
            "switch" => { let e = self.sim.pop(); self.sim.switch(e, i.to.iter().map(|t| (format!("case {}:", t.0), t.1)).collect(), false) }
            "add" => self.binary("+"), "sub" => self.binary("-"), "mul" => self.binary("*"), "div" => self.binary("/"), "rem" => self.binary("%"),
            "and" => self.binary("&"), "or" => self.binary("|"), "xor" => self.binary("^"), "shl" => self.binary("<<"), "shr" => self.binary(">>"),
            "neg" | "not" => { let e = self.sim.pop(); self.sim.push(E::sum(format!("{}{}", if head == "neg" { "-" } else { "~" }, e.p()), Ty::Number, e.pure)) }
            "conv" => {
                let e = self.sim.pop();
                let to = match tail.trim_start_matches("ovf.").trim_end_matches(".un") { "i1" => "sbyte", "u1" => "byte", "i2" => "short", "u2" => "ushort", "i4" => "int", "u4" => "uint", "i8" => "long", "u8" => "ulong", "r4" => "float", "r8" | "r" => "double", _ => "" };
                let skip = to.is_empty() || (to == "int" && e.t.ends_with(".Length")) || (matches!(to, "long" | "ulong") && e.t.parse::<i64>().is_ok());
                self.sim.push(if skip { e } else { E::sum(format!("({to}){}", e.p()), Ty::Number, e.pure) });
            }
            "ldind" | "ldobj" => { let e = self.sim.pop(); let t = match e.t.strip_prefix("ref ") { Some(t) => t.to_string(), None => format!("*{}", e.p()) }; self.sim.push(E::read(t, if tail == "ref" { Ty::Object } else { Ty::Unknown })) }
            "stind" | "stobj" => { let (v, a) = (self.sim.pop(), self.sim.pop()); let t = match a.t.strip_prefix("ref ") { Some(t) => t.to_string(), None => format!("*{}", a.p()) }; self.sim.store(&t, v) }
            "cpobj" => { let (v, a) = (self.sim.pop(), self.sim.pop()); self.sim.store(&target(&a), E::read(target(&v), Ty::Unknown)) }
            "initobj" => { let a = self.sim.pop(); let t = self.n.type_token(tok); self.sim.store(&target(&a), E::atom(format!("default({t})"), Ty::Unknown)) }
            "castclass" => { let e = self.sim.pop(); let t = self.n.type_token(tok); self.sim.push(E::sum(format!("({t}){}", e.p()), Ty::Object, e.pure)) }
            "unbox" => { let e = self.sim.pop(); let t = self.n.type_token(tok); self.sim.push(E::sum(format!("({t}){}", e.p()), match t.as_str() { "bool" => Ty::Bool, "char" => Ty::Char, _ => Ty::Unknown }, e.pure)) }
            "isinst" => { let e = self.sim.pop(); let t = self.n.type_token(tok); self.sim.push(E { cmp: Some((e.p(), t.clone())), ..E::sum(format!("{} as {t}", e.p()), Ty::Object, e.pure) }) }
            "box" => { let e = self.sim.pop(); let e = match self.n.type_token(tok).as_str() { "bool" => e.to(Ty::Bool), "char" => e.to(Ty::Char), _ => e }; self.sim.push(E { ty: Ty::Object, ..e }) }
            "throw" => { let e = self.sim.pop(); self.sim.end(format!("throw {};", e.t)) }
            "rethrow" => self.sim.end("throw;".into()),
            "ldfld" | "ldflda" => {
                let (_, n, t) = self.n.field(tok);
                let e = self.sim.pop();
                self.sim.push(E::read(format!("{}{}.{n}", if head == "ldflda" { "ref " } else { "" }, target(&e)), t.1));
            }
            "stfld" => { let (_, n, t) = self.n.field(tok); let (v, o) = (self.sim.pop().to(t.1), self.sim.pop()); self.sim.emit(format!("{}.{n} = {};", target(&o), v.t)) }
            "ldsfld" | "ldsflda" => {
                let (o, n, t) = self.n.field(tok);
                self.sim.push(if o == "string" && n == "Empty" { E::atom("\"\"", Ty::Object) } else { E::read(format!("{}{o}.{n}", if head == "ldsflda" { "ref " } else { "" }), t.1) });
            }
            "stsfld" => { let (o, n, t) = self.n.field(tok); let v = self.sim.pop().to(t.1); self.sim.emit(format!("{o}.{n} = {};", v.t)) }
            "newarr" => {
                let (t, n) = (self.n.type_token(tok), self.sim.pop());
                let (base, dims) = t.split_at(t.find('[').unwrap_or(t.len()));
                self.sim.push(E { fresh: n.t.parse::<u32>().is_ok().then_some(ARRAY), ..E::read(format!("new {base}[{}]{dims}", n.t), Ty::Object) });
            }
            "ldlen" => { let e = self.sim.pop(); self.sim.push(E::read(format!("{}.Length", e.p()), Ty::Number)) }
            "ldelem" | "ldelema" => { let (k, a) = (self.sim.pop(), self.sim.pop()); self.sim.push(E::read(format!("{}{}[{}]", if head == "ldelema" { "ref " } else { "" }, a.p(), k.t), if tail == "ref" { Ty::Object } else { Ty::Unknown })) }
            "stelem" => { let (v, k, a) = (self.sim.pop(), self.sim.pop(), self.sim.pop()); if !self.sim.element(&a, &k, &v) { self.sim.emit(format!("{}[{}] = {};", a.p(), k.t, v.t)) } }
            "ldtoken" => { let t = match tok >> 24 { 4 => self.n.field(tok).1, 6 | 0x2b => clean(&self.n.method(tok).name), _ => self.n.type_token(tok) }; self.sim.push(E::atom(format!("typeof({t})"), Ty::Object)) }
            "ldftn" | "ldvirtftn" => { if head == "ldvirtftn" { self.sim.pop(); } let m = self.n.method(tok); self.calls.insert(format!("{}.{}", m.owner, m.name)); self.sim.push(E::atom(format!("&{}.{}", m.owner, clean(&m.name)), Ty::Unknown)) }
            "sizeof" => { let t = self.n.type_token(tok); self.sim.push(E::atom(format!("sizeof({t})"), Ty::Number)) }
            "localloc" => { let e = self.sim.pop(); self.sim.push(E::read(format!("stackalloc byte[{}]", e.t), Ty::Unknown)) }
            "cpblk" | "initblk" => { let a = self.sim.pops(3); self.sim.emit(format!("{}({}, {}, {});", if head == "cpblk" { "CopyMemory" } else { "FillMemory" }, a[0].t, a[1].t, a[2].t)) }
            "endfinally" => { self.sim.stack.clear(); self.sim.stop() }
            "endfilter" => { let e = self.sim.pop(); self.sim.emit(format!("// Only caught when: {}", cond(&e, true).t.replace(['\n', '\r'], " "))); self.sim.stop() }
            "arglist" => self.sim.push(E::atom("__arglist", Ty::Unknown)),
            "mkrefany" | "refanyval" | "refanytype" => { let e = self.sim.pop(); self.sim.push(E::read(format!("{head}({})", e.t), Ty::Unknown)) }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- the whole program

#[derive(Default)]
pub struct Result { pub out: Output, pub calls: BTreeSet<String>, pub texts: HashSet<String>, /** Windows functions it calls directly. */ pub native: Vec<String> }

struct Writer<'m, 'a> { clr: &'m Clr<'a>, m: &'m Meta<'a>, n: Names<'m, 'a>, nested: HashMap<u32, Vec<u32>>, imports: HashMap<u32, (String, String)>, constants: HashMap<u32, String>, ops: Ops, r: Result, start: Instant, seen: HashSet<u32> }

pub fn decompile(clr: &Clr) -> Option<Result> {
    let m = Meta::read(clr.metadata)?;
    let mut generics: HashMap<(usize, u32), Vec<String>> = HashMap::new();
    for r in 1..=m.rows(0x2a) { generics.entry(m.code(b'm', m.get(0x2a, r, 2))).or_default().push(clean(&m.text(m.get(0x2a, r, 3)))) }
    let (mut nested, mut inner) = (HashMap::<u32, Vec<u32>>::new(), HashSet::new());
    for r in 1..=m.rows(0x29) { let (i, o) = (m.get(0x29, r, 0), m.get(0x29, r, 1)); if i != o && inner.insert(i) { nested.entry(o).or_default().push(i) } }
    let imports = (1..=m.rows(0x1c)).filter_map(|r| { let (t, row) = m.code(b'i', m.get(0x1c, r, 1)); (t == 6).then(|| (row, (m.text(m.get(0x1a, m.get(0x1c, r, 3), 0)), m.text(m.get(0x1c, r, 2))))) }).collect();
    let mut constants = HashMap::new();
    for r in 1..=m.rows(0xb) {
        let (t, row) = m.code(b'b', m.get(0xb, r, 1));
        if t != 4 { continue }
        let (b, mut v) = (m.blob(m.get(0xb, r, 2)), [0u8; 8]);
        let k = b.len().min(8);
        v[..k].copy_from_slice(&b[..k]);
        let n = i64::from_le_bytes(v);
        constants.insert(row, match m.get(0xb, r, 0) & 0xff {
            2 => (n != 0).to_string(), 3 => E::atom((n as u16).to_string(), Ty::Number).to(Ty::Char).t, 4 => (n as i8).to_string(), 6 => (n as i16).to_string(), 8 => (n as i32).to_string(),
            0xb => (n as u64).to_string(), 0xc => real(f32::from_bits(n as u32) as f64, "f"), 0xd => real(f64::from_bits(n as u64), ""),
            0xe => quote(&String::from_utf16_lossy(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())), 0x12 => "null".into(), _ => n.to_string(),
        });
    }
    let list = |col| (1..=m.rows(2)).map(|r| m.get(2, r, col)).collect::<Vec<_>>();
    let mut w = Writer {
        clr, nested, imports, constants, ops: Ops::new(), start: Instant::now(), seen: HashSet::new(),
        n: Names { m: &m, using: RefCell::default(), generics, budget: Cell::new(600), own: Cell::new((0, 0)), fields: list(4), methods: list(5) }, m: &m,
        r: Result { out: Output { complete: true, ..Output::default() }, ..Result::default() },
    };
    // The type with the entry point comes first.
    let first = if clr.entry >> 24 == 6 { owner(&w.n.methods, clr.entry & 0xff_ffff) } else { 0 };
    let mut order: Vec<u32> = (1..=m.rows(2)).filter(|t| !inner.contains(t)).collect();
    order.sort_by_key(|t| *t != first);
    let mut space = String::new();
    for t in order {
        let s = m.text(m.get(2, t, 2));
        if s != space { w.r.out.pseudo.push(if s.is_empty() { "// No namespace".into() } else { format!("namespace {};", clean(&s)) }); w.r.out.pseudo.push(String::new()); space = s }
        w.class(t, 0);
    }
    let mut r = w.r;
    let using = w.n.using.into_inner();
    if !r.out.pseudo.is_empty() { r.out.pseudo.splice(0..0, using.iter().map(|u| format!("using {u};")).chain([String::new()])); }
    r.native.sort();
    r.native.dedup();
    Some(r)
}

impl Writer<'_, '_> {
    fn full(&mut self) -> bool {
        let o = &self.r.out;
        let full = o.pseudo.len() + o.asm.len() / 2 > MAX_LINES || self.start.elapsed() > TIME;
        if full { self.r.out.complete = false }
        full
    }
    fn generic(&self, t: usize, row: u32) -> String { self.n.generics.get(&(t, row)).map_or(String::new(), |g| format!("<{}>", g.join(", "))) }

    fn class(&mut self, t: u32, depth: usize) {
        if depth > 12 || !self.seen.insert(t) || self.full() { return }
        self.n.own.set((t, 0));
        self.n.fresh();
        let pad = "    ".repeat(depth);
        let flags = self.m.get(2, t, 0);
        let name = self.n.class(2, t);
        let (bt, br) = self.m.code(b'a', self.m.get(2, t, 3));
        let base = if br == 0 { String::new() } else { self.n.class(bt, br) };
        let kind = if flags & 0x20 != 0 { "interface" } else { match base.as_str() { "Enum" => "enum", "ValueType" => "struct", "MulticastDelegate" => "delegate", _ => "class" } };
        let access = match flags & 7 { 1 | 2 => "public ", 3 => "private ", 4 => "protected ", 6 | 7 => "protected internal ", _ => "internal " };
        let extra = if kind != "class" { "" } else { match flags & 0x180 { 0x180 => "static ", 0x80 => "abstract ", 0x100 => "sealed ", _ => "" } };
        let mut parents: Vec<String> = if kind == "class" && !matches!(base.as_str(), "object" | "") { vec![base] } else { vec![] };
        // The table is sorted by type.
        let (mut lo, mut hi) = (1, self.m.rows(9) + 1);
        while lo < hi { let mid = (lo + hi) / 2; if self.m.get(9, mid, 0) < t { lo = mid + 1 } else { hi = mid } }
        while lo <= self.m.rows(9) && self.m.get(9, lo, 0) == t && parents.len() < 100 { let (a, b) = self.m.code(b'a', self.m.get(9, lo, 1)); parents.push(self.n.class(a, b)); lo += 1 }
        let methods = self.m.range(2, t, 5, 6);
        let row = |m: &Meta, p: usize, r: u32| if m.rows(p) > 0 { m.get(p, r, 0) } else { r };
        if kind == "delegate" {
            for r in methods { let r = row(self.m, 5, r); if self.m.text(self.m.get(6, r, 3)) == "Invoke" { self.n.fresh(); let s = self.n.sig(self.m.blob(self.m.get(6, r, 4)), &mut 0); let a: Vec<String> = s.params.iter().enumerate().map(|(i, p)| format!("{} arg{}", p.0, i + 1)).collect(); self.r.out.pseudo.push(format!("{pad}{access}delegate {} {name}{}({});", s.ret.0, self.generic(2, t), a.join(", "))) } }
            return self.r.out.pseudo.push(String::new());
        }
        let parents = if parents.is_empty() { String::new() } else { format!(" : {}", parents.join(", ")) };
        self.r.out.pseudo.push(format!("{pad}{access}{extra}{kind} {name}{}{parents} {{", self.generic(2, t)));
        let from = self.r.out.pseudo.len();
        for f in self.m.range(2, t, 4, 4) {
            let f = row(self.m, 3, f);
            let a = self.m.get(4, f, 0);
            let n = plain(&self.m.text(self.m.get(4, f, 1)));
            if kind == "enum" { if a & 0x40 != 0 { self.r.out.pseudo.push(format!("{pad}    {n} = {},", self.constants.get(&f).map_or("?", |v| v))) } continue }
            self.n.fresh();
            let ty = self.n.ty(self.m.blob(self.m.get(4, f, 2)), &mut 1);
            let how = if a & 0x40 != 0 { "const " } else { match a & 0x30 { 0x30 => "static readonly ", 0x20 => "readonly ", 0x10 => "static ", _ => "" } };
            let value = self.constants.get(&f).map_or(String::new(), |v| format!(" = {}", if ty.1 == Ty::Object || !v.starts_with('"') { v } else { "?" }));
            self.r.out.pseudo.push(format!("{pad}    {}{how}{} {n}{value};", member(a), ty.0));
        }
        if self.r.out.pseudo.len() > from && kind != "enum" { self.r.out.pseudo.push(String::new()) }
        for r in methods { if self.full() { break } let r = row(self.m, 5, r); self.n.own.set((t, r)); self.method(r, &name, kind, &pad) }
        for i in self.nested.remove(&t).unwrap_or_default() { self.class(i, depth + 1) }
        while self.r.out.pseudo.len() > from && self.r.out.pseudo.last().is_some_and(String::is_empty) { self.r.out.pseudo.pop(); }
        self.r.out.pseudo.push(format!("{pad}}}"));
        self.r.out.pseudo.push(String::new());
    }

    fn method(&mut self, r: u32, class: &str, kind: &str, pad: &str) {
        let (rva, attr, name) = (self.m.get(6, r, 0), self.m.get(6, r, 2), self.m.text(self.m.get(6, r, 3)));
        self.n.fresh();
        let sig = self.n.sig(self.m.blob(self.m.get(6, r, 4)), &mut 0);
        let mut names: Vec<String> = (1..=sig.params.len()).map(|i| format!("arg{i}")).collect();
        for p in self.m.range(6, r, 5, 8).take(300) {
            let p = if self.m.rows(7) > 0 { self.m.get(7, p, 0) } else { p };
            let (seq, n) = (self.m.get(8, p, 1) as usize, clean(&self.m.text(self.m.get(8, p, 2))));
            if seq > 0 && n != "_" && let Some(s) = names.get_mut(seq - 1) { *s = n }
        }
        let list: Vec<String> = sig.params.iter().zip(&names).map(|(t, n)| format!("{} {n}", t.0)).collect();
        let list = list.join(", ");
        let access = if kind == "interface" { String::new() } else {
            let how = if attr & 0x10 != 0 { "static " } else if attr & 0x400 != 0 { "abstract " } else if attr & 0x40 != 0 { match (attr & 0x100 != 0, attr & 0x20 != 0) { (true, true) => "", (true, false) => "virtual ", (false, true) => "sealed override ", _ => "override " } } else { "" };
            format!("{}{how}", member(attr))
        };
        let special = attr & 0x800 != 0;
        let property = if special { name.strip_prefix("get_").map(|n| (n, "get")).or(name.strip_prefix("set_").map(|n| (n, "set"))) } else { None };
        let mut close = "}";
        let head = match (name.as_str(), property) {
            (".cctor", _) => format!("static {class}()"),
            (".ctor", _) => format!("{access}{class}({list})"),
            (_, Some((n, how))) => {
                close = "} }";
                let ty = if how == "get" { &sig.ret.0 } else { sig.params.last().map_or("?", |p| &p.0) };
                let index = if n == "Item" { let k = sig.params.len() - usize::from(how == "set" && !sig.params.is_empty()); format!("this[{}]", sig.params.iter().zip(&names).take(k).map(|(t, n)| format!("{} {n}", t.0)).collect::<Vec<_>>().join(", ")) } else { clean(n) };
                format!("{access}{ty} {index} {{ {how}")
            }
            (n, _) => format!("{access}{} {}{}({list})", sig.ret.0, clean(n), self.generic(6, r)),
        };
        if let Some((dll, f)) = self.imports.get(&r) {
            let f = if f.is_empty() { name.clone() } else { f.clone() };
            self.r.out.pseudo.push(format!("{pad}    [DllImport({}, EntryPoint = {})]", quote(dll), quote(&f)));
            self.r.out.pseudo.push(format!("{pad}    {};", head.replacen("static ", "static extern ", 1)));
            self.r.out.pseudo.push(String::new());
            self.r.native.push(f);
            return;
        }
        if self.clr.entry == 0x0600_0000 | r { self.r.out.pseudo.push(format!("{pad}    // The program starts here.")) }
        let Some(b) = (if rva == 0 { None } else { body(self.clr, rva) }) else {
            if rva != 0 { self.r.out.pseudo.push(format!("{pad}    // The code of this method is damaged or hidden.")) }
            self.r.out.pseudo.push(if property.is_some() { format!("{pad}    {head}; }}") } else { format!("{pad}    {head};") });
            return self.r.out.pseudo.push(String::new());
        };
        self.r.out.functions += 1;
        let (ins, whole) = self.ops.decode(b.code);
        self.n.fresh();
        let mut vars = vec![];
        if b.locals >> 24 == 0x11 {
            let d = self.m.blob(self.m.get(0x11, b.locals & 0xff_ffff, 0));
            let mut at = 1;
            for _ in 0..packed(d, &mut at).unwrap_or(0).min(5000) { if at >= d.len() { break } self.n.fresh(); vars.push(self.n.ty(d, &mut at)) }
        }
        let mut args: Vec<(String, Ty)> = names.into_iter().zip(sig.params.iter().map(|p| p.1)).collect();
        // A parameter passed by reference already is an address.
        for (a, p) in args.iter_mut().zip(&sig.params) { if p.0.starts_with("ref ") { a.0 = format!("ref {}", a.0) } }
        if sig.this { args.insert(0, ("this".into(), Ty::Object)) }
        let mut l = Lift { n: &self.n, class: class.into(), vars, args, ret: sig.ret.1, sim: Sim::default(), used: BTreeSet::new(), calls: &mut self.r.calls, texts: &mut self.r.texts };
        l.run(&ins, &b.clauses);
        let (lines, used, vars) = (l.sim.lines, l.used, l.vars);
        self.r.out.asm.push(format!("; ----- {class}.{} -----", clean(&name)));
        for i in &ins { let t = self.operand(i); self.r.out.asm.push(format!("IL_{:04X}  {:<14} {t}", i.at, i.op).trim_end().to_string()) }
        self.r.out.asm.push(String::new());
        self.r.out.pseudo.push(format!("{pad}    {head} {{"));
        for v in used { if let Some(t) = vars.get(v) { self.r.out.pseudo.push(format!("{pad}        {} v{v};", t.0)) } }
        let starts: HashSet<u64> = ins.iter().map(|i| i.at).collect();
        let mut text = structure(&lines, &|t| starts.contains(&t), 2 + pad.len() / 4);
        if text.last().is_some_and(|t| t.trim() == "return;" && t.len() == pad.len() + 15) { text.pop(); }
        self.r.out.pseudo.append(&mut text);
        if !whole { self.r.out.pseudo.push(format!("{pad}        // The rest of this method is damaged, very long or scrambled on purpose.")) }
        self.r.out.pseudo.push(format!("{pad}    {close}"));
        self.r.out.pseudo.push(String::new());
    }

    fn operand(&self, i: &Ins) -> String {
        let tok = i.a as u32;
        let t = match i.op {
            "ldstr" => quote(&self.m.string(tok & 0xff_ffff)),
            "ldc.r4" | "ldc.r8" => real(i.real, ""),
            "call" | "callvirt" | "newobj" | "ldftn" | "ldvirtftn" | "jmp" => { let m = self.n.method(tok); format!("{}.{}{}", m.owner, clean(&m.name), if m.sig.generic > 0 { m.args } else { String::new() }) }
            "ldfld" | "ldflda" | "stfld" | "ldsfld" | "ldsflda" | "stsfld" => { let f = self.n.field(tok); format!("{}.{}", f.0, f.1) }
            "castclass" | "isinst" | "box" | "unbox" | "unbox.any" | "newarr" | "initobj" | "constrained." | "ldobj" | "stobj" | "ldelema" | "ldelem" | "stelem" | "sizeof" | "cpobj" => self.n.type_token(tok),
            "ldc.i4" | "ldc.i8" | "ldarg" | "ldarga" | "starg" | "ldloc" | "ldloca" | "stloc" => i.a.to_string(),
            "ldtoken" | "calli" => format!("{tok:08x}"),
            _ => i.to.iter().take(40).map(|t| format!("IL_{:04X}", t.1)).collect::<Vec<_>>().join(" "),
        };
        t.chars().take(300).collect()
    }
}
fn member(a: u32) -> &'static str { match a & 7 { 6 => "public ", 5 => "protected internal ", 4 => "protected ", 3 => "internal ", 2 => "private protected ", _ => "private " } }

pub const ABILITIES: &[(&str, &str, &[&str])] = &[
    ("Mentions browser or Discord data", "It contains names of files where browsers and Discord keep logins. Few programs have a good reason for this.", &["\"Login Data", "\"Local State", "\"leveldb", "\"discordcanary", "\"key4.db", "\"logins.json", "\"Local Storage", "\"wallet.dat"]),
    ("Can send messages to Discord or Telegram", "It contains the address of a webhook or bot. Used for status messages, and by stealers to send data away.", &["\"discord.com/api/webhooks", "\"discordapp.com/api/webhooks", "\"api.telegram.org/bot"]),
    ("Mentions Windows' protection", "It contains commands or places that change Microsoft Defender or delete backups.", &["\"Add-MpPreference", "\"Set-MpPreference", "\"DisableAntiSpyware", "\"DisableRealtimeMonitoring", "\"vssadmin", "\"shadowcopy"]),
    ("Uses the internet", "It can send or receive data.", &["WebClient..ctor", "WebClient.DownloadString", "WebClient.DownloadFile", "WebClient.DownloadData", "WebClient.UploadString", "WebClient.UploadValues", "HttpClient..ctor", "HttpClient.GetAsync", "HttpClient.PostAsync", "HttpClient.SendAsync", "WebRequest.Create", "TcpClient..ctor", "TcpListener..ctor", "Socket..ctor", "Socket.Connect", "UdpClient..ctor", "SmtpClient..ctor"]),
    ("Starts other programs", "It can run programs or commands on the computer.", &["Process.Start", "ProcessStartInfo..ctor"]),
    ("Loads extra code while running", "It can load code that is not in this file, so this list may be incomplete.", &["Assembly.Load", "Assembly.LoadFrom", "Assembly.LoadFile", "AppDomain.Load", "Activator.CreateInstance", "MethodBase.Invoke", "MethodInfo.Invoke", "DynamicMethod..ctor", "AssemblyLoadContext.LoadFromStream", "CSharpCodeProvider..ctor"]),
    ("Reads or changes the registry", "Windows and programs keep settings there, also what starts together with Windows.", &["RegistryKey.OpenSubKey", "RegistryKey.CreateSubKey", "RegistryKey.SetValue", "RegistryKey.GetValue", "Registry.SetValue", "Registry.GetValue", "RegistryKey.DeleteValue"]),
    ("Can take pictures of the screen", "It can copy what is on the screen.", &["Graphics.CopyFromScreen"]),
    ("Reads or changes the clipboard", "It can see copied text or replace it.", &["Clipboard.GetText", "Clipboard.SetText", "Clipboard.GetDataObject", "Clipboard.SetDataObject"]),
    ("Encrypts or decrypts data", "Used for secure connections, and to hide text or lock files.", &["ProtectedData.Unprotect", "ProtectedData.Protect", "SymmetricAlgorithm.CreateEncryptor", "SymmetricAlgorithm.CreateDecryptor", "CryptoStream..ctor", "Aes.Create", "AesManaged..ctor", "RijndaelManaged..ctor", "RSACryptoServiceProvider..ctor"]),
    ("Asks about the computer", "It can read details such as the hardware or installed protection.", &["ManagementObjectSearcher..ctor", "ManagementObjectSearcher.Get"]),
    ("Deletes files", "Common in many programs.", &["File.Delete", "Directory.Delete", "FileSystemInfo.Delete", "FileInfo.Delete"]),
];
