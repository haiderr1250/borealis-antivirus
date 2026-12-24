//! Java decompiler for .class files. Reads them, never runs them.
use crate::decompile::{Kind, Line, Output, structure};
use crate::stack::{ARRAY, E, Sim, Ty, clean, quote};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_LINES: usize = 150_000;

struct Cur<'a> { d: &'a [u8], at: usize }
impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> { let r = self.d.get(self.at..self.at.checked_add(n)?)?; self.at += n; Some(r) }
    fn u1(&mut self) -> Option<u8> { Some(self.take(1)?[0]) }
    fn u2(&mut self) -> Option<u16> { Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?)) }
    fn u4(&mut self) -> Option<u32> { Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?)) }
}

#[derive(Clone, Debug)]
enum K { None, Text(String), Int(i32), Float(f32), Long(i64), Double(f64), Class(u16), Str(u16), Ref(u16, u16), Name(u16, u16), Handle(u16), MethodType, Dynamic(u16, u16) }

struct Attr<'a> { name: String, d: &'a [u8] }
struct Member<'a> { access: u16, name: String, desc: String, attrs: Vec<Attr<'a>> }
struct Class<'a> { pool: Vec<K>, access: u16, name: String, parent: String, interfaces: Vec<String>, fields: Vec<Member<'a>>, methods: Vec<Member<'a>>, attrs: Vec<Attr<'a>>, boots: Vec<(u16, Vec<u16>)> }

impl<'a> Class<'a> {
    fn parse(d: &'a [u8]) -> Option<Class<'a>> {
        let mut c = Cur { d, at: 0 };
        if c.u4()? != 0xcafe_babe { return None }
        c.u4()?;
        let n = c.u2()?;
        let mut pool = vec![K::None];
        while pool.len() < n as usize {
            let k = match c.u1()? {
                1 => { let n = c.u2()? as usize; K::Text(String::from_utf8_lossy(c.take(n)?).into_owned()) }
                3 => K::Int(c.u4()? as i32), 4 => K::Float(f32::from_bits(c.u4()?)),
                5 => K::Long(((c.u4()? as u64) << 32 | c.u4()? as u64) as i64), 6 => K::Double(f64::from_bits((c.u4()? as u64) << 32 | c.u4()? as u64)),
                7 | 19 | 20 => K::Class(c.u2()?), 8 => K::Str(c.u2()?), 9..=11 => K::Ref(c.u2()?, c.u2()?), 12 => K::Name(c.u2()?, c.u2()?),
                15 => { c.u1()?; K::Handle(c.u2()?) } 16 => { c.u2()?; K::MethodType }, 17 | 18 => K::Dynamic(c.u2()?, c.u2()?),
                _ => return None,
            };
            let two = matches!(k, K::Long(_) | K::Double(_));
            pool.push(k);
            if two { pool.push(K::None) }
        }
        let mut o = Class { pool, access: c.u2()?, name: String::new(), parent: String::new(), interfaces: vec![], fields: vec![], methods: vec![], attrs: vec![], boots: vec![] };
        o.name = o.class(c.u2()?);
        o.parent = o.class(c.u2()?);
        for _ in 0..c.u2()? { let i = c.u2()?; o.interfaces.push(o.class(i)) }
        o.fields = o.members(&mut c)?;
        o.methods = o.members(&mut c)?;
        o.attrs = o.attributes(&mut c).unwrap_or_default();
        if let Some(a) = o.attrs.iter().find(|a| a.name == "BootstrapMethods") {
            let mut b = Cur { d: a.d, at: 0 };
            let mut v = vec![];
            for _ in 0..b.u2().unwrap_or(0) {
                let (Some(m), Some(n)) = (b.u2(), b.u2()) else { break };
                v.push((m, (0..n).filter_map(|_| b.u2()).collect()));
            }
            o.boots = v;
        }
        Some(o)
    }
    fn members(&self, c: &mut Cur<'a>) -> Option<Vec<Member<'a>>> {
        let mut v = vec![];
        for _ in 0..c.u2()? { v.push(Member { access: c.u2()?, name: self.text(c.u2()?), desc: self.text(c.u2()?), attrs: self.attributes(c)? }) }
        Some(v)
    }
    fn attributes(&self, c: &mut Cur<'a>) -> Option<Vec<Attr<'a>>> {
        let mut v = vec![];
        for _ in 0..c.u2()? { let name = self.text(c.u2()?); let n = c.u4()? as usize; v.push(Attr { name, d: c.take(n)? }) }
        Some(v)
    }
    fn at(&self, i: u16) -> &K { self.pool.get(i as usize).unwrap_or(&K::None) }
    fn text(&self, i: u16) -> String { if let K::Text(t) = self.at(i) { t.clone() } else { "?".into() } }
    fn class(&self, i: u16) -> String { if let K::Class(n) = self.at(i) { self.text(*n) } else { String::new() } }
    fn name_type(&self, i: u16) -> (String, String) { if let K::Name(n, t) = self.at(i) { (self.text(*n), self.text(*t)) } else { ("?".into(), "V".into()) } }
    /// Owner, name and type of a field or method.
    fn member(&self, i: u16) -> (String, String, String) {
        let K::Ref(c, n) = self.at(i) else { return ("?".into(), "?".into(), "()V".into()) };
        let (a, b) = self.name_type(*n);
        (self.class(*c), a, b)
    }
}

/// Short type names, with the full ones kept for the import list.
struct Names { package: String, imports: BTreeMap<String, String> }
impl Names {
    fn class(&mut self, n: &str) -> String {
        if n.starts_with('[') { return self.ty(n) }
        let full = clean(&n.replace('/', "."));
        let Some((pack, short)) = full.rsplit_once('.') else { return full };
        let short = short.replace('$', ".");
        let short = if short.starts_with('.') || short.ends_with('.') || short.contains("..") { full[pack.len() + 1..].to_string() } else { short };
        if pack == "java.lang" || pack == self.package { return short }
        // Two types with the same short name: the second keeps its full name.
        if self.imports.get(&short).is_some_and(|f| *f != full) { return full }
        self.imports.insert(short.clone(), full);
        short
    }
    fn ty(&mut self, d: &str) -> String { self.next(d).0 }
    fn next<'d>(&mut self, d: &'d str) -> (String, &'d str) {
        let dims = d.bytes().take_while(|b| *b == b'[').count();
        let r = &d[dims..];
        let (t, rest) = match r.as_bytes().first() {
            Some(b'L') => { let e = r.find(';').unwrap_or(r.len()); (self.class(&r[1..e]), r.get(e + 1..).unwrap_or("")) }
            Some(c) if c.is_ascii() => (match c { b'B' => "byte", b'C' => "char", b'D' => "double", b'F' => "float", b'I' => "int", b'J' => "long", b'S' => "short", b'Z' => "boolean", b'V' => "void", _ => "?" }.to_string(), &r[1..]),
            _ => ("?".into(), ""),
        };
        (t + &"[]".repeat(dims.min(255)), rest)
    }
}

/// The type codes of the parameters and of the result.
fn split(desc: &str) -> (Vec<&str>, &str) {
    let Some((p, r)) = desc.strip_prefix('(').and_then(|d| d.split_once(')')) else { return (vec![], "V") };
    let (mut v, mut at) = (vec![], 0);
    while at < p.len() {
        let dims = p[at..].bytes().take_while(|b| *b == b'[').count();
        let Some(first) = p[at + dims..].chars().next() else { break };
        let n = dims + if first == 'L' { p[at + dims..].find(';').map_or(p.len() - at - dims, |e| e + 1) } else { first.len_utf8() };
        v.push(&p[at..at + n]);
        at += n;
    }
    (v, r)
}
fn kind(d: &str) -> Ty { match d.as_bytes().first() { Some(b'Z') => Ty::Bool, Some(b'C') => Ty::Char, Some(b'L' | b'[') => Ty::Object, Some(_) => Ty::Number, None => Ty::Unknown } }
fn wide(d: &str) -> bool { matches!(d, "J" | "D") }

fn modifiers(a: u16, method: bool) -> String {
    let mut v = vec![];
    for (bit, n) in [(1, "public"), (2, "private"), (4, "protected"), (8, "static"), (0x10, "final"), (0x400, "abstract"), (0x100, "native")] { if a & bit != 0 { v.push(n) } }
    if a & 0x20 != 0 && method { v.push("synchronized") }
    if !method { if a & 0x40 != 0 { v.push("volatile") } if a & 0x80 != 0 { v.push("transient") } }
    v.iter().map(|m| format!("{m} ")).collect()
}

const OPS: &str = "nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 lconst_0 lconst_1 fconst_0 fconst_1 fconst_2 dconst_0 dconst_1 bipush sipush ldc ldc_w ldc2_w iload lload fload dload aload iload_0 iload_1 iload_2 iload_3 lload_0 lload_1 lload_2 lload_3 fload_0 fload_1 fload_2 fload_3 dload_0 dload_1 dload_2 dload_3 aload_0 aload_1 aload_2 aload_3 iaload laload faload daload aaload baload caload saload istore lstore fstore dstore astore istore_0 istore_1 istore_2 istore_3 lstore_0 lstore_1 lstore_2 lstore_3 fstore_0 fstore_1 fstore_2 fstore_3 dstore_0 dstore_1 dstore_2 dstore_3 astore_0 astore_1 astore_2 astore_3 iastore lastore fastore dastore aastore bastore castore sastore pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 dup2_x2 swap iadd ladd fadd dadd isub lsub fsub dsub imul lmul fmul dmul idiv ldiv fdiv ddiv irem lrem frem drem ineg lneg fneg dneg ishl lshl ishr lshr iushr lushr iand land ior lor ixor lxor iinc i2l i2f i2d l2i l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s lcmp fcmpl fcmpg dcmpl dcmpg ifeq ifne iflt ifge ifgt ifle if_icmpeq if_icmpne if_icmplt if_icmpge if_icmpgt if_icmple if_acmpeq if_acmpne goto jsr ret tableswitch lookupswitch ireturn lreturn freturn dreturn areturn return getstatic putstatic getfield putfield invokevirtual invokespecial invokestatic invokeinterface invokedynamic new newarray anewarray arraylength athrow checkcast instanceof monitorenter monitorexit wide multianewarray ifnull ifnonnull goto_w jsr_w";

/// One instruction: `a` and `b` are its operands, `to` the places it can jump to.
struct Ins { at: usize, op: u8, a: i64, b: i64, to: Vec<(String, u64)> }

fn decode(code: &[u8]) -> (Vec<Ins>, bool) {
    let (mut c, mut out) = (Cur { d: code, at: 0 }, vec![]);
    while c.at < code.len() {
        let Some(i) = one(&mut c) else { return (out, false) };
        out.push(i);
    }
    (out, true)
}
fn one(c: &mut Cur) -> Option<Ins> {
    let at = c.at;
    let mut op = c.u1()?;
    let (mut a, mut b, mut to) = (0i64, 0i64, vec![]);
    let there = |o: i64| u64::try_from(at as i64 + o).ok();
    match op {
        0x10 => a = c.u1()? as i8 as i64,
        0x11 => a = c.u2()? as i16 as i64,
        0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => a = c.u1()? as i64,
        0x13 | 0x14 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => a = c.u2()? as i64,
        0x84 => { a = c.u1()? as i64; b = c.u1()? as i8 as i64 }
        0x99..=0xa8 | 0xc6 | 0xc7 => to.push((String::new(), there(c.u2()? as i16 as i64)?)),
        0xc8 | 0xc9 => to.push((String::new(), there(c.u4()? as i32 as i64)?)),
        0xb9 | 0xba => { a = c.u2()? as i64; c.u2()?; }
        0xc5 => { a = c.u2()? as i64; b = c.u1()? as i64 }
        0xc4 => { op = c.u1()?; a = c.u2()? as i64; if op == 0x84 { b = c.u2()? as i16 as i64 } }
        0xaa | 0xab => {
            while c.at % 4 != 0 { c.u1()?; }
            let other = there(c.u4()? as i32 as i64)?;
            if op == 0xaa {
                let (lo, hi) = (c.u4()? as i32 as i64, c.u4()? as i32 as i64);
                if hi < lo || hi - lo > 20_000 { return None }
                for k in lo..=hi { to.push((format!("case {k}:"), there(c.u4()? as i32 as i64)?)) }
            } else {
                let n = c.u4()?;
                if n > 20_000 { return None }
                for _ in 0..n { let k = c.u4()? as i32; to.push((format!("case {k}:"), there(c.u4()? as i32 as i64)?)) }
            }
            to.push(("default:".into(), other));
        }
        0xca.. => return None,
        _ => {}
    }
    Some(Ins { at, op, a, b, to })
}

pub struct Decompiler { pub out: Output, pub calls: BTreeSet<String>, pub texts: HashSet<String>, ops: Vec<&'static str>, start: std::time::Instant }
impl Default for Decompiler {
    fn default() -> Self { Self { out: Output { complete: true, ..Output::default() }, calls: BTreeSet::new(), texts: HashSet::new(), ops: OPS.split(' ').collect(), start: std::time::Instant::now() } }
}

impl Decompiler {
    /// Adds one class. False when it is not a class file, or there is no more room.
    pub fn add(&mut self, d: &[u8]) -> bool {
        let Some(c) = Class::parse(d) else { return false };
        for k in &c.pool {
            match k {
                K::Str(t) => { self.texts.insert(c.text(*t)); }
                K::Ref(o, n) => { self.calls.insert(format!("{}.{}", c.class(*o).rsplit('/').next().unwrap_or(""), c.name_type(*n).0)); }
                _ => {}
            }
        }
        if self.out.pseudo.len() >= MAX_LINES || self.start.elapsed().as_secs() > 25 { self.out.complete = false; return false }
        let mut names = Names { package: c.name.rsplit_once('/').map_or(String::new(), |p| p.0.replace('/', ".")), imports: BTreeMap::new() };
        let mut body = vec![];
        let short = names.class(&c.name);
        let is = |b: u16| c.access & b != 0;
        let word = if is(0x2000) { "@interface" } else if is(0x200) { "interface" } else if is(0x4000) { "enum" } else if c.parent == "java/lang/Record" { "record" } else { "class" };
        let mut head = format!("{}{word} {short}", modifiers(c.access & if is(0x200) { 1 } else { 0x411 }, false));
        if !matches!(c.parent.as_str(), "" | "java/lang/Object" | "java/lang/Enum" | "java/lang/Record") { head += &format!(" extends {}", names.class(&c.parent)) }
        if !c.interfaces.is_empty() { head += &format!(" {} {}", if is(0x200) { "extends" } else { "implements" }, c.interfaces.iter().map(|i| names.class(i)).collect::<Vec<_>>().join(", ")) }
        body.push(format!("{head} {{"));
        for f in &c.fields {
            let value = f.attrs.iter().find(|a| a.name == "ConstantValue").and_then(|a| Cur { d: a.d, at: 0 }.u2()).map(|i| format!(" = {}", constant(&c, &mut names, i).to(kind(&f.desc)).t)).unwrap_or_default();
            body.push(format!("    {}{} {}{value};", modifiers(f.access, false), names.ty(&f.desc), clean(&f.name)));
        }
        if !c.fields.is_empty() { body.push(String::new()) }
        self.out.asm.push(format!("; ===== class {} =====", clean(&c.name.replace('/', "."))));
        for m in &c.methods { self.method(&c, &mut names, m, &short, &mut body) }
        if body.last().is_some_and(String::is_empty) { body.pop(); }
        body.push("}".into());
        let o = &mut self.out.pseudo;
        o.push(format!("// ===== {} =====", clean(&c.name.replace('/', "."))));
        if !names.package.is_empty() { o.push(format!("package {};", clean(&names.package))); o.push(String::new()) }
        let list: BTreeSet<String> = names.imports.values().map(|n| n.split('$').next().unwrap_or(n).to_string()).collect();
        for i in &list { o.push(format!("import {i};")) }
        if !list.is_empty() { o.push(String::new()) }
        o.extend(body);
        o.push(String::new());
        true
    }

    fn method(&mut self, c: &Class, names: &mut Names, m: &Member, class: &str, out: &mut Vec<String>) {
        let (params, ret) = split(&m.desc);
        let fixed = m.access & 8 != 0;
        // Local variable slot -> name and type. Names survive only in some builds.
        let mut vars: HashMap<i64, Vec<(usize, usize, String, String)>> = HashMap::new();
        let code = m.attrs.iter().find(|a| a.name == "Code");
        let parsed = code.and_then(|a| {
            let mut r = Cur { d: a.d, at: 0 };
            r.u4()?;
            let n = r.u4()? as usize;
            let body = r.take(n)?;
            let mut table = vec![];
            for _ in 0..r.u2()? { table.push((r.u2()? as u64, r.u2()? as u64, r.u2()? as u64, r.u2()?)) }
            Some((body, table, c.attributes(&mut r).unwrap_or_default()))
        });
        if let Some((_, _, attrs)) = &parsed {
            for a in attrs.iter().filter(|a| a.name == "LocalVariableTable") {
                let mut r = Cur { d: a.d, at: 0 };
                for _ in 0..r.u2().unwrap_or(0) {
                    let (Some(s), Some(n), Some(name), Some(t), Some(slot)) = (r.u2(), r.u2(), r.u2(), r.u2(), r.u2()) else { break };
                    let name = c.text(name);
                    if name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$')) && !name.is_empty() { vars.entry(slot as i64).or_default().push((s as usize, s as usize + n as usize, name, c.text(t))) }
                }
            }
        }
        let mut slot = i64::from(!fixed);
        if !fixed { vars.insert(0, vec![(0, usize::MAX, "this".into(), format!("L{};", c.name))]); }
        let mut list = vec![];
        for (n, p) in params.iter().enumerate() {
            let e = vars.entry(slot).or_default();
            if !e.iter().any(|v| v.0 == 0) { e.insert(0, (0, if e.is_empty() { usize::MAX } else { e[0].0 }, format!("arg{}", n + 1), p.to_string())) }
            let name = e.iter().find(|v| v.0 == 0).unwrap().2.clone();
            list.push(format!("{} {name}", names.ty(p)));
            slot += if wide(p) { 2 } else { 1 };
        }
        let access = modifiers(m.access & !if c.access & 0x200 != 0 { 0x401 } else { 0 }, true);
        let head = match m.name.as_str() { "<clinit>" => "static".to_string(), "<init>" => format!("{access}{}({})", class.rsplit('.').next().unwrap_or(class), list.join(", ")), n => format!("{access}{} {}({})", names.ty(ret), clean(n), list.join(", ")) };
        let Some((body, table, _)) = parsed else { out.push(format!("    {head};")); out.push(String::new()); return };
        self.out.functions += 1;
        let (ins, whole) = decode(body);
        self.out.asm.push(format!("; ----- {} {} -----", clean(&m.name), clean(&m.desc.replace('/', ".").replace(['(', ')', ';', '['], "."))));
        let lines = Lift { c, names, vars, sim: Sim::default(), ret: kind(ret) }.run(&ins, &table, body.len());
        for i in &ins { self.asm(c, i) }
        self.out.asm.push(String::new());
        out.push(format!("    {head} {{"));
        let starts: HashSet<u64> = ins.iter().map(|i| i.at as u64).collect();
        let mut text = structure(&lines, &|t| starts.contains(&t), 2);
        if text.last().is_some_and(|t| t.trim() == "return;" && t.starts_with("        ret")) { text.pop(); }
        out.append(&mut text);
        if !whole { out.push("        // The rest of this method is damaged or scrambled on purpose.".into()) }
        out.push("    }".into());
        out.push(String::new());
    }

    fn asm(&mut self, c: &Class, i: &Ins) {
        let arg = match i.op {
            0x12..=0x14 => constant(c, &mut Names { package: String::new(), imports: BTreeMap::new() }, i.a as u16).t,
            0xb2..=0xb9 => { let m = c.member(i.a as u16); format!("{}.{} {}", m.0, m.1, m.2) }
            0xba => if let K::Dynamic(_, n) = c.at(i.a as u16) { let n = c.name_type(*n); format!("{} {}", n.0, n.1) } else { String::new() },
            0xbb | 0xbd | 0xc0 | 0xc1 | 0xc5 => c.class(i.a as u16),
            0x84 => format!("{} {}", i.a, i.b),
            0x10 | 0x11 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => i.a.to_string(),
            _ => i.to.iter().take(40).map(|t| format!("{}{:x}", t.0, t.1)).collect::<Vec<_>>().join(" "),
        };
        let arg: String = arg.chars().map(|c| if c.is_control() { '?' } else { c }).take(300).collect();
        self.out.asm.push(format!("{:06X}  {:<16} {arg}", i.at, self.ops.get(i.op as usize).unwrap_or(&"?")).trim_end().to_string());
    }
}

fn float(v: f64, tail: &str) -> String { if v.is_nan() { "NaN".into() } else if v.is_infinite() { if v > 0.0 { "Infinity".into() } else { "-Infinity".into() } } else { format!("{v:?}{tail}") } }
fn constant(c: &Class, names: &mut Names, i: u16) -> E {
    match c.at(i) {
        K::Int(v) => E::atom(v.to_string(), Ty::Number), K::Long(v) => E::atom(format!("{v}L"), Ty::Number),
        K::Float(v) => E::atom(if v.is_finite() { format!("{v:?}f") } else { float(*v as f64, "f") }, Ty::Number), K::Double(v) => E::atom(float(*v, ""), Ty::Number),
        K::Str(t) => E::atom(quote(&c.text(*t)), Ty::Object), K::Class(n) => E::atom(format!("{}.class", names.class(&c.text(*n))), Ty::Object),
        K::Handle(r) => { let m = c.member(*r); E::atom(format!("{}::{}", names.class(&m.0), clean(&m.1)), Ty::Object) }
        K::MethodType => E::atom("methodType", Ty::Object),
        _ => E::atom("constant", Ty::Unknown),
    }
}

struct Lift<'c, 'a, 'n> { c: &'c Class<'a>, names: &'n mut Names, vars: HashMap<i64, Vec<(usize, usize, String, String)>>, sim: Sim, ret: Ty }

impl Lift<'_, '_, '_> {
    fn var(&self, slot: i64, at: usize) -> (String, Ty) {
        // A name begins right after the instruction that first stores the value.
        match self.vars.get(&slot).and_then(|v| v.iter().find(|v| at + 4 >= v.0 && at < v.1)) { Some(v) => (v.2.clone(), kind(&v.3)), None => (format!("var{slot}"), Ty::Unknown) }
    }
    fn args(&mut self, desc: &str) -> Vec<String> {
        let (p, _) = split(desc);
        self.sim.pops(p.len()).iter().zip(p).map(|(e, d)| e.to(kind(d)).t).collect()
    }
    fn call(&mut self, target: String, desc: &str, statement_only: bool) {
        let ret = split(desc).1;
        if ret == "V" || statement_only { self.sim.emit(format!("{target};")) } else {
            self.sim.push(E::read(target, kind(ret)));
        }
    }

    fn run(mut self, ins: &[Ins], table: &[(u64, u64, u64, u16)], len: usize) -> Vec<Line> {
        self.sim.targets = ins.iter().flat_map(|i| i.to.iter().map(|t| t.1)).collect();
        // Guarded ranges: same start and end belong to one try with several handlers.
        let mut tries: BTreeMap<(u64, std::cmp::Reverse<u64>), Vec<(String, u64, u64)>> = BTreeMap::new();
        let mut catches: HashMap<u64, String> = HashMap::new();
        for (from, to, handler, ty) in table.iter().take(2000) {
            // Compilers also guard the handler itself. That says nothing new.
            if from >= handler || to <= from || *to > len as u64 { continue }
            let name = if *ty == 0 { "Throwable".to_string() } else { let n = self.c.class(*ty); self.names.class(&n) };
            let var = format!("e{handler:x}");
            catches.entry(*handler).and_modify(|n| if !n.split(" | ").any(|x| x == name) { *n = format!("{n} | {name}") }).or_insert(name);
            let list = tries.entry((*from, std::cmp::Reverse(*to))).or_default();
            if !list.iter().any(|h| h.1 == *handler) { list.push((var, *handler, handler_end(ins, *to, *handler, len as u64))) }
        }
        for ((from, to), list) in &mut tries {
            list.sort_by_key(|h| h.1);
            for k in 1..list.len() { list[k - 1].2 = list[k].1 }
            for h in list.iter_mut() { h.0 = format!("catch ({} {})", catches[&h.1], h.0) }
            let _ = (from, to);
        }
        for i in ins {
            let ip = i.at as u64;
            self.sim.enter(ip);
            if catches.contains_key(&ip) { self.sim.handler(Some(&format!("e{ip:x}"))) }
            for ((_, to), list) in tries.range((ip, std::cmp::Reverse(u64::MAX))..=(ip, std::cmp::Reverse(0))) {
                self.sim.lines.push(Line { ip, text: String::new(), kind: Kind::Try(to.0, std::mem::take(&mut list.clone())), gone: false });
            }
            self.step(i);
            let double = match i.op {
                0x09 | 0x0a | 0x0e | 0x0f | 0x14 | 0x16 | 0x18 | 0x1e..=0x21 | 0x26..=0x29 | 0x2f | 0x31 | 0x79 | 0x7b | 0x7d | 0x7f | 0x81 | 0x83 | 0x85 | 0x87 | 0x8a | 0x8c | 0x8d | 0x8f => true,
                0x60..=0x77 => i.op % 2 == 1,
                0xb2 | 0xb4 | 0xb6..=0xb9 => { let d = self.c.member(i.a as u16).2; wide(d.rsplit(')').next().unwrap_or("")) }
                _ => false,
            };
            if double && let Some(e) = self.sim.stack.last_mut() { e.wide = true }
        }
        self.sim.lines
    }

    fn binary(&mut self, op: &str) {
        let (b, a) = (self.sim.pop(), self.sim.pop());
        let ty = if a.ty == Ty::Bool && b.ty == Ty::Bool { Ty::Bool } else { Ty::Number };
        self.sim.push(E::sum(format!("{} {op} {}", a.p(), b.p()), ty, a.pure && b.pure && !matches!(op, "/" | "%")));
    }
    /// A value of two slots, such as a long.
    fn is_wide(&self, back: usize) -> bool {
        self.sim.stack.len().checked_sub(back + 1).is_some_and(|i| { let e = &self.sim.stack[i]; e.wide })
    }

    fn step(&mut self, i: &Ins) {
        let num = |v: String| E::atom(v, Ty::Number);
        let to = i.to.first().map_or(0, |t| t.1);
        match i.op {
            0x00 => {}
            0x01 => self.sim.push(E::atom("null", Ty::Object)),
            0x02..=0x08 => self.sim.push(num((i.op as i32 - 3).to_string())),
            0x09 | 0x0a => self.sim.push(num(format!("{}L", i.op - 9))),
            0x0b..=0x0d => self.sim.push(num(format!("{}.0f", i.op - 0x0b))),
            0x0e | 0x0f => self.sim.push(num(format!("{}.0", i.op - 0x0e))),
            0x10 | 0x11 => self.sim.push(num(i.a.to_string())),
            0x12..=0x14 => { let e = constant(self.c, self.names, i.a as u16); self.sim.push(e) }
            0x15..=0x2d => {
                let slot = if i.op < 0x1a { i.a } else { (i.op as i64 - 0x1a) % 4 };
                let (n, mut t) = self.var(slot, i.at);
                if t == Ty::Unknown && matches!(i.op, 0x19 | 0x2a..=0x2d) { t = Ty::Object }
                self.sim.push(E::atom(n, t));
            }
            0x2e..=0x35 => { let (k, a) = (self.sim.pop(), self.sim.pop()); self.sim.push(E::read(format!("{}[{}]", a.p(), k.t), match i.op { 0x32 => Ty::Object, 0x34 => Ty::Char, 0x33 => Ty::Unknown, _ => Ty::Number })) }
            0x36..=0x4e => {
                let slot = if i.op < 0x3b { i.a } else { (i.op as i64 - 0x3b) % 4 };
                let (n, t) = self.var(slot, i.at);
                let e = self.sim.pop().to(t);
                self.sim.store(&n, e);
            }
            0x4f..=0x56 => {
                let (v, k, a) = (self.sim.pop(), self.sim.pop(), self.sim.pop());
                let v = if i.op == 0x55 { v.to(Ty::Char) } else { v };
                if self.sim.element(&a, &k, &v) { return }
                self.sim.emit(format!("{}[{}] = {};", a.p(), k.t, v.t));
            }
            0x57 | 0x58 => {
                let two = i.op == 0x58 && !self.is_wide(0) && self.sim.stack.len() > 1;
                let first = self.sim.pop();
                let mut list = vec![];
                if two { list.push(self.sim.pop()) }
                list.push(first);
                for e in list { if !e.pure && e.fresh.is_none() { self.sim.emit(format!("{};", e.t)) } }
            }
            0x59 => {
                // A new array that is filled next stays in one piece.
                if self.sim.stack.last().is_some_and(|e| e.fresh == Some(ARRAY)) { let e = self.sim.stack.last().unwrap().clone(); self.sim.stack.push(e) } else { self.sim.dup() }
            }
            0x5a..=0x5e => {
                self.sim.fix();
                let n = self.sim.stack.len();
                let wide = self.is_wide(0);
                let (copy, under) = match i.op { 0x5a => (1, 1), 0x5b => (1, 2), 0x5c => (if wide { 1 } else { 2 }, 0), 0x5d => (if wide { 1 } else { 2 }, 1), _ => (if wide { 1 } else { 2 }, if wide { 1 } else { 2 }) };
                if n < copy { return }
                let top: Vec<E> = self.sim.stack[n - copy..].to_vec();
                let at = n.saturating_sub(copy + under);
                for (k, e) in top.into_iter().enumerate() { self.sim.stack.insert(at + k, e) }
            }
            0x5f => { self.sim.fix(); let n = self.sim.stack.len(); if n > 1 { self.sim.stack.swap(n - 1, n - 2) } }
            0x60..=0x73 => self.binary(["+", "-", "*", "/", "%"][(i.op as usize - 0x60) / 4]),
            0x74..=0x77 => { let e = self.sim.pop(); self.sim.push(E::sum(format!("-{}", e.p()), Ty::Number, e.pure)) }
            0x78..=0x83 => self.binary(["<<", ">>", ">>>", "&", "|", "^"][(i.op as usize - 0x78) / 2]),
            0x84 => { let n = self.var(i.a, i.at).0; let t = match i.b { 1 => format!("{n}++;"), -1 => format!("{n}--;"), v if v < 0 => format!("{n} -= {};", -v), v => format!("{n} += {v};") }; self.sim.change(&n, t) }
            0x85..=0x93 => {
                let ty = ["long", "float", "double", "int", "float", "double", "int", "long", "double", "int", "long", "float", "byte", "char", "short"][i.op as usize - 0x85];
                let e = self.sim.pop();
                self.sim.push(E::sum(format!("({ty}) {}", e.p()), if ty == "char" { Ty::Char } else { Ty::Number }, e.pure));
            }
            0x94..=0x98 => { let (b, a) = (self.sim.pop(), self.sim.pop()); let mut e = E::sum(format!("compare({}, {})", a.t, b.t), Ty::Number, a.pure && b.pure); e.atom = true; e.cmp = Some((a.p(), b.p())); self.sim.push(e) }
            0x99..=0x9e => {
                let op = ["==", "!=", "<", ">=", ">", "<="][i.op as usize - 0x99];
                let e = self.sim.pop();
                let c = match &e.cmp { Some((a, b)) => { let side = |t: &String| E { t: t.clone(), atom: true, pure: e.pure, ty: Ty::Number, ..E::default() }; E::compare(&side(a), op, &side(b)) } None => E::compare(&e, op, &num("0".into())) };
                self.sim.branch(c, to);
            }
            0x9f..=0xa6 => { let (b, a) = (self.sim.pop(), self.sim.pop()); self.sim.branch(E::compare(&a, ["==", "!=", "<", ">=", ">", "<=", "==", "!="][i.op as usize - 0x9f], &b), to) }
            0xc6 | 0xc7 => { let a = self.sim.pop(); let a = E { ty: Ty::Object, neg: None, ..a }; self.sim.branch(E::compare(&a, if i.op == 0xc6 { "==" } else { "!=" }, &E::atom("null", Ty::Object)), to) }
            0xa7 | 0xc8 => self.sim.jump(to),
            0xa8 | 0xc9 => { self.sim.emit(format!("run_finally(0x{to:x});")) }
            0xa9 => self.sim.end("return_from_finally;".into()),
            0xaa | 0xab => { let e = self.sim.pop(); self.sim.switch(e, i.to.clone(), true) }
            0xac..=0xb0 => { let e = self.sim.pop().to(self.ret); self.sim.end(format!("return {};", e.t)) }
            0xb1 => self.sim.end("return;".into()),
            0xb2..=0xb5 => {
                let (o, n, d) = self.c.member(i.a as u16);
                let value = (i.op & 1 == 1).then(|| self.sim.pop().to(kind(&d)));
                let place = if i.op < 0xb4 { if o == self.c.name { clean(&n) } else { format!("{}.{}", self.names.class(&o), clean(&n)) } } else { format!("{}.{}", self.sim.pop().p(), clean(&n)) };
                match value { Some(v) => self.sim.emit(format!("{place} = {};", v.t)), None => self.sim.push(E::read(place, kind(&d))) }
            }
            0xb6..=0xb9 => {
                let (o, n, d) = self.c.member(i.a as u16);
                let args = self.args(&d).join(", ");
                if i.op == 0xb8 { let t = if o == self.c.name { format!("{}({args})", clean(&n)) } else { format!("{}.{}({args})", self.names.class(&o), clean(&n)) }; return self.call(t, &d, false) }
                let on = self.sim.pop();
                if n == "<init>" {
                    let Some(id) = on.fresh else { return self.sim.emit(format!("{}({args});", if o == self.c.name { "this" } else { "super" })) };
                    let e = E::read(format!("new {}({args})", self.names.class(&o)), Ty::Object);
                    // Every copy of the unfinished object now means the finished one.
                    let copies = self.sim.stack.iter().filter(|e| e.fresh == Some(id)).count();
                    if copies == 0 { return self.sim.emit(format!("{};", e.t)) }
                    let mut e = e;
                    if copies > 1 || self.sim.stack.last().is_none_or(|t| t.fresh != Some(id)) { self.sim.push(e); self.sim.fix(); e = self.sim.pop() }
                    for s in self.sim.stack.iter_mut().filter(|s| s.fresh == Some(id)) { *s = e.clone() }
                    return;
                }
                let base = if i.op == 0xb7 && on.t == "this" && o != self.c.name { "super".into() } else { on.p() };
                self.call(format!("{base}.{}({args})", clean(&n)), &d, false);
            }
            0xba => self.dynamic(i.a as u16),
            0xbb => { let n = self.c.class(i.a as u16); let t = format!("new {}", self.names.class(&n)); self.sim.push(E { fresh: Some(i.at as u64), ..E::atom(t, Ty::Object) }) }
            0xbc | 0xbd => {
                let ty = if i.op == 0xbc { ["boolean", "char", "float", "double", "byte", "short", "int", "long"].get((i.a - 4) as usize).unwrap_or(&"?").to_string() } else { let n = self.c.class(i.a as u16); if n.starts_with('[') { self.names.ty(&n) } else { self.names.class(&n) } };
                let n = self.sim.pop();
                let (base, dims) = ty.split_at(ty.find('[').unwrap_or(ty.len()));
                self.sim.push(E { fresh: n.t.parse::<u32>().is_ok().then_some(ARRAY), ..E::read(format!("new {base}[{}]{dims}", n.t), Ty::Object) });
            }
            0xbe => { let e = self.sim.pop(); self.sim.push(E::read(format!("{}.length", e.p()), Ty::Number)) }
            0xbf => { let e = self.sim.pop(); self.sim.end(format!("throw {};", e.t)) }
            0xc0 => { let n = self.c.class(i.a as u16); let t = if n.starts_with('[') { self.names.ty(&n) } else { self.names.class(&n) }; let e = self.sim.pop(); self.sim.push(E::sum(format!("({t}) {}", e.p()), Ty::Object, e.pure)) }
            0xc1 => { let n = self.c.class(i.a as u16); let t = if n.starts_with('[') { self.names.ty(&n) } else { self.names.class(&n) }; let e = self.sim.pop(); self.sim.push(E::sum(format!("{} instanceof {t}", e.p()), Ty::Bool, e.pure)) }
            0xc2 | 0xc3 => { let e = self.sim.pop(); self.sim.emit(format!("{}({});", if i.op == 0xc2 { "lock" } else { "unlock" }, e.t)) }
            0xc5 => { let n = self.c.class(i.a as u16); let t = self.names.ty(&n); let d = self.sim.pops(i.b as usize); let base = t.split('[').next().unwrap_or("?").to_string(); let rest = t.matches('[').count().saturating_sub(d.len()); self.sim.push(E::read(format!("new {base}{}{}", d.iter().map(|e| format!("[{}]", e.t)).collect::<String>(), "[]".repeat(rest)), Ty::Object)) }
            _ => self.sim.emit(format!("// unknown instruction 0x{:x}", i.op)),
        }
    }

    /// Text joined with + and lambdas are built by helpers named in the class file.
    fn dynamic(&mut self, i: u16) {
        let K::Dynamic(boot, nt) = self.c.at(i) else { return };
        let (name, desc) = self.c.name_type(*nt);
        let (types, _) = split(&desc);
        let args: Vec<E> = self.sim.pops(types.len()).iter().zip(&types).map(|(e, d)| e.to(kind(d))).collect();
        let pure = args.iter().all(|a| a.pure);
        let boot = self.c.boots.get(*boot as usize).cloned();
        let factory = boot.as_ref().map(|b| if let K::Handle(r) = self.c.at(b.0) { self.c.member(*r).1 } else { String::new() }).unwrap_or_default();
        let extra = boot.map(|b| b.1).unwrap_or_default();
        let e = match factory.as_str() {
            "makeConcatWithConstants" | "makeConcat" => {
                let recipe = extra.first().and_then(|i| if let K::Str(t) = self.c.at(*i) { Some(self.c.text(*t)) } else { None }).unwrap_or_else(|| "\u{1}".repeat(args.len()));
                let (mut parts, mut text, mut given, mut more) = (vec![], String::new(), args.iter(), extra.iter().skip(1));
                for ch in recipe.chars() {
                    if ch != '\u{1}' && ch != '\u{2}' { text.push(ch); continue }
                    if !text.is_empty() { parts.push(quote(&std::mem::take(&mut text))) }
                    if ch == '\u{1}' { if let Some(a) = given.next() { parts.push(a.p()) } } else if let Some(k) = more.next() { parts.push(constant(self.c, self.names, *k).t) }
                }
                if !text.is_empty() { parts.push(quote(&text)) }
                if !parts.iter().any(|p| p.starts_with('"')) { parts.insert(0, "\"\"".into()) }
                E::sum(parts.join(" + "), Ty::Object, pure)
            }
            "metafactory" | "altMetafactory" => {
                let target = extra.get(1).map(|i| constant(self.c, self.names, *i).t).unwrap_or_else(|| "lambda".into());
                if args.is_empty() { E::read(target, Ty::Object) } else { E::read(format!("{target}.with({})", args.iter().map(|a| a.t.as_str()).collect::<Vec<_>>().join(", ")), Ty::Object) }
            }
            _ => E::read(format!("{}({})", clean(&name), args.iter().map(|a| a.t.as_str()).collect::<Vec<_>>().join(", ")), kind(split(&desc).1)),
        };
        self.sim.push(e);
    }
}

/// Class files only say where a handler starts. It ends where its code stops, or where the guarded code jumps to.
fn handler_end(ins: &[Ins], end: u64, handler: u64, len: u64) -> u64 {
    let skip = ins.iter().rev().find(|i| (i.at as u64) < handler).filter(|i| matches!(i.op, 0xa7 | 0xc8) && i.at as u64 + 1 >= end).and_then(|i| i.to.first()).map(|t| t.1).filter(|t| *t > handler);
    let mut reach = handler;
    let from = ins.partition_point(|i| (i.at as u64) < handler);
    for (k, i) in ins.iter().enumerate().skip(from) {
        let next = ins.get(k + 1).map_or(len, |n| n.at as u64);
        if skip == Some(next) { return next }
        let ends = matches!(i.op, 0xa7 | 0xc8 | 0xa9..=0xb1 | 0xbf);
        if !ends || matches!(i.op, 0xaa | 0xab) { reach = i.to.iter().map(|t| t.1).filter(|t| Some(*t) != skip).fold(reach, u64::max) }
        if ends && next > reach { return next }
    }
    len
}

pub const ABILITIES: &[(&str, &str, &[&str])] = &[
    ("Reads your Minecraft login", "It can get the token that logs you in to Minecraft. Launchers and some mods need it, and account stealers want it.", &["User.getAccessToken", "Session.getAccessToken", "class_320.method_1674", "class_320.method_1675", "Session.func_148254_d", "Session.func_111286_b", "User.getSessionId", "Session.getSessionId", "\"launcher_accounts", "\"launcher_profiles", "\"accounts.json", "\"accessToken"]),
    ("Mentions browser or Discord data", "It contains names of files where browsers and Discord keep logins. There is rarely a good reason for this in a mod.", &["\"Login Data", "\"Local State", "\"leveldb", "\"discordcanary", "\"key4.db", "\"logins.json", "\"Local Storage"]),
    ("Can send messages to Discord", "It contains a Discord webhook address. Used for status messages, and by stealers to send data away.", &["\"discord.com/api/webhooks", "\"discordapp.com/api/webhooks"]),
    ("Uses the internet", "It can send or receive data.", &["URL.openConnection", "URL.openStream", "HttpClient.send", "HttpClient.sendAsync", "HttpClient.newHttpClient", "HttpURLConnection.connect", "Socket.<init>", "DatagramSocket.<init>", "CloseableHttpClient.execute", "OkHttpClient.newCall"]),
    ("Starts other programs", "It can run programs or commands on the computer.", &["Runtime.exec", "ProcessBuilder.start", "ProcessBuilder.<init>", "Desktop.open"]),
    ("Loads extra code while running", "It can load code that is not in this file, so this list may be incomplete.", &["URLClassLoader.<init>", "URLClassLoader.newInstance", "ClassLoader.defineClass", "Lookup.defineClass", "Lookup.defineHiddenClass", "ScriptEngine.eval"]),
    ("Uses native code", "It can call code outside of Java, which has fewer limits.", &["System.load", "System.loadLibrary", "Native.load", "Native.loadLibrary"]),
    ("Can take pictures of the screen or control input", "It can copy the screen, or press keys and move the mouse.", &["Robot.createScreenCapture", "Robot.keyPress", "Robot.mousePress", "Robot.mouseMove"]),
    ("Reads or changes the clipboard", "It can see copied text or replace it.", &["Toolkit.getSystemClipboard", "Clipboard.getData", "Clipboard.setContents"]),
    ("Deletes files", "Common in many programs.", &["File.delete", "File.deleteOnExit", "Files.delete", "Files.deleteIfExists", "Files.walkFileTree"]),
    ("Encrypts or decrypts data", "Used for secure connections, and to hide text or lock files.", &["Cipher.doFinal", "Cipher.getInstance"]),
    ("Looks up functions by name", "It can use functions that are not in this list. Common in mods.", &["Class.forName", "Method.invoke", "Class.getDeclaredMethod", "Class.getMethod"]),
];
