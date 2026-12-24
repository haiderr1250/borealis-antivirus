//! Turns x86 and x64 machine code into readable C-like text. Nothing is executed.
//! It follows calls to find functions, names Windows functions and quotes text the
//! code refers to. Types, structures and jump tables are not recovered.
use borealis_pe::Image;
use iced_x86::{ConditionCode as CC, Decoder, DecoderOptions, FlowControl as Flow, Formatter, Instruction, InstructionInfoFactory, IntelFormatter, Mnemonic as M, OpAccess, OpKind, Register as Reg};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

const MAX_FUNCTIONS: usize = 6000;
const MAX_LINES: usize = 80_000;
const MAX_INSTRUCTIONS: usize = 4000;
const TIME: Duration = Duration::from_secs(15);

#[derive(Default)]
pub struct Output { pub asm: Vec<String>, pub pseudo: Vec<String>, pub functions: usize, pub complete: bool }

/// `Try` holds the end of the guarded code and each handler: its heading, start and end. `End` leaves the function.
pub enum Kind { Plain, If(String, String, u64), Jump(u64), Switch(Vec<(String, u64)>), Try(u64, Vec<(String, u64, u64)>), End }
pub struct Line { pub ip: u64, pub text: String, pub kind: Kind, pub gone: bool }

/// A value waiting to become a call argument.
struct Pending { line: usize, reg: Reg, expr: String, sources: Vec<Reg>, reads_memory: bool, movable: bool }

struct Code<'a> { img: &'a Image<'a>, names: HashMap<u64, String>, starts: HashSet<u64>, fmt: IntelFormatter }

pub fn decompile(img: &Image) -> Output {
    let mut fmt = IntelFormatter::new();
    fmt.options_mut().set_space_after_operand_separator(true);
    fmt.options_mut().set_hex_prefix("0x");
    fmt.options_mut().set_hex_suffix("");
    let runs = |a: u64| img.at(a).is_some_and(|s| s.1);
    let mut names: HashMap<u64, String> = img.exports.iter().filter(|e| runs(e.0)).cloned().collect();
    if runs(img.entry) { names.insert(img.entry, "entry_point".into()); }
    let mut c = Code { img, starts: names.keys().copied().collect(), names, fmt };
    // The entry point and what it calls come first, then exports, then everything else Windows knows about.
    let mut queue: VecDeque<u64> = [img.entry].into_iter().filter(|a| runs(*a)).collect();
    let mut later: VecDeque<u64> = img.exports.iter().map(|e| e.0).chain(img.functions.iter().copied()).filter(|a| runs(*a)).collect();
    let (mut done, mut covered, mut o) = (HashSet::new(), HashSet::new(), Output { complete: true, ..Default::default() });
    let start = Instant::now();
    while let Some(at) = queue.pop_front().or_else(|| later.pop_front()) {
        if !done.insert(at) || (covered.contains(&at) && !c.starts.contains(&at)) { continue }
        if o.functions >= MAX_FUNCTIONS || o.pseudo.len() + o.asm.len() / 2 >= MAX_LINES || start.elapsed() > TIME { o.complete = false; break }
        let body = c.collect(at);
        if body.is_empty() { continue }
        for i in body.values() {
            covered.insert(i.ip());
            if i.flow_control() == Flow::Call && runs(i.near_branch_target()) {
                let t = i.near_branch_target();
                c.starts.insert(t);
                if !done.contains(&t) { queue.push_back(t) }
            }
        }
        o.functions += 1;
        c.asm(at, &body, &mut o.asm);
        c.pseudo(at, &body, &mut o.pseudo);
    }
    o
}

fn callee_saved(r: Reg) -> bool { matches!(r.full_register(), Reg::RBX | Reg::RBP | Reg::RSI | Reg::RDI | Reg::R12 | Reg::R13 | Reg::R14 | Reg::R15) }
fn reg(r: Reg) -> String { format!("{r:?}").to_lowercase() }
fn number(v: u64, bits: u32) -> String {
    let s = if bits == 32 { v as u32 as i32 as i64 } else { v as i64 };
    if (-4096..0).contains(&s) { s.to_string() } else if v < 10 { v.to_string() } else { format!("0x{:x}", if bits == 32 { v & 0xffff_ffff } else { v }) }
}

impl<'a> Code<'a> {
    /// Follows every branch inside one function.
    fn collect(&self, start: u64) -> BTreeMap<u64, Instruction> {
        let (mut out, mut work) = (BTreeMap::new(), vec![start]);
        while let Some(at) = work.pop() {
            let Some((code, true)) = self.img.at(at) else { continue };
            for i in Decoder::with_ip(self.img.bits, &code[..code.len().min(1 << 16)], at, DecoderOptions::NONE).iter() {
                if i.is_invalid() || out.len() >= MAX_INSTRUCTIONS || out.insert(i.ip(), i).is_some() { break }
                match i.flow_control() {
                    Flow::ConditionalBranch => work.push(i.near_branch_target()),
                    Flow::UnconditionalBranch => { let t = i.near_branch_target(); if t == start || !self.starts.contains(&t) { work.push(t) } break }
                    Flow::Return | Flow::IndirectBranch | Flow::Exception => break,
                    Flow::Interrupt if i.mnemonic() == M::Int3 || i.immediate8() == 0x29 => break,
                    _ => {}
                }
            }
        }
        out
    }

    fn name(&self, at: u64) -> String {
        if let Some(n) = self.names.get(&at) { return n.clone() }
        // A one-line function that only jumps to a Windows function gets its name.
        if let Some((code, true)) = self.img.at(at) {
            let i = Decoder::with_ip(self.img.bits, &code[..code.len().min(16)], at, DecoderOptions::NONE).decode();
            if i.mnemonic() == M::Jmp && let Some(n) = self.slot(&i) { return n }
        }
        format!("sub_{at:x}")
    }

    /// The fixed address a memory operand refers to.
    fn fixed(&self, i: &Instruction) -> Option<u64> {
        let plain = i.memory_index() == Reg::None && matches!(i.memory_base(), Reg::None | Reg::RIP | Reg::EIP) && !matches!(i.segment_prefix(), Reg::FS | Reg::GS);
        (plain && (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory)).then(|| i.memory_displacement64())
    }
    fn slot(&self, i: &Instruction) -> Option<String> { self.img.imports.get(&self.fixed(i)?).cloned() }

    /// Text stored at an address, as a quoted literal.
    fn literal(&self, at: u64) -> Option<String> {
        let (d, code) = self.img.at(at)?;
        if code { return None }
        let good = |c: u8| (0x20..0x7f).contains(&c) || matches!(c, b'\n' | b'\r' | b'\t');
        let n = d.iter().take(400).take_while(|c| good(**c)).count();
        let (text, wide) = if n >= 3 && d.get(n) == Some(&0) { (d[..n].iter().map(|c| *c as char).collect::<String>(), "") } else {
            let n = d.as_chunks::<2>().0.iter().take(400).take_while(|c| good(c[0]) && c[1] == 0).count();
            if n < 3 || d.get(n * 2..n * 2 + 2) != Some(&[0, 0]) { return None }
            (d[..n * 2].iter().step_by(2).map(|c| *c as char).collect(), "L")
        };
        let short: String = text.chars().take(160).collect();
        let more = if text.len() > 160 { "..." } else { "" };
        Some(format!("{wide}\"{}{more}\"", short.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t")))
    }
    fn pointer(&self, at: u64) -> Option<String> {
        self.img.at(at)?;
        if self.starts.contains(&at) { return Some(self.name(at)) }
        Some(self.literal(at).or_else(|| self.img.imports.get(&at).map(|n| format!("&{n}"))).unwrap_or_else(|| format!("&data_{at:x}")))
    }

    /// A memory operand: its address, or the value stored there.
    fn memory(&self, i: &Instruction, address: bool) -> String {
        let seg = i.segment_prefix();
        let off = if self.img.bits == 32 { i.memory_displacement32() as u64 } else { i.memory_displacement64() };
        if let Some(at) = self.fixed(i) {
            if address { return self.pointer(at).unwrap_or_else(|| number(at, self.img.bits)) }
            return self.img.imports.get(&at).cloned().unwrap_or_else(|| format!("data_{at:x}"));
        }
        let (base, index) = (i.memory_base(), i.memory_index());
        let signed = if self.img.bits == 32 { off as u32 as i32 as i64 } else { off as i64 };
        let stack = match base {
            Reg::RSP | Reg::ESP => Some(format!("stack_{signed:x}")),
            Reg::EBP if signed < 0 => Some(format!("local_{:x}", -signed)),
            Reg::EBP if signed >= 8 => Some(format!("arg_{}", (signed - 8) / 4 + 1)),
            _ => None,
        };
        if let Some(n) = stack.filter(|_| index == Reg::None && signed.abs() < 1 << 20) { return if address { format!("&{n}") } else { n } }
        let mut p = vec![];
        if base != Reg::None { p.push(reg(base)) }
        if index != Reg::None { p.push(if i.memory_index_scale() > 1 { format!("{}*{}", reg(index), i.memory_index_scale()) } else { reg(index) }) }
        let mut t = p.join(" + ");
        if signed != 0 || t.is_empty() {
            let table = self.pointer(off).filter(|_| self.img.bits == 32 && off > self.img.base);
            t = if let Some(n) = table { format!("{t} + {n}") } else if t.is_empty() { number(off, self.img.bits) } else if signed < 0 { format!("{t} - {}", number(signed.unsigned_abs(), 64)) } else { format!("{t} + {}", number(off, 64)) };
        }
        if matches!(seg, Reg::FS | Reg::GS) { return format!("{}[{t}]", reg(seg)) }
        if address { return t }
        let ty = match i.memory_size().size() { 1 => "u8", 2 => "u16", 4 => "u32", 8 => "u64", 16 => "u128", _ => "" };
        if ty.is_empty() { format!("*({t})") } else { format!("*({ty}*)({t})") }
    }

    fn operand(&self, i: &Instruction, n: u32) -> String {
        if n >= i.op_count() { return String::new() }
        match i.op_kind(n) {
            OpKind::Register => reg(i.op_register(n)),
            OpKind::Memory => self.memory(i, false),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => self.name(i.near_branch_target()),
            _ => match i.try_immediate(n) {
                Ok(v) => {
                    let v = if self.img.bits == 32 { v & 0xffff_ffff } else { v };
                    // On x86 a plain number is often an address.
                    if v > self.img.base && matches!(i.op_kind(n), OpKind::Immediate32 | OpKind::Immediate64) && let Some(p) = self.pointer(v) { return p }
                    number(v, self.img.bits)
                }
                Err(_) => "?".into(),
            },
        }
    }

    fn asm(&mut self, start: u64, body: &BTreeMap<u64, Instruction>, out: &mut Vec<String>) {
        out.push(format!("; ===== {} =====", self.name(start)));
        let mut last = 0;
        for i in body.values() {
            if last != 0 && i.ip() != last { out.push("; ...".into()) }
            last = i.next_ip();
            let mut t = String::new();
            self.fmt.format(i, &mut t);
            let note = self.slot(i).or_else(|| match i.flow_control() {
                Flow::Call => Some(self.name(i.near_branch_target())),
                _ => self.fixed(i).and_then(|a| self.literal(a)).or_else(|| {
                    let v = i.try_immediate(i.op_count().checked_sub(1)?).ok()?;
                    (self.img.bits == 32 && v > self.img.base).then(|| self.literal(v)).flatten()
                }),
            });
            out.push(match note { Some(n) => format!("{:012X}  {t:<44} ; {n}", i.ip()), None => format!("{:012X}  {t}", i.ip()) });
        }
        out.push(String::new());
    }

    fn pseudo(&mut self, start: u64, body: &BTreeMap<u64, Instruction>, out: &mut Vec<String>) {
        let lines = self.lift(start, body);
        out.push(format!("// Address 0x{start:x}{}", if body.len() >= MAX_INSTRUCTIONS { ", too long to show completely" } else { "" }));
        out.push(format!("{} {}() {{", if self.img.bits == 64 { "i64" } else { "i32" }, self.name(start)));
        out.extend(structure(&lines, &|t| body.contains_key(&t), 1));
        out.push("}".into());
        out.push(String::new());
    }

    /// One readable statement per instruction, with call arguments folded in.
    fn lift(&self, start: u64, body: &BTreeMap<u64, Instruction>) -> Vec<Line> {
        let wide = self.img.bits == 64;
        let targets: HashSet<u64> = body.values().filter(|i| matches!(i.flow_control(), Flow::ConditionalBranch | Flow::UnconditionalBranch)).map(|i| i.near_branch_target()).collect();
        let popped: HashSet<Reg> = body.values().filter(|i| i.mnemonic() == M::Pop).map(|i| i.op0_register().full_register()).collect();
        let mut info = InstructionInfoFactory::new();
        let mut lines: Vec<Line> = vec![];
        let mut args: Vec<Pending> = vec![];
        let mut saved = HashSet::new();
        // The last comparison: left, right, is a real comparison, registers it depends on.
        let mut flags: Option<(String, String, bool, Vec<Reg>)> = None;
        const ORDER: [Reg; 4] = [Reg::RCX, Reg::RDX, Reg::R8, Reg::R9];

        for i in body.values() {
            if targets.contains(&i.ip()) { args.clear(); flags = None }
            let used: Vec<(Reg, OpAccess)> = info.info(i).used_registers().iter().map(|u| (u.register().full_register(), u.access())).collect();
            let writes_memory = info.info(i).used_memory().iter().any(|m| matches!(m.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite)) && !matches!(i.mnemonic(), M::Push | M::Call);
            let written = |r: Reg| used.iter().any(|u| u.0 == r && !matches!(u.1, OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess | OpAccess::None));
            let sources: Vec<Reg> = used.iter().filter(|u| !matches!(u.1, OpAccess::Write | OpAccess::CondWrite)).map(|u| u.0).collect();
            for p in &mut args {
                let read = !wide || sources.contains(&p.reg);
                if (wide && (read || written(p.reg))) || p.sources.iter().any(|s| written(*s)) || (p.reads_memory && writes_memory) { p.movable = false }
            }
            let is_call = matches!(i.flow_control(), Flow::Call | Flow::IndirectCall);
            let (a, b) = (if is_call { String::new() } else { self.operand(i, 0) }, self.operand(i, 1));
            let mut kind = Kind::Plain;
            let (m, to_reg) = (i.mnemonic(), i.op0_kind() == OpKind::Register);
            let stack_only = to_reg && matches!(i.op0_register().full_register(), Reg::RSP);
            let mut expr = None;
            let test = |cc: CC, f: &Option<(String, String, bool, Vec<Reg>)>| condition(cc, f.as_ref().map(|f| (f.0.as_str(), f.1.as_str(), f.2)));
            let text = match m {
                M::Nop | M::Int3 | M::Endbr64 | M::Endbr32 | M::Leave | M::Pause => continue,
                _ if stack_only => continue,
                M::Movsb | M::Movsw | M::Movsd | M::Movsq if i.has_rep_prefix() => format!("memcpy({0}di, {0}si, {0}cx);", if wide { "r" } else { "e" }),
                M::Stosb | M::Stosw | M::Stosd | M::Stosq if i.has_rep_prefix() => format!("memset({0}di, {0}ax, {0}cx);", if wide { "r" } else { "e" }),
                M::Mov if to_reg && i.op1_kind() == OpKind::Register && i.op1_register().full_register() == Reg::RSP => { if i.op0_register() == Reg::EBP { continue } format!("{a} = stack;") }
                M::Mov | M::Movzx | M::Movsx | M::Movsxd | M::Movaps | M::Movups | M::Movdqa | M::Movdqu | M::Movss | M::Movsd | M::Movd | M::Movq | M::Movapd | M::Movupd => {
                    if a == b { continue }
                    expr = to_reg.then(|| b.clone());
                    format!("{a} = {b};")
                }
                M::Lea => { let v = self.memory(i, true); expr = Some(v.clone()); format!("{a} = {v};") }
                M::Xor | M::Sub | M::Xorps | M::Pxor | M::Xorpd if a == b => { expr = Some("0".into()); format!("{a} = 0;") }
                M::Add => format!("{a} += {b};"), M::Sub => format!("{a} -= {b};"), M::Xor => format!("{a} ^= {b};"), M::And => format!("{a} &= {b};"), M::Or => format!("{a} |= {b};"),
                M::Shl => format!("{a} <<= {b};"), M::Shr | M::Sar => format!("{a} >>= {b};"), M::Inc => format!("{a}++;"), M::Dec => format!("{a}--;"), M::Neg => format!("{a} = -{a};"), M::Not => format!("{a} = ~{a};"),
                M::Imul if i.op_count() == 2 => format!("{a} *= {b};"),
                M::Imul if i.op_count() == 3 => format!("{a} = {b} * {};", self.operand(i, 2)),
                M::Xchg => format!("swap({a}, {b});"),
                M::Cdq | M::Cqo | M::Cdqe | M::Cwde => continue,
                M::Cmp | M::Test => { flags = Some(if m == M::Cmp { (a, b, true, sources) } else if a == b { (a, "0".into(), true, sources) } else { (format!("({a} & {b})"), "0".into(), true, sources) }); continue }
                M::Push => {
                    let r = i.op0_register().full_register();
                    if wide || (i.op0_kind() == OpKind::Register && callee_saved(r) && popped.contains(&r) && saved.insert(r)) { continue }
                    lines.push(Line { ip: i.ip(), text: format!("push({a});"), kind, gone: false });
                    args.push(Pending { line: lines.len() - 1, reg: Reg::None, expr: a, reads_memory: i.op0_kind() == OpKind::Memory, sources: sources.into_iter().filter(|r| *r != Reg::RSP).collect(), movable: true });
                    continue;
                }
                M::Pop => match args.pop().filter(|p| !wide && p.movable) {
                    Some(p) => { lines[p.line].gone = true; format!("{a} = {};", p.expr) }
                    None if callee_saved(i.op0_register()) || i.op0_register() == Reg::ECX => continue,
                    None => format!("{a} = pop();"),
                },
                _ if is_call => {
                    let target = if i.flow_control() == Flow::Call { self.name(i.near_branch_target()) } else {
                        self.slot(i).unwrap_or_else(|| { let t = self.operand(i, 0); if t.starts_with('*') { format!("({t})") } else { t } })
                    };
                    let mut list = vec![];
                    if wide {
                        let last = ORDER.iter().rposition(|r| args.iter().any(|p| p.reg == *r));
                        for r in ORDER.iter().take(last.map_or(0, |l| l + 1)) {
                            list.push(match args.iter().rev().find(|p| p.reg == *r) { Some(p) if p.movable => { lines[p.line].gone = true; p.expr.clone() } _ => reg(*r) });
                        }
                    } else {
                        for p in args.iter().rev() { list.push(p.expr.clone()); lines[p.line].gone = true }
                    }
                    args.clear();
                    flags = None;
                    format!("{} = {target}({});", if wide { "rax" } else { "eax" }, list.join(", "))
                }
                _ => match i.flow_control() {
                    Flow::ConditionalBranch => {
                        // Moving a value past a branch would change what the other path sees.
                        args.iter_mut().for_each(|p| p.movable = false);
                        let (yes, no) = test(i.condition_code(), &flags);
                        kind = Kind::If(yes, no, i.near_branch_target());
                        String::new()
                    }
                    Flow::UnconditionalBranch => {
                        let t = i.near_branch_target();
                        if body.contains_key(&t) && (t == start || !self.starts.contains(&t)) { kind = Kind::Jump(t); String::new() } else { format!("return {}();", self.name(t)) }
                    }
                    Flow::IndirectBranch => match self.slot(i) { Some(n) => format!("return {n}();"), None => format!("goto {a}; // jump table or indirect call") },
                    Flow::Return => format!("return {};", if wide { "rax" } else { "eax" }),
                    _ if i.condition_code() != CC::None && i.op_count() > 0 => {
                        let (yes, _) = test(i.condition_code(), &flags);
                        if i.op_count() == 1 { format!("{a} = {yes};") } else { format!("if ({yes}) {a} = {b};") }
                    }
                    _ => { let mut t = String::new(); IntelFormatter::new().format(i, &mut t); format!("asm(\"{t}\");") }
                },
            };
            if i.rflags_modified() != 0 && !is_call {
                flags = (matches!(m, M::Add | M::Sub | M::And | M::Or | M::Xor | M::Inc | M::Dec | M::Shl | M::Shr | M::Sar) && i.op_count() > 0).then(|| (self.operand(i, 0), "0".into(), false, sources.clone()));
            } else if let Some(f) = &flags && f.3.iter().any(|r| written(*r)) { flags = None }
            lines.push(Line { ip: i.ip(), text, kind, gone: false });
            if wide && let Some(e) = expr && let r = i.op0_register().full_register() && ORDER.contains(&r) {
                args.retain(|p| p.reg != r);
                args.push(Pending { line: lines.len() - 1, reg: r, expr: e, movable: !sources.contains(&r), sources, reads_memory: m != M::Lea && i.op1_kind() == OpKind::Memory });
            }
        }
        lines.retain(|l| !l.gone);
        lines
    }
}

/// The condition and its opposite. `exact` is false when only the sign and zero of a result are known.
fn condition(cc: CC, f: Option<(&str, &str, bool)>) -> (String, String) {
    let ops = match cc {
        CC::e => ("==", "!=", ""), CC::ne => ("!=", "==", ""),
        CC::a => (">", "<=", "(unsigned)"), CC::be => ("<=", ">", "(unsigned)"), CC::ae => (">=", "<", "(unsigned)"), CC::b => ("<", ">=", "(unsigned)"),
        CC::g => (">", "<=", ""), CC::le => ("<=", ">", ""), CC::ge => (">=", "<", ""), CC::l => ("<", ">=", ""),
        CC::s => ("<", ">=", ""), CC::ns => (">=", "<", ""),
        _ => return (format!("flag_{cc:?}"), format!("!flag_{cc:?}")),
    };
    let sign = matches!(cc, CC::s | CC::ns);
    match f {
        Some((a, b, true)) if sign && b != "0" => (format!("{a} - {b} {} 0", ops.0), format!("{a} - {b} {} 0", ops.1)),
        Some((a, b, exact)) if exact || sign || matches!(cc, CC::e | CC::ne) => (format!("{}{a} {} {b}", ops.2, ops.0), format!("{}{a} {} {b}", ops.2, ops.1)),
        _ => (format!("flag_{cc:?}"), format!("!flag_{cc:?}")),
    }
}

/// The finished text of one function. `valid` tells which addresses belong to it.
pub fn structure(lines: &[Line], valid: &dyn Fn(u64) -> bool, depth: usize) -> Vec<String> {
    let index = |t: u64| valid(t).then(|| lines.partition_point(|l| l.ip < t));
    let mut loops: HashMap<usize, Vec<usize>> = HashMap::new();
    for (k, l) in lines.iter().enumerate() {
        if let Kind::If(_, _, t) | Kind::Jump(t) = l.kind && t <= l.ip && let Some(mut h) = index(t).filter(|h| *h <= k) {
            // A loop that lies completely inside guarded code starts after the "try".
            while h < k && let Kind::Try(end, _) = &lines[h].kind && *end > l.ip { h += 1 }
            loops.entry(h).or_default().push(k)
        }
    }
    let mut w = Writer { lines, index: &index, loops, used: BTreeSet::new(), labelled: HashSet::new(), out: vec![] };
    w.block(0, lines.len(), depth, None, lines.len());
    let used = std::mem::take(&mut w.used);
    w.out.into_iter().filter(|(label, _)| label.is_none_or(|l| used.contains(&l))).map(|(_, t)| t).collect()
}

/// Turns jumps into if, else and loops where they nest cleanly. Everything else stays a goto.
struct Writer<'l> {
    lines: &'l [Line],
    index: &'l dyn Fn(u64) -> Option<usize>,
    loops: HashMap<usize, Vec<usize>>,
    used: BTreeSet<u64>,
    labelled: HashSet<u64>,
    out: Vec<(Option<u64>, String)>,
}

impl Writer<'_> {
    fn put(&mut self, depth: usize, t: &str) { self.out.push((None, format!("{}{t}", "    ".repeat(depth)))) }
    fn goto(&mut self, t: u64) -> String {
        match (self.index)(t) {
            Some(k) if k < self.lines.len() => { let ip = self.lines[k].ip; self.used.insert(ip); format!("goto loc_{ip:x};") }
            Some(_) => "return;".into(),
            None => format!("goto 0x{t:x};"),
        }
    }
    /// Writes lines `p..hi`. `exit` is the line after the loop around them, `next` the line that follows `hi`.
    fn block(&mut self, mut p: usize, hi: usize, depth: usize, exit: Option<usize>, next: usize) {
        let deep = depth > 24;
        while p < hi {
            let l = &self.lines[p];
            if self.labelled.insert(l.ip) { self.out.push((Some(l.ip), format!("loc_{:x}:", l.ip))) }
            if let Some(end) = self.loops.get(&p).and_then(|v| v.iter().copied().filter(|e| *e < hi && !deep).max()) {
                // A test at the top that leaves the loop is its condition.
                if let (Kind::Jump(_), Kind::If(_, no, t)) = (&self.lines[end].kind, &l.kind) && end > p && (self.index)(*t) == Some(end + 1) {
                    self.put(depth, &format!("while ({no}) {{"));
                    self.block(p + 1, end, depth + 1, Some(end + 1), end);
                    self.put(depth, "}");
                    p = end + 1;
                    continue;
                }
                let until = match &self.lines[end].kind { Kind::If(yes, ..) => Some(yes.clone()), _ => None };
                self.put(depth, if until.is_some() { "do {" } else { "while (true) {" });
                // The loop's own label is already written, so its first line must not start the same loop again.
                self.block(p, end, depth + 1, Some(end + 1), end);
                let close = until.map_or("}".into(), |c| format!("}} while ({c});"));
                self.put(depth, &close);
                p = end + 1;
                continue;
            }
            match &l.kind {
                Kind::Plain | Kind::End => self.put(depth, &l.text),
                Kind::Switch(cases) => {
                    self.put(depth, &l.text);
                    let mut k = 0;
                    while k < cases.len() {
                        let mut names = vec![];
                        let to = cases[k].1;
                        while k < cases.len() && cases[k].1 == to { names.push(cases[k].0.as_str()); k += 1 }
                        let g = if exit.is_some() && (self.index)(to) == exit { "break;".into() } else { self.goto(to) };
                        self.put(depth + 1, &format!("{} {g}", names.join(" ")));
                    }
                    self.put(depth, "}");
                }
                Kind::Try(end, handlers) => {
                    let place = |t: u64| self.lines.partition_point(|l| l.ip < t);
                    let e = place(*end);
                    let hs: Vec<(usize, usize)> = handlers.iter().map(|h| (place(h.1), place(h.2))).collect();
                    let last = hs.last().map_or(e, |h| h.1);
                    let tidy = !deep && e > p && last <= hi && hs.first().is_some_and(|h| h.0 >= e && h.0 <= e + 1) && hs.iter().all(|h| h.1 >= h.0) && hs.windows(2).all(|w| w[0].1 == w[1].0);
                    // One line may sit between the two: the jump over the handler.
                    if tidy && (hs[0].0 == e || matches!(self.lines[e].kind, Kind::Jump(_))) {
                        self.put(depth, "try {");
                        let first = hs[0].0;
                        self.block(p + 1, first, depth + 1, exit, last);
                        for (h, (a, b)) in handlers.iter().zip(&hs) {
                            self.put(depth, &format!("}} {} {{", h.0));
                            self.block(*a, *b, depth + 1, exit, last);
                        }
                        self.put(depth, "}");
                        p = last;
                        continue;
                    }
                    for h in handlers {
                        let g = self.goto(h.1);
                        self.put(depth, &format!("// try until {end:x}, then {}: {g}", h.0));
                    }
                }
                Kind::If(yes, no, t) => match (self.index)(*t) {
                    Some(k) if k == p + 1 => {}
                    Some(k) if k > p && k <= hi && !deep => {
                        let other = match self.lines[k - 1].kind { Kind::Jump(e) => (self.index)(e).filter(|e| *e > k && *e <= hi && k - 1 > p), _ => None };
                        self.put(depth, &format!("if ({no}) {{"));
                        if let Some(e) = other {
                            self.block(p + 1, k - 1, depth + 1, exit, e);
                            self.put(depth, "} else {");
                            self.block(k, e, depth + 1, exit, e);
                            self.put(depth, "}");
                            p = e;
                        } else {
                            self.block(p + 1, k, depth + 1, exit, k);
                            self.put(depth, "}");
                            p = k;
                        }
                        continue;
                    }
                    Some(k) if Some(k) == exit => self.put(depth, &format!("if ({yes}) break;")),
                    _ => { let g = self.goto(*t); self.put(depth, &format!("if ({yes}) {g}")) }
                },
                // Compilers often put the condition of a loop at its end and jump there first.
                Kind::Jump(t) if !deep && (self.index)(*t).is_some_and(|k| k > p + 1 && k < hi && matches!(self.lines[k].kind, Kind::If(..)) && self.loops.get(&(p + 1)).is_some_and(|v| v.iter().filter(|e| **e < hi).max() == Some(&k))) => {
                    let k = (self.index)(*t).unwrap();
                    let Kind::If(yes, ..) = &self.lines[k].kind else { unreachable!() };
                    self.put(depth, &format!("while ({yes}) {{"));
                    self.loops.remove(&(p + 1));
                    self.block(p + 1, k, depth + 1, Some(k + 1), k);
                    let ip = self.lines[k].ip;
                    if self.labelled.insert(ip) { self.out.push((Some(ip), format!("loc_{ip:x}: // next round"))) }
                    self.put(depth, "}");
                    p = k + 1;
                    continue;
                }
                Kind::Jump(t) => match (self.index)(*t) {
                    Some(k) if k == p + 1 || (p + 1 == hi && k == next) => {}
                    Some(k) if Some(k) == exit => self.put(depth, "break;"),
                    _ => { let g = self.goto(*t); self.put(depth, &g) }
                },
            }
            p += 1;
        }
    }
}

/// What the Windows functions a program uses allow it to do. Normal programs use many of these too.
pub fn abilities(imports: &[String]) -> Vec<(String, String, String)> {
    const LIST: &[(&str, &str, &[&str])] = &[
        ("Changes other running programs", "It can open other programs and write into their memory. Used by debuggers, overlays and cheats, and by malware that hides in other programs.", &["WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "NtWriteVirtualMemory"]),
        ("Watches the keyboard or mouse", "It can see input even when its window is not in front. Used for hotkeys, and by keyloggers.", &["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "RegisterRawInputDevices"]),
        ("Uses the internet", "It can send or receive data.", &["InternetOpen", "InternetOpenUrl", "InternetReadFile", "HttpSendRequest", "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "URLDownloadToFile", "WSAStartup", "connect", "send", "recv", "socket"]),
        ("Starts other programs", "It can run other programs or commands.", &["CreateProcess", "ShellExecute", "ShellExecuteEx", "WinExec", "CreateProcessAsUser", "CreateProcessWithToken"]),
        ("Changes Windows settings", "It can write to the registry, where settings and start-up programs are stored.", &["RegSetValueEx", "RegSetKeyValue", "RegCreateKeyEx", "RegDeleteKey", "RegDeleteValue"]),
        ("Installs or controls Windows services", "Services run in the background, often with high rights.", &["CreateService", "ChangeServiceConfig", "StartService", "ControlService"]),
        ("Asks for more rights", "It can switch on special rights of its user account.", &["AdjustTokenPrivileges", "ImpersonateLoggedOnUser", "DuplicateTokenEx"]),
        ("Encrypts or decrypts data", "Used for passwords and secure connections, and by ransomware.", &["CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt", "CryptUnprotectData", "CryptProtectData"]),
        ("Can take pictures of the screen", "It can copy what is drawn on the screen or in a window.", &["BitBlt", "StretchBlt", "PrintWindow", "GetDIBits"]),
        ("Reads or changes the clipboard", "It can see copied text or replace it.", &["GetClipboardData", "SetClipboardData", "AddClipboardFormatListener"]),
        ("Deletes or renames files", "Common in almost every program.", &["DeleteFile", "MoveFileEx", "SHFileOperation", "RemoveDirectory"]),
        ("Checks if it is being studied", "It looks for a debugger. Used by copy protection, and by malware that hides. Many compilers add this check too.", &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"]),
        ("Loads extra code while running", "It looks up more functions later, so this list may be incomplete.", &["LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll"]),
    ];
    LIST.iter().filter_map(|(name, text, api)| {
        let hit: BTreeSet<&str> = imports.iter().map(|i| i.strip_suffix(['A', 'W']).filter(|s| api.contains(s)).unwrap_or(i)).filter(|i| api.contains(i)).collect();
        (!hit.is_empty()).then(|| (name.to_string(), text.to_string(), hit.into_iter().collect::<Vec<_>>().join(", ")))
    }).collect()
}

/// The lines of a script or other text file. None for binary data.
pub fn text_lines(d: &[u8]) -> Option<Vec<String>> {
    if d.is_empty() || d.len() > 32 << 20 { return None }
    let t = if d.starts_with(&[0xff, 0xfe]) {
        String::from_utf16_lossy(&d[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(d.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(d)).into_owned()
    };
    let bad = t.chars().take(8192).filter(|c| *c == '\u{fffd}' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))).count();
    if bad * 50 > t.chars().take(8192).count() { return None }
    Some(t.lines().take(50_000).map(|l| l.chars().take(1000).collect::<String>().replace('\t', "    ")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use borealis_pe::Mapped;

    fn run(bits: u32, code: &[u8], data: &[u8], imports: &[(u64, &str)]) -> Output {
        let img = Image {
            bits, base: 0x400000, entry: 0x401000, exports: vec![], functions: vec![], imports: imports.iter().map(|(a, n)| (*a, n.to_string())).collect(),
            sections: vec![Mapped { address: 0x401000, data: code, executable: true }, Mapped { address: 0x402000, data, executable: false }],
        };
        decompile(&img)
    }

    #[test]
    fn call_with_text_argument() {
        // lea rcx,[rip+0xff9]=0x402000; xor edx,edx; call [rip+0xff1]=0x402000+..; ret
        let code = [0x48, 0x8d, 0x0d, 0xf9, 0x0f, 0, 0, 0x31, 0xd2, 0xff, 0x15, 0xf1, 0x10, 0, 0, 0xc3];
        let o = run(64, &code, b"hello.txt\0", &[(0x402100, "DeleteFileA")]);
        assert!(o.pseudo.iter().any(|l| l.trim() == "rax = DeleteFileA(\"hello.txt\", 0);"), "{:#?}", o.pseudo);
        assert!(o.asm.iter().any(|l| l.contains("; DeleteFileA")));
    }

    #[test]
    fn x86_pushes_become_arguments() {
        // push 5; push 0x402000; call 0x40100d; ret; .. sub: ret
        let code = [0x6a, 5, 0x68, 0, 0x20, 0x40, 0, 0xe8, 1, 0, 0, 0, 0xc3, 0xc3];
        let o = run(32, &code, b"hey there\0", &[]);
        assert!(o.pseudo.iter().any(|l| l.trim() == "eax = sub_40100d(\"hey there\", 5);"), "{:#?}", o.pseudo);
        assert_eq!(o.functions, 2);
    }

    #[test]
    fn ifs_and_loops() {
        // test ecx,ecx; je +2; inc eax(2 bytes); L: dec edx; jne L; ret
        let o = run(64, &[0x85, 0xc9, 0x74, 2, 0xff, 0xc0, 0xff, 0xca, 0x75, 0xfc, 0xc3], b"", &[]);
        let t: Vec<&str> = o.pseudo.iter().map(|l| l.trim()).collect();
        for w in ["if (ecx != 0) {", "eax++;", "do {", "edx--;", "} while (edx != 0);", "return rax;"] { assert!(t.contains(&w), "{w}: {t:#?}") }
        assert!(!t.iter().any(|l| l.contains("goto")), "{t:#?}");
    }

    #[test]
    fn arguments_are_not_moved_past_changes() {
        // mov rcx,rax; mov rax,rbx; call sub; ret; sub: ret
        let o = run(64, &[0x48, 0x89, 0xc1, 0x48, 0x89, 0xd8, 0xe8, 1, 0, 0, 0, 0xc3, 0xc3], b"", &[]);
        let t = o.pseudo.join("\n");
        assert!(t.contains("rcx = rax;") && t.contains("(rcx);"), "{t}");
    }

    #[test]
    fn reads_real_programs_and_survives_noise() {
        for f in ["notepad.exe", "where.exe", "kernel32.dll"] {
            let p = std::path::PathBuf::from(std::env::var_os("WINDIR").unwrap()).join("System32").join(f);
            let Ok(d) = std::fs::read(p) else { continue };
            let o = decompile(&borealis_pe::image(&d).unwrap());
            println!("{f}: {} functions, {} lines, complete {}", o.functions, o.pseudo.len(), o.complete);
            assert!(o.functions > 20);
            if let Some(k) = o.pseudo.iter().position(|l| l.contains('"')) { println!("{}", o.pseudo[k.saturating_sub(12)..(k + 14).min(o.pseudo.len())].join("\n")) }
        }
        let mut x = 0x9e3779b97f4a7c15u64;
        let noise: Vec<u8> = (0..60_000).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 }).collect();
        for bits in [32, 64] { run(bits, &noise, &noise, &[]); }
    }

    #[test]
    fn scripts_are_text_and_programs_are_not() {
        assert_eq!(text_lines(b"@echo off\r\ndel x").unwrap(), ["@echo off", "del x"]);
        assert!(text_lines(&std::fs::read(std::env::current_exe().unwrap()).unwrap()[..5000]).is_none());
        assert_eq!(abilities(&["DeleteFileW".into(), "send".into()]).len(), 2);
    }
}
