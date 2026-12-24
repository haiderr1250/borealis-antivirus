//! Scanner. Files are read, never run.
use super::*;

fn kind_text(k: &EvidenceKind) -> (&'static str, C) {
    match k {
        EvidenceKind::Confirmed => ("Matches a known threat", RED),
        EvidenceKind::Heuristic => ("A clue, not proof", AMBER),
        EvidenceKind::Limitation => ("Could not be checked", BLUE),
    }
}
/// Known threats, suspicious, nothing found, not fully checked.
fn counts(r: &FileReport) -> [usize; 4] {
    let mut n = [0; 4];
    for m in &r.members { n[match m.status { Status::ConfirmedMatch => 0, Status::Suspicious => 1, Status::NotFullyInspected => 3, _ => 2 }] += 1 }
    n
}
/// The filter a file belongs to.
fn group(m: &FileReport) -> usize { if m.is_threat() { 1 } else if m.status == Status::NotFullyInspected { 3 } else { 2 } }
fn verdict_color(r: &FileReport) -> C { match r.status { Status::ConfirmedMatch => RED, Status::Suspicious => AMBER, Status::NotFullyInspected => BLUE, _ => GREEN } }
fn short(r: &FileReport) -> &'static str {
    match r.status { Status::ConfirmedMatch => "Threat", Status::Suspicious => "Suspicious", Status::NotFullyInspected => "Not fully checked", Status::TrustedByUser => "Trusted by you", Status::NoIndicators => "No threats found" }
}
fn reason(r: &FileReport) -> String {
    if r.status == Status::TrustedByUser { return "You marked this file as trusted".into() }
    if r.evidence.is_empty() { return "No rule or check raised anything".into() }
    let mut v: Vec<&Evidence> = r.evidence.iter().collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.weight));
    v.iter().map(|e| format!("{}: {}", e.name, e.detail)).collect::<Vec<_>>().join("  |  ")
}
/// One plain sentence about the whole file.
fn summary(r: &FileReport) -> String {
    if r.members.is_empty() {
        let worst = r.evidence.iter().max_by_key(|e| e.weight).map_or(String::new(), |e| format!(" {}: {}.", e.name, e.detail.trim_end_matches('.')));
        return match r.status {
            Status::ConfirmedMatch => format!("This file is a known threat. Do not open it.{worst}"),
            Status::Suspicious => format!("This file looks suspicious. That is not proof.{worst}"),
            Status::NotFullyInspected => format!("Borealis could not check all of this file.{worst}"),
            Status::TrustedByUser => "You marked this file as trusted.".into(),
            Status::NoIndicators => "No threats found. That is not proof that the file is safe.".into(),
        };
    }
    let (n, all) = (counts(r), r.members.len());
    let words = [if n[0] == 1 { "threat" } else { "threats" }, "suspicious", "with no threats found", "not fully checked"];
    let parts: Vec<String> = n.iter().zip(words).filter(|p| *p.0 > 0).map(|p| format!("{} {}", p.0, p.1)).collect();
    format!("{all} file{} inside: {}.", if all == 1 { "" } else { "s" }, parts.join(", "))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tab { Files, Threats, Text, Decompiled, Assembly, Details, Structure, Imports, Exports, Resources, Strings }
impl Tab {
    pub fn label(self) -> &'static str {
        match self {
            Tab::Files => "Files inside", Tab::Threats => "Threats", Tab::Text => "File text", Tab::Decompiled => "Decompiled code", Tab::Assembly => "Disassembly", Tab::Details => "Details",
            Tab::Structure => "Structure", Tab::Imports => "Imports", Tab::Exports => "Exports", Tab::Resources => "Resources", Tab::Strings => "Strings",
        }
    }
}

fn esc(t: &str) -> String { t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;") }

pub fn html_report(l: &Lab) -> String {
    let r = &l.report;
    let mut o = String::from("<!doctype html><meta charset=utf-8><title>Borealis report</title><style>body{font:15px Segoe UI,sans-serif;background:#080D17;color:#F0F5FF;max-width:900px;margin:40px auto;padding:0 20px}h1{color:#43EAB0}td,th{padding:6px 12px;text-align:left;vertical-align:top;border-bottom:1px solid #182535;overflow-wrap:anywhere}small{color:#8391A6}</style><h1>Borealis Anti Virus report</h1><table>");
    for (k, v) in [("File", r.path.clone()), ("Result", verdict(r).into()), ("Summary", summary(r)), ("Risk score", format!("{}/100 ({})", r.score, risk_label(r.score))), ("Type", r.file_type.clone()), ("Size", bytes(r.size)), ("SHA-256", r.sha256.clone()), ("BLAKE3", r.blake3.clone()), ("Signature", l.signature.clone())] {
        o += &format!("<tr><th>{k}<td>{}", esc(&v));
    }
    o += "</table><h2>Reasons</h2><table>";
    for e in &r.evidence { o += &format!("<tr><td>{}<br><small>{}</small><td>{}", esc(&e.name), kind_text(&e.kind).0, esc(&e.detail)) }
    if r.evidence.is_empty() { o += "<tr><td>Nothing suspicious was found." }
    o += "</table>";
    if !l.abilities.is_empty() {
        o += "<h2>What this program is able to do</h2><p>Normal programs do many of these things too.</p><table>";
        for (n, t, f) in &l.abilities { o += &format!("<tr><td>{}<td>{}<br><small>{}</small>", esc(n), esc(t), esc(f)) }
        o += "</table>";
    }
    if !r.members.is_empty() {
        o += "<h2>Files inside</h2><table><tr><th>Name<th>Result<th>Reason<th>Size<th>SHA-256";
        for m in &r.members { o += &format!("<tr><td>{}<td>{} ({}/100)<td>{}<td>{}<td>{}", esc(&m.path), short(m), m.score, esc(&reason(m)), bytes(m.size), esc(&m.sha256)) }
        o += "</table>";
    }
    o + "<p><small>A clean result means nothing known or suspicious was found. It does not prove a file is safe.</small>"
}

impl App {
    /// What to show when no file is open.
    fn need_file(&mut self, ui: &Ui, p: P, z: P) {
        let s = self.s;
        self.card(ui, p, z);
        let (x0, y0, x1, y1) = (p[0] + 24.0 * s, p[1] + 24.0 * s, p[0] + z[0] - 24.0 * s, p[1] + z[1] - 24.0 * s);
        ui.get_window_draw_list().add_rect([x0, y0], [x1, y1], a(self.ok_col(), 0.35)).rounding(16.0 * s).thickness(1.5 * s).build();
        if self.lab_busy {
            let c = [p[0] + z[0] / 2.0, p[1] + z[1] / 2.0 - 30.0 * s];
            *self.busy_anim.borrow_mut() = true;
            self.arc(ui, c, 34.0 * s, self.time * 3.0, self.time * 3.0 + 2.0, a(BLUE, 0.0), GREEN, 5.0 * s);
            self.centered(ui, c[0], c[1] + 60.0 * s, self.fonts.bold, self.text_col(), "Scanning in an isolated process...");
            return;
        }
        let (title, body) = match &self.lab_error { Some(e) => ("The file could not be scanned", e.as_str()), None => ("Drop a file here", "ZIP, RAR, 7Z, CAB, TAR, EXE, DLL, scripts and any other file.") };
        self.empty(ui, p, z, ic::SCAN, title, body);
        let w = self.button_width(ui, ic::FOLDER, "Choose a file");
        if self.button_at(ui, "lab_pick", [p[0] + (z[0] - w) / 2.0, p[1] + z[1] / 2.0 + 50.0 * s], [w, 42.0 * s], ic::FOLDER, "Choose a file", GREEN, true) { self.pick(Pick::Exe) }
    }
    /// File name plus the buttons. Returns its height.
    fn lab_bar(&mut self, ui: &Ui, p: P, w: f32) -> f32 {
        let s = self.s;
        let r = &self.lab.as_ref().unwrap().report;
        let mut list = vec![(ic::FOLDER, "Open file", GREEN, true), (ic::SAVE, "Save report", NONE, true)];
        if !self.lab_outer.is_empty() { list.insert(0, ("", "Back", NONE, true)) } else if r.is_threat() { list.push((ic::BOX, "Quarantine", RED, true)) }
        let bw: f32 = list.iter().map(|b| self.button_width(ui, b.0, b.1) + 10.0 * s).sum();
        let hit = self.buttons(ui, "labbar", [p[0] + w - bw + 10.0 * s, p[1]], &list);
        let pw = self.pill(ui, [p[0], p[1] + 9.0 * s], verdict_color(r), short(r));
        let t = self.fit(ui, self.fonts.bold, name_of(&r.path), w - bw - pw - 24.0 * s);
        self.text(ui, [p[0] + pw + 12.0 * s, p[1] + 9.0 * s], self.fonts.bold, self.text_col(), t);
        match hit.map(|i| list[i].1) {
            Some("Back") => self.back(),
            Some("Quarantine") => { let r = r.clone(); self.question(Ask::Quarantine(vec![r])) }
            Some("Open file") => self.pick(Pick::Exe),
            Some(_) => self.pick(Pick::Report),
            None => {}
        }
        52.0 * s
    }

    /// Code or text with search and line numbers.
    fn code_view(&mut self, ui: &Ui, p: P, z: P, tab: Tab) {
        let s = self.s;
        let mut q = std::mem::take(&mut self.search);
        self.field(ui, "codesearch", p, z[0].min(320.0 * s), "Search", &mut q, false);
        let l = self.lab.as_ref().unwrap();
        let browse = tab == Tab::Decompiled && !l.files.is_empty();
        let sw = if browse { self.button_width(ui, ic::SAVE, "Save all code") } else { 0.0 };
        if browse && self.button_at(ui, "savecode", [p[0] + z[0] - sw, p[1] - 2.0 * s], [sw, 34.0 * s], ic::SAVE, "Save all code", NONE, true) { self.pick(Pick::Code) }
        let native = matches!(tab, Tab::Decompiled | Tab::Assembly);
        let note = match tab {
            _ if native && !l.complete => format!("The first {} functions. The program is too big to show completely.", l.functions),
            Tab::Decompiled => format!("{} {}functions as readable code. Approximate, not the original source.", l.functions, if l.language == "native" { String::new() } else { format!("{} ", l.language) }),
            Tab::Assembly => if l.language == "native" { format!("{} functions as exact machine instructions.", l.functions) } else { format!("{} functions as exact {} instructions.", l.functions, l.language) },
            Tab::Text => "What the file says. It was not run.".into(),
            _ => "Readable text found in the file.".into(),
        };
        let lines: &Vec<String> = match tab { Tab::Decompiled => &l.pseudo, Tab::Assembly => &l.disasm, Tab::Text => &l.text, _ => &l.strings };
        if !lines.is_empty() {
            let nx = p[0] + z[0].min(320.0 * s) + 12.0 * s;
            let t = self.fit(ui, self.fonts.small, &note, p[0] + z[0] - nx - if browse { sw + 12.0 * s } else { 0.0 });
            self.text(ui, [nx, p[1] + 7.0 * s], self.fonts.small, self.dim(), t);
        }
        let find = q.trim().to_lowercase();
        let mut hits: Option<Vec<usize>> = (!find.is_empty()).then(|| lines.iter().enumerate().filter(|(_, t)| t.to_lowercase().contains(&find)).map(|(i, _)| i).collect());
        let (mut ap, mut az) = ([p[0], p[1] + 42.0 * s], [z[0], z[1] - 42.0 * s]);
        let (mut base, mut end, mut id, mut chosen) = (0, lines.len(), tab.label().to_string(), None);
        if browse && z[0] > 560.0 * s {
            // The files on the left, the code of the chosen one on the right.
            let within = |f: &CodeFile| hits.as_ref().map_or(0, |h| h.partition_point(|k| *k < f.to) - h.partition_point(|k| *k < f.from));
            let list: Vec<usize> = l.files.iter().enumerate().filter(|(_, f)| find.is_empty() || within(f) > 0 || f.name.to_lowercase().contains(&find)).map(|(i, _)| i).collect();
            let now = if list.contains(&self.lab_file) { self.lab_file } else { list.first().copied().unwrap_or(0) };
            let native = l.language == "native";
            let (lw, h) = ((z[0] * 0.28).clamp(200.0 * s, 320.0 * s), if native { 30.0 * s } else { 44.0 * s });
            self.rows(ui, "codefiles", ap, [lw, az[1]], list.len(), h, |i, q, w| {
                let f = &l.files[list[i]];
                ui.set_cursor_screen_pos(q);
                if ui.invisible_button(format!("codefile{i}"), [w - 6.0 * s, h - 3.0 * s]) { chosen = Some(list[i]) }
                if ui.is_item_hovered() { ui.tooltip_text(&f.name) }
                self.row_back(ui, q, w, h, list[i] == now);
                let count = if find.is_empty() { String::new() } else { within(f).to_string() };
                let cw = self.measure(ui, self.fonts.small, &count)[0];
                self.text(ui, [q[0] + w - cw - 14.0 * s, q[1] + 6.0 * s], self.fonts.small, self.dim(), count);
                let (dir, name) = f.name.rsplit_once('/').unwrap_or(("", &f.name));
                let t = self.fit(ui, self.fonts.body, name, w - cw - 30.0 * s);
                self.text(ui, [q[0] + 10.0 * s, q[1] + 3.0 * s], self.fonts.body, self.text_col(), t);
                if !native { let t = self.fit(ui, self.fonts.small, if dir.is_empty() { "main folder" } else { dir }, w - 24.0 * s); self.text(ui, [q[0] + 10.0 * s, q[1] + 23.0 * s], self.fonts.small, self.dim(), t); }
            });
            ap[0] += lw + 12.0 * s;
            az[0] -= lw + 12.0 * s;
            if let Some(f) = list.contains(&now).then(|| &l.files[now]) {
                (base, end) = (f.from, f.to);
                id = format!("code{now}");
                // Only the name matched: show the whole file.
                if within(f) == 0 { hits = None } else if let Some(h) = &mut hits { h.retain(|k| (f.from..f.to).contains(k)) }
            }
        }
        let n = hits.as_ref().map_or(end - base, Vec::len);
        if n == 0 {
            let t = if hits.is_some() { "No line contains that." }
                else if native && l.pe.as_ref().is_some_and(|e| e.is_dotnet) { "This is a .NET program, but its code is missing, damaged or hidden on purpose. The Strings tab still works." }
                else if native { "This file has no Intel or AMD code that Borealis can read." }
                else { "Nothing to show." };
            let t = self.fit(ui, self.fonts.body, t, az[0]);
            self.centered(ui, ap[0] + az[0] / 2.0, ap[1] + az[1] / 2.0 - 10.0 * s, self.fonts.body, self.dim(), &t);
        } else {
            let cw = self.measure(ui, self.fonts.mono, "0000000000")[0] / 10.0;
            self.rows(ui, &id, ap, az, n, 20.0 * s, |i, p, w| {
                let col = |v: f32| p[0] + v * cw;
                let k = hits.as_ref().map_or(base + i, |h| h[i]);
                self.text(ui, [col(0.0), p[1]], self.fonts.mono, a(self.dim(), 0.7), format!("{:>5}", k - base + 1));
                let max = ((w / cw) as usize).saturating_sub(8);
                let line: String = lines[k].chars().take(max).collect();
                if native { self.code_line(ui, [col(7.0), p[1]], cw, &line, tab == Tab::Assembly) } else { self.text(ui, [col(7.0), p[1]], self.fonts.mono, self.text_col(), line); }
            });
        }
        self.search = q;
        if let Some(i) = chosen { self.lab_file = i }
    }

    fn code_line(&self, ui: &Ui, p: P, cw: f32, line: &str, asm: bool) {
        let shade = |c: C| if self.prefs.light { mix(c, [0.05, 0.08, 0.13, 1.0], 0.45) } else { c };
        let c: Vec<char> = line.chars().collect();
        let (mut i, mut word) = (0, 0);
        let managed = self.lab.as_ref().is_some_and(|l| l.language != "native");
        while i < c.len() {
            let st = i;
            let col = if c[i] == '/' && c.get(i + 1) == Some(&'/') { i = c.len(); self.dim() }
            else if asm && c[i] == ';' { i = c.len(); shade(AMBER) }
            else if c[i] == '"' { i += 1; while i < c.len() && c[i] != '"' { i += if c[i] == '\\' { 2 } else { 1 } } i = (i + 1).min(c.len()); shade(AMBER) }
            else if c[i].is_alphanumeric() || c[i] == '_' {
                while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') { i += 1 }
                let t: String = c[st..i].iter().collect();
                word += 1;
                if asm && word == 1 { self.dim() }
                else if (asm && word == 2) || matches!(t.as_str(), "if" | "else" | "do" | "while" | "break" | "true" | "goto" | "return" | "asm" | "i64" | "i32") { shade(mix(PURPLE, [1.0; 4], 0.25)) }
                else if managed && !asm && KEYWORDS.contains(&t.as_str()) { shade(mix(PURPLE, [1.0; 4], 0.25)) }
                else if t.starts_with("0x") || t.chars().all(|c| c.is_ascii_digit()) { shade(BLUE) }
                else if !managed && t.len() <= 4 && t.starts_with(['r', 'e', 'a', 'b', 'c', 'd', 's', 'x']) { shade(GREEN) }
                else { self.text_col() }
            } else { while i < c.len() && !(c[i].is_alphanumeric() || matches!(c[i], '_' | '"' | '/' | ';')) { i += 1 } if i == st { i += 1 } self.dim() };
            let t: String = c[st..i].iter().collect();
            if !t.trim().is_empty() { self.text(ui, [p[0] + st as f32 * cw, p[1]], self.fonts.mono, col, t); }
        }
    }

    // --------------------------------------------------------- the page
    /// The tabs that make sense for the open file. The first one is shown when it opens.
    pub fn lab_tabs(&self) -> Vec<Tab> {
        let Some(l) = &self.lab else { return vec![] };
        let mut v = vec![];
        if !l.report.members.is_empty() || l.report.file_type.ends_with("archive") { v.push(Tab::Files) }
        v.push(Tab::Threats);
        if !l.text.is_empty() { v.push(Tab::Text) }
        if l.pe.is_none() && !l.pseudo.is_empty() { v.extend([Tab::Decompiled, Tab::Assembly]) }
        if l.pe.is_some() { v.extend([Tab::Decompiled, Tab::Assembly, Tab::Details, Tab::Structure, Tab::Imports, Tab::Exports, Tab::Resources]) }
        if !l.strings.is_empty() { v.push(Tab::Strings) }
        v
    }
    pub(super) fn exe_page(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let mut y = p[1] + self.heading(ui, p, z[0], "Scanner", "Open an archive or a program to see every file inside, what is a threat and why, and the code. Nothing is ever started.");
        let bottom = p[1] + z[1].max(560.0 * s) - 20.0 * s;
        if self.lab.is_none() || self.lab_busy {
            self.need_file(ui, [p[0], y], [z[0], bottom - y]);
            return bottom - p[1] + 12.0 * s;
        }
        y += self.lab_bar(ui, [p[0], y], z[0]);
        let r = &self.lab.as_ref().unwrap().report;
        ui.get_window_draw_list().add_circle([p[0] + 7.0 * s, y + 10.0 * s], 5.0 * s, verdict_color(r)).filled(true).build();
        let t = self.fit(ui, self.fonts.body, &summary(r), z[0] - 24.0 * s);
        self.text(ui, [p[0] + 22.0 * s, y], self.fonts.body, self.text_col(), t);
        y += 34.0 * s;
        self.card(ui, [p[0], y], [z[0], bottom - y]);
        // Tabs go on a second line when the window is narrow.
        let list = self.lab_tabs();
        let before = self.exe_tab.min(list.len() - 1);
        let (mut tab, mut from, mut ty) = (before, 0, y + 10.0 * s);
        while from < list.len() {
            let (mut to, mut w) = (from, 0.0);
            while to < list.len() {
                let more = self.measure(ui, self.fonts.body, list[to].label())[0] + 28.0 * s;
                if to > from && w + more > z[0] - 24.0 * s { break }
                w += more;
                to += 1;
            }
            let names: Vec<&str> = list[from..to].iter().map(|t| t.label()).collect();
            let old = before.checked_sub(from).filter(|i| *i < names.len()).unwrap_or(usize::MAX);
            let mut here = old;
            self.tabs(ui, &format!("labtab{from}-"), [p[0] + 12.0 * s, ty], &names, &mut here);
            if here != old { tab = from + here }
            from = to;
            ty += 36.0 * s;
        }
        if tab != before { self.search.clear() }
        self.exe_tab = tab;
        let (q, qz) = ([p[0] + 16.0 * s, ty + 8.0 * s], [z[0] - 28.0 * s, bottom - ty - 18.0 * s]);
        match list[tab] {
            Tab::Files => self.files_view(ui, q, qz),
            t @ (Tab::Text | Tab::Decompiled | Tab::Assembly | Tab::Strings) => self.code_view(ui, q, qz, t),
            t => {
                let l = self.lab.as_ref().unwrap();
                match (t, &l.pe) {
                    (Tab::Details, Some(_)) => self.exe_overview(ui, q, qz, l),
                    (Tab::Structure, Some(e)) => self.exe_sections(ui, q, qz, e),
                    (Tab::Imports, Some(e)) => self.name_list(ui, q, qz, &e.imports, "This program lists no imported functions."),
                    (Tab::Exports, Some(e)) => self.name_list(ui, q, qz, &e.exports, "This program offers no functions to others. That is normal for an EXE."),
                    (Tab::Resources, _) => { let v: Vec<String> = l.resources.iter().map(|r| format!("{:<18} {:<24} language {:<6} {}", r.kind, r.id, r.language, bytes(r.size as u64))).collect(); self.name_list(ui, q, qz, &v, "This program contains no resources.") }
                    _ => self.threats_view(ui, q, qz, l),
                }
            }
        }
        bottom - p[1] + 12.0 * s
    }

    /// Every file inside, with its result. A click opens one.
    fn files_view(&mut self, ui: &Ui, p: P, z: P) {
        let s = self.s;
        let mut y = p[1];
        let r = &self.lab.as_ref().unwrap().report;
        let locked = std::iter::once(r).chain(&r.members).any(|m| m.evidence.iter().any(|e| e.name == "Encrypted"));
        if locked {
            let mut pw = std::mem::take(&mut self.lab_password);
            let enter = self.field(ui, "labpw", [p[0], y + 3.0 * s], 260.0 * s, "Archive password", &mut pw, true);
            let w = self.button_width(ui, ic::LOCK, "Unlock");
            let go = self.button_at(ui, "labunlock", [p[0] + 272.0 * s, y], [w, 36.0 * s], ic::LOCK, "Unlock", GREEN, !pw.is_empty());
            let nx = p[0] + 288.0 * s + w;
            let t = self.fit(ui, self.fonts.small, "Locked files cannot be checked without the password. It is not saved.", p[0] + z[0] - nx);
            self.text(ui, [nx, y + 9.0 * s], self.fonts.small, self.dim(), t);
            if (enter || go) && !pw.is_empty() && let Some(mut j) = self.lab_job.clone() { j.password = Some(pw.clone()); self.open_job(j) }
            self.lab_password = pw;
            y += 48.0 * s;
        }
        let l = self.lab.as_ref().unwrap();
        let n = counts(&l.report);
        let names = [format!("All {}", l.report.members.len()), format!("Threats {}", n[0] + n[1]), format!("No threats found {}", n[2]), format!("Not fully checked {}", n[3])];
        let mut filter = self.lab_filter;
        let w = self.tabs(ui, "labfilter", [p[0], y], &names.each_ref().map(|s| s.as_str()), &mut filter);
        self.lab_filter = filter;
        let mut find = std::mem::take(&mut self.search);
        if z[0] - w > 150.0 * s { let fw = (z[0] - w - 14.0 * s).min(300.0 * s); self.field(ui, "labfind", [p[0] + z[0] - fw, y], fw, "Search files", &mut find, false); }
        y += 44.0 * s;
        let l = self.lab.as_ref().unwrap();
        let f = find.trim().to_lowercase();
        let hits: Vec<usize> = l.report.members.iter().enumerate().filter(|(_, m)| (filter == 0 || group(m) == filter) && (f.is_empty() || m.path.to_lowercase().contains(&f))).map(|(i, _)| i).collect();
        let (ap, az) = ([p[0], y], [z[0], p[1] + z[1] - y]);
        let mut open = None;
        if hits.is_empty() {
            let t = if !l.report.members.is_empty() { "No file matches." } else if locked { "The names of the files are locked too. Enter the password above." } else { "No files could be listed. The Threats tab says why." };
            self.centered(ui, ap[0] + az[0] / 2.0, ap[1] + az[1] / 2.0 - 10.0 * s, self.fonts.body, self.dim(), t);
        } else {
            let h = 56.0 * s;
            self.rows(ui, "members", ap, az, hits.len(), h, |i, q, w| {
                let m = &l.report.members[hits[i]];
                ui.set_cursor_screen_pos(q);
                if ui.invisible_button(format!("member{i}"), [w - 6.0 * s, h - 3.0 * s]) { open = Some(hits[i]) }
                self.row_back(ui, q, w, h, false);
                let c = verdict_color(m);
                let side = format!("{}   {}", m.file_type, bytes(m.size));
                let sw = self.measure(ui, self.fonts.small, &side)[0];
                self.text(ui, [q[0] + w - sw - 18.0 * s, q[1] + 8.0 * s], self.fonts.small, self.dim(), side);
                let pw = self.pill(ui, [q[0] + 12.0 * s, q[1] + 5.0 * s], c, short(m));
                let name = self.fit(ui, self.fonts.bold, &m.path, w - pw - sw - 54.0 * s);
                self.text(ui, [q[0] + pw + 22.0 * s, q[1] + 5.0 * s], self.fonts.bold, self.text_col(), name);
                let why = self.fit(ui, self.fonts.small, &reason(m), w - 30.0 * s);
                self.text(ui, [q[0] + 14.0 * s, q[1] + 31.0 * s], self.fonts.small, self.dim(), why);
            });
        }
        self.search = find;
        if let Some(i) = open { self.open_inside(i) }
    }

    /// What was found and why, then what the program is able to do.
    fn threats_view(&self, ui: &Ui, p: P, z: P, l: &Lab) {
        let s = self.s;
        let mut v: Vec<(C, &str, &str, String)> = l.report.evidence.iter().map(|e| { let (t, c) = kind_text(&e.kind); (c, t, e.name.as_str(), e.detail.clone()) }).collect();
        if l.report.evidence.iter().all(|e| e.kind == EvidenceKind::Limitation) { v.insert(0, (GREEN, "Result", "No threats found", "No rule or check raised anything. That is not proof that the file is safe.".into())) }
        v.extend(l.abilities.iter().map(|(n, t, f)| (BLUE, "Able to do, not a threat by itself", n.as_str(), format!("{t} Uses: {f}"))));
        self.rows(ui, "why", p, z, v.len(), 66.0 * s, |i, q, w| {
            let (c, t, name, detail) = &v[i];
            self.row_back(ui, q, w, 66.0 * s, false);
            let pw = self.pill(ui, [q[0] + 12.0 * s, q[1] + 8.0 * s], *c, t);
            let n = self.fit(ui, self.fonts.bold, name, w - pw - 40.0 * s);
            self.text(ui, [q[0] + pw + 24.0 * s, q[1] + 8.0 * s], self.fonts.bold, self.text_col(), n);
            let d = self.fit(ui, self.fonts.body, detail, w - 30.0 * s);
            self.text(ui, [q[0] + 14.0 * s, q[1] + 36.0 * s], self.fonts.body, self.dim(), d.to_string());
            if ui.is_mouse_hovering_rect(q, [q[0] + w, q[1] + 62.0 * s]) && ui.is_window_hovered() {
                ui.tooltip(|| { let _w = ui.push_text_wrap_pos_with_pos(480.0 * s); ui.text(detail) });
            }
        });
    }
    fn name_list(&self, ui: &Ui, p: P, z: P, v: &[String], none: &str) {
        let s = self.s;
        if v.is_empty() { return self.centered(ui, p[0] + z[0] / 2.0, p[1] + z[1] / 2.0, self.fonts.body, self.dim(), none) }
        self.rows(ui, "names", p, z, v.len(), 24.0 * s, |i, p, w| {
            self.text(ui, p, self.fonts.mono, a(self.dim(), 0.7), format!("{:>5}", i + 1));
            let t = self.fit(ui, self.fonts.mono, &v[i], w - 60.0 * s);
            self.text(ui, [p[0] + 54.0 * s, p[1]], self.fonts.mono, self.text_col(), t);
        });
    }
    fn exe_overview(&self, ui: &Ui, p: P, z: P, l: &Lab) {
        let s = self.s;
        let e = l.pe.as_ref().unwrap();
        let odd = e.timestamp == 0 || e.timestamp as u64 > now();
        let v = [
            ("Kind", if e.is_dll { "Library (DLL)" } else { "Program (EXE)" }.to_string()), ("Processor type", e.architecture.clone()),
            (".NET program", if e.is_dotnet { "Yes" } else { "No" }.into()), ("Digital signature", l.signature.clone()),
            ("Starts at", format!("0x{:X}", e.entry_point)), ("Build date in file", if odd { "Not a real date (common in modern builds)".into() } else { ago(e.timestamp as u64) }),
            ("Sections", e.sections.len().to_string()), ("Libraries used", e.libraries.len().to_string()),
            ("Imported functions", e.imports.len().to_string()), ("Exported functions", e.exports.len().to_string()),
            ("Resources", l.resources.len().to_string()), ("Size", bytes(l.report.size)),
        ];
        for (i, (k, t)) in v.iter().enumerate() { self.pair(ui, [p[0], p[1] + 6.0 * s + i as f32 * 28.0 * s], z[0] * 0.58, k, t, self.text_col()) }
        let x = p[0] + z[0] * 0.62;
        self.text(ui, [x, p[1] + 6.0 * s], self.fonts.bold, self.text_col(), "Libraries");
        self.name_list(ui, [x, p[1] + 34.0 * s], [z[0] * 0.38, z[1] - 40.0 * s], &e.libraries, "None listed");
    }
    fn exe_sections(&self, ui: &Ui, p: P, z: P, e: &borealis_pe::PeInfo) {
        let s = self.s;
        let n = e.sections.len();
        if n == 0 { return self.centered(ui, p[0] + z[0] / 2.0, p[1] + z[1] / 2.0, self.fonts.body, self.dim(), "No sections found") }
        self.wrapped(ui, p, z[0], self.fonts.small, self.dim(), "Entropy shows how random each part looks, from 0 to 8. Above about 7.2 usually means compressed or encrypted. Installers do that too, so it is a clue and not proof.");
        let (top, base) = (p[1] + 62.0 * s, p[1] + 62.0 * s + (z[1] * 0.36).max(110.0 * s));
        let yv = |v: f64| base - (base - top) * v as f32 / 8.0;
        for v in [0.0, 2.0, 4.0, 6.0, 8.0] {
            ui.get_window_draw_list().add_line([p[0] + 26.0 * s, yv(v)], [p[0] + z[0], yv(v)], a(self.dim(), 0.18)).build();
            self.text(ui, [p[0], yv(v) - 8.0 * s], self.fonts.small, self.dim(), format!("{v:.0}"));
        }
        ui.get_window_draw_list().add_line([p[0] + 26.0 * s, yv(7.2)], [p[0] + z[0], yv(7.2)], a(AMBER, 0.6)).build();
        let bw = ((z[0] - 40.0 * s) / n as f32).min(120.0 * s);
        for (i, x) in e.sections.iter().enumerate() {
            let c = if x.entropy > 7.2 { AMBER } else { mix(GREEN, PURPLE, i as f32 / n as f32) };
            let (l, r) = (p[0] + 34.0 * s + i as f32 * bw, p[0] + 34.0 * s + i as f32 * bw + bw * 0.7);
            let v = self.anim(ui, &format!("ent{i}"), x.entropy as f32) as f64;
            let hov = ui.is_mouse_hovering_rect([l, top], [r, base]) && ui.is_window_hovered();
            ui.get_window_draw_list().add_rect([l, yv(v.max(0.05))], [r, base], a(c, if hov { 1.0 } else { 0.75 })).filled(true).rounding(5.0 * s).build();
            if hov { ui.tooltip_text(format!("{}: entropy {:.2}, {} in the file, {} in memory", x.name, x.entropy, bytes(x.raw_size as u64), bytes(x.virtual_size as u64))) }
            let t = self.fit(ui, self.fonts.small, &x.name, bw * 0.95);
            self.text(ui, [l, base + 6.0 * s], self.fonts.small, self.dim(), t);
        }
        let ty = base + 34.0 * s;
        self.rows(ui, "secs", [p[0], ty], [z[0], (p[1] + z[1] - ty).max(80.0 * s)], n, 34.0 * s, |i, q, w| {
            let x = &e.sections[i];
            self.row_back(ui, q, w, 34.0 * s, false);
            let flags = match (x.executable, x.writable) { (true, true) => ("Code that can change itself: unusual", AMBER), (true, false) => ("Code", GREEN), (false, true) => ("Data", BLUE), _ => ("Read-only data", BLUE) };
            for (k, t) in [x.name.clone(), format!("{:.2}", x.entropy), bytes(x.raw_size as u64), bytes(x.virtual_size as u64)].iter().enumerate() {
                let t = self.fit(ui, self.fonts.body, t, 104.0 * s);
                self.text(ui, [q[0] + 14.0 * s + k as f32 * 112.0 * s, q[1] + 6.0 * s], self.fonts.body, self.text_col(), t);
            }
            self.pill(ui, [q[0] + 470.0 * s, q[1] + 5.0 * s], flags.1, flags.0);
        });
    }
}

/// Coloured in decompiled Java and .NET code.
const KEYWORDS: &[&str] = &["abstract", "as", "base", "bool", "boolean", "byte", "case", "catch", "char", "class", "const", "default", "delegate", "double", "enum", "extends", "extern", "false", "final", "finally", "float", "get", "implements", "import", "instanceof", "int", "interface", "internal", "is", "long", "namespace", "new", "null", "object", "override", "package", "private", "protected", "public", "readonly", "ref", "sealed", "set", "short", "static", "string", "struct", "super", "switch", "synchronized", "this", "throw", "throws", "try", "typeof", "uint", "ulong", "using", "var", "virtual", "void"];
