//! Threat Laboratory, Archive Explorer and Executable Analyzer. Files are read, never run.
use super::*;

fn kind_text(k: &EvidenceKind) -> (&'static str, C) {
    match k {
        EvidenceKind::Confirmed => ("Matches a known threat", RED),
        EvidenceKind::Heuristic => ("A clue, not proof", AMBER),
        EvidenceKind::Limitation => ("Could not be checked", BLUE),
    }
}
/// (depth, short name) of a member path such as `a.zip > docs/b.txt`.
fn place(path: &str) -> (usize, &str) { (path.matches(" > ").count(), path.rsplit(" > ").next().unwrap_or(path)) }

fn esc(t: &str) -> String { t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;") }

pub fn html_report(l: &Lab) -> String {
    let r = &l.report;
    let mut o = String::from("<!doctype html><meta charset=utf-8><title>Borealis report</title><style>body{font:15px Segoe UI,sans-serif;background:#080D17;color:#F0F5FF;max-width:900px;margin:40px auto;padding:0 20px}h1{color:#43EAB0}td,th{padding:6px 12px;text-align:left;vertical-align:top;border-bottom:1px solid #182535;overflow-wrap:anywhere}small{color:#8391A6}</style><h1>Borealis Anti Virus report</h1><table>");
    for (k, v) in [("File", r.path.clone()), ("Result", verdict(r).into()), ("Risk score", format!("{}/100 ({})", r.score, risk_label(r.score))), ("Type", r.file_type.clone()), ("Size", bytes(r.size)), ("SHA-256", r.sha256.clone()), ("BLAKE3", r.blake3.clone()), ("Signature", l.signature.clone())] {
        o += &format!("<tr><th>{k}<td>{}", esc(&v));
    }
    o += "</table><h2>Reasons</h2><table>";
    for e in &r.evidence { o += &format!("<tr><td>{}<br><small>{}</small><td>{}", esc(&e.name), kind_text(&e.kind).0, esc(&e.detail)) }
    if r.evidence.is_empty() { o += "<tr><td>Nothing suspicious was found." }
    o += "</table>";
    if !r.members.is_empty() {
        o += "<h2>Files inside</h2><table><tr><th>Name<th>Result<th>Size<th>SHA-256";
        for m in &r.members { o += &format!("<tr><td>{}<td>{} ({}/100)<td>{}<td>{}", esc(&m.path), verdict(m), m.score, bytes(m.size), esc(&m.sha256)) }
        o += "</table>";
    }
    o + "<p><small>A clean result means nothing known or suspicious was found. It does not prove a file is safe.</small>"
}

impl App {
    /// What to show when no file is open. Returns true when the page is finished.
    fn need_file(&mut self, ui: &Ui, p: P, z: P, pick: Pick, icon: &str, body: &str) {
        let s = self.s;
        self.card(ui, p, z);
        let (x0, y0, x1, y1) = (p[0] + 24.0 * s, p[1] + 24.0 * s, p[0] + z[0] - 24.0 * s, p[1] + z[1] - 24.0 * s);
        ui.get_window_draw_list().add_rect([x0, y0], [x1, y1], a(self.ok_col(), 0.35)).rounding(16.0 * s).thickness(1.5 * s).build();
        if self.lab_busy {
            let c = [p[0] + z[0] / 2.0, p[1] + z[1] / 2.0 - 30.0 * s];
            *self.busy_anim.borrow_mut() = true;
            self.arc(ui, c, 34.0 * s, self.time * 3.0, self.time * 3.0 + 2.0, a(BLUE, 0.0), GREEN, 5.0 * s);
            self.centered(ui, c[0], c[1] + 60.0 * s, self.fonts.bold, self.text_col(), "Analysing in an isolated process...");
            return;
        }
        let (title, body) = match &self.lab_error { Some(e) => ("The file could not be analysed", e.as_str()), None => ("Drop a file here", body) };
        self.empty(ui, p, z, icon, title, body);
        let w = self.button_width(ui, ic::FOLDER, "Choose a file");
        if self.button_at(ui, "lab_pick", [p[0] + (z[0] - w) / 2.0, p[1] + z[1] / 2.0 + 50.0 * s], [w, 42.0 * s], ic::FOLDER, "Choose a file", GREEN, true) { self.pick(pick) }
    }
    /// File name plus the open and save buttons. Returns its height.
    fn lab_bar(&mut self, ui: &Ui, p: P, w: f32, pick: Pick) -> f32 {
        let s = self.s;
        let list = [(ic::FOLDER, if self.lab_busy { "Analysing..." } else { "Open file" }, GREEN, !self.lab_busy), (ic::SAVE, "Save report", NONE, true)];
        let bw: f32 = list.iter().map(|b| self.button_width(ui, b.0, b.1) + 10.0 * s).sum();
        let hit = self.buttons(ui, "labbar", [p[0] + w - bw + 10.0 * s, p[1]], &list);
        let r = &self.lab.as_ref().unwrap().report;
        let pw = self.pill(ui, [p[0], p[1] + 9.0 * s], risk_color(r.score), &format!("{} {}/100", verdict(r), r.score));
        let t = self.fit(ui, self.fonts.bold, &r.path, w - bw - pw - 24.0 * s);
        self.text(ui, [p[0] + pw + 12.0 * s, p[1] + 9.0 * s], self.fonts.bold, self.text_col(), t);
        match hit { Some(0) => self.pick(pick), Some(_) => self.pick(Pick::Report), None => {} }
        52.0 * s
    }

    pub(super) fn lab_page(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let mut y = p[1] + self.heading(ui, p, z[0], "Threat Laboratory", "Takes a file apart without ever running it.");
        let bottom = p[1] + z[1].max(560.0 * s) - 20.0 * s;
        if self.lab.is_none() || self.lab_busy {
            self.need_file(ui, [p[0], y], [z[0], bottom - y], Pick::Lab, ic::LAB, "Any file up to 1 GB. It is opened for reading only.");
            return bottom - p[1] + 12.0 * s;
        }
        y += self.lab_bar(ui, [p[0], y], z[0], Pick::Lab);
        let g = 12.0 * s;
        let (lw, rw) = (z[0] * 0.21, z[0] * 0.29);
        let cw = z[0] - lw - rw - 2.0 * g;
        let h = bottom - y;
        self.lab_tree(ui, [p[0], y], [lw, h]);
        self.lab_code(ui, [p[0] + lw + g, y], [cw, h]);
        self.lab_verdict(ui, [p[0] + lw + cw + 2.0 * g, y], [rw, h]);
        bottom - p[1] + 12.0 * s
    }

    fn lab_tree(&mut self, ui: &Ui, p: P, z: P) {
        let s = self.s;
        self.card(ui, p, z);
        let l = self.lab.as_ref().unwrap();
        self.text(ui, [p[0] + 14.0 * s, p[1] + 14.0 * s], self.fonts.bold, self.text_col(), "Structure");
        let secs = l.pe.as_ref().map_or(0, |e| e.sections.len());
        let n = 1 + secs + l.report.members.len();
        let mut pick = None;
        self.rows(ui, "tree", [p[0] + 8.0 * s, p[1] + 44.0 * s], [z[0] - 12.0 * s, z[1] - 54.0 * s], n, 32.0 * s, |i, p, w| {
            let sec = i > 0 && i <= secs;
            let m = (i > secs).then(|| i - 1 - secs);
            let selected = !sec && self.lab_member == m;
            self.row_back(ui, p, w, 32.0 * s, selected);
            let (depth, name, col) = match m {
                Some(m) => { let m = &l.report.members[m]; let (d, n) = place(&m.path); (d + 1, n.to_string(), risk_color(m.score)) }
                None if sec => { let e = &l.pe.as_ref().unwrap().sections[i - 1]; (1, format!("{}   {:.1}", e.name, e.entropy), PURPLE) }
                None => (0, name_of(&l.report.path).to_string(), risk_color(l.report.score)),
            };
            let x = p[0] + 10.0 * s + depth.min(6) as f32 * 12.0 * s;
            ui.get_window_draw_list().add_circle([x + 3.0 * s, p[1] + 16.0 * s], 3.0 * s, col).filled(true).build();
            let t = self.fit(ui, self.fonts.small, &name, p[0] + w - x - 24.0 * s);
            self.text(ui, [x + 12.0 * s, p[1] + 7.0 * s], self.fonts.small, self.text_col(), t);
            ui.set_cursor_screen_pos(p);
            if ui.invisible_button(format!("t{i}"), [w, 32.0 * s]) && !sec { pick = Some(m) }
            if sec { self.tip(ui, "A section of the program. The number is its entropy, from 0 (plain) to 8 (random-looking, so compressed or encrypted).") }
        });
        if let Some(m) = pick { self.lab_member = m }
    }

    fn lab_code(&mut self, ui: &Ui, p: P, z: P) {
        let s = self.s;
        self.card(ui, p, z);
        let mut tab = self.lab_tab;
        self.tabs(ui, "labtab", [p[0] + 10.0 * s, p[1] + 10.0 * s], &["Pseudocode", "Disassembly", "Hex", "Strings"], &mut tab);
        self.lab_tab = tab;
        self.code_view(ui, "labcode", [p[0] + 10.0 * s, p[1] + 50.0 * s], [z[0] - 18.0 * s, z[1] - 60.0 * s], tab);
    }

    /// 0 pseudocode, 1 disassembly, 2 hex, 3 strings. With search and line numbers.
    fn code_view(&mut self, ui: &Ui, id: &str, p: P, z: P, tab: usize) {
        let s = self.s;
        let mut q = std::mem::take(&mut self.search);
        if tab != 2 { self.field(ui, "codesearch", p, z[0].min(320.0 * s), "Search", &mut q, false); }
        let l = self.lab.as_ref().unwrap();
        let note = match tab {
            0 => "An approximate line-by-line reading of the code at the start of the program. It is not a full decompiler.",
            1 => "Machine code from where the program starts. Up to 4,000 instructions.",
            2 => "The first 1 MB of the file.",
            _ => "Readable text found in the file.",
        };
        let nx = if tab == 2 { p[0] } else { p[0] + z[0].min(320.0 * s) + 12.0 * s };
        let t = self.fit(ui, self.fonts.small, note, p[0] + z[0] - nx);
        self.text(ui, [nx, p[1] + 7.0 * s], self.fonts.small, self.dim(), t);
        let empty = vec![];
        let lines: &Vec<String> = match tab { 0 => &l.pseudo, 1 => &l.disasm, 3 => &l.strings, _ => &empty };
        let find = q.trim().to_lowercase();
        let hits: Option<Vec<usize>> = (tab != 2 && !find.is_empty()).then(|| lines.iter().enumerate().filter(|(_, t)| t.to_lowercase().contains(&find)).map(|(i, _)| i).collect());
        let n = if tab == 2 { l.head.len().div_ceil(16) } else { hits.as_ref().map_or(lines.len(), Vec::len) };
        let (ap, az) = ([p[0], p[1] + 42.0 * s], [z[0], z[1] - 42.0 * s]);
        if n == 0 {
            let t = if hits.is_some() { "No line contains that." } else if tab < 2 { "This file has no native Windows code to read." } else { "Nothing to show." };
            self.centered(ui, ap[0] + az[0] / 2.0, ap[1] + az[1] / 2.0 - 10.0 * s, self.fonts.body, self.dim(), t);
        } else {
            let cw = self.measure(ui, self.fonts.mono, "0000000000")[0] / 10.0;
            self.rows(ui, id, ap, az, n, 20.0 * s, |i, p, w| {
                let col = |v: f32| p[0] + v * cw;
                if tab == 2 {
                    let b = &l.head[i * 16..(i * 16 + 16).min(l.head.len())];
                    self.text(ui, [col(0.0), p[1]], self.fonts.mono, self.dim(), format!("{:08X}", i * 16));
                    let hex: String = b.iter().enumerate().map(|(k, v)| format!("{v:02X}{}", if k == 7 { "  " } else { " " })).collect();
                    self.text(ui, [col(10.0), p[1]], self.fonts.mono, self.text_col(), hex);
                    let asc: String = b.iter().map(|v| if (32..127).contains(v) { *v as char } else { '.' }).collect();
                    self.text(ui, [col(60.0), p[1]], self.fonts.mono, self.ok_col(), asc);
                    return;
                }
                let k = hits.as_ref().map_or(i, |h| h[i]);
                self.text(ui, [col(0.0), p[1]], self.fonts.mono, a(self.dim(), 0.7), format!("{:>5}", k + 1));
                let max = ((w / cw) as usize).saturating_sub(8);
                let line: String = lines[k].chars().take(max).collect();
                if tab == 3 { self.text(ui, [col(7.0), p[1]], self.fonts.mono, self.text_col(), line); } else { self.code_line(ui, [col(7.0), p[1]], cw, &line, tab == 1) }
            });
        }
        self.search = q;
    }

    fn code_line(&self, ui: &Ui, p: P, cw: f32, line: &str, asm: bool) {
        let shade = |c: C| if self.prefs.light { mix(c, [0.05, 0.08, 0.13, 1.0], 0.45) } else { c };
        let c: Vec<char> = line.chars().collect();
        let (mut i, mut word) = (0, 0);
        while i < c.len() {
            let st = i;
            let col = if c[i] == '/' && c.get(i + 1) == Some(&'/') { i = c.len(); self.dim() }
            else if c[i] == '"' { i += 1; while i < c.len() && c[i] != '"' { i += 1 } i = (i + 1).min(c.len()); shade(AMBER) }
            else if c[i].is_alphanumeric() || c[i] == '_' {
                while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') { i += 1 }
                let t: String = c[st..i].iter().collect();
                word += 1;
                if asm && word == 1 { self.dim() }
                else if (asm && word == 2) || matches!(t.as_str(), "if" | "goto" | "return" | "void" | "asm") { shade(mix(PURPLE, [1.0; 4], 0.25)) }
                else if t.starts_with("0x") || t.chars().all(|c| c.is_ascii_digit()) { shade(BLUE) }
                else if t.len() <= 4 && t.starts_with(['r', 'e', 'a', 'b', 'c', 'd', 's', 'x']) { shade(GREEN) }
                else { self.text_col() }
            } else { while i < c.len() && !(c[i].is_alphanumeric() || matches!(c[i], '_' | '"' | '/')) { i += 1 } if i == st { i += 1 } self.dim() };
            let t: String = c[st..i].iter().collect();
            if !t.trim().is_empty() { self.text(ui, [p[0] + st as f32 * cw, p[1]], self.fonts.mono, col, t); }
        }
    }

    fn lab_verdict(&mut self, ui: &Ui, p: P, z: P) {
        self.card(ui, p, z);
        let s = self.s;
        let l = self.lab.as_ref().unwrap();
        let r = self.lab_member.and_then(|i| l.report.members.get(i)).unwrap_or(&l.report);
        ui.set_cursor_screen_pos([p[0] + 14.0 * s, p[1] + 10.0 * s]);
        ui.child_window("verdict").size([z[0] - 20.0 * s, z[1] - 20.0 * s]).build(|| {
            let q = ui.cursor_screen_pos();
            let w = ui.content_region_avail()[0] - 8.0 * s;
            let mut y = q[1] + 6.0 * s;
            let c = [q[0] + 40.0 * s, y + 38.0 * s];
            self.arc(ui, c, 32.0 * s, 0.0, 6.2832, a(self.dim(), 0.2), a(self.dim(), 0.2), 7.0 * s);
            let up = -std::f32::consts::FRAC_PI_2;
            if r.score > 0 { self.arc(ui, c, 32.0 * s, up, up + 6.2832 * r.score as f32 / 100.0, BLUE, risk_color(r.score), 7.0 * s) }
            let sc = r.score.to_string();
            let m = self.measure(ui, self.fonts.bold, &sc);
            self.text(ui, [c[0] - m[0] / 2.0, c[1] - m[1] / 2.0], self.fonts.bold, self.text_col(), sc);
            self.wrapped(ui, [q[0] + 88.0 * s, y + 14.0 * s], w - 88.0 * s, self.fonts.bold, self.text_col(), verdict(r));
            self.text(ui, [q[0] + 88.0 * s, y + 50.0 * s], self.fonts.small, self.dim(), format!("{} risk score", risk_label(r.score)));
            y += 92.0 * s;
            for (k, v) in [("Type", r.file_type.clone()), ("Size", bytes(r.size)), ("Signature", if self.lab_member.is_some() { "Not checked for inner files".into() } else { l.signature.clone() })] {
                self.pair(ui, [q[0], y], w, k, &v, self.text_col());
                y += 26.0 * s;
            }
            for (k, v) in [("SHA-256", &r.sha256), ("BLAKE3", &r.blake3)] {
                self.text(ui, [q[0], y], self.fonts.small, self.dim(), k);
                if !v.is_empty() && self.button_at(ui, &format!("copy{k}"), [q[0] + w - 58.0 * s, y - 2.0 * s], [58.0 * s, 24.0 * s], "", "Copy", NONE, true) { ui.set_clipboard_text(v) }
                let t = if v.is_empty() { "Not available".into() } else { self.fit(ui, self.fonts.mono, v, w) };
                self.text(ui, [q[0], y + 24.0 * s], self.fonts.mono, self.text_col(), t);
                y += 54.0 * s;
            }
            self.text(ui, [q[0], y + 4.0 * s], self.fonts.bold, self.text_col(), "Why this result");
            y += 34.0 * s;
            if r.evidence.is_empty() { y += self.wrapped(ui, [q[0], y], w, self.fonts.body, self.dim(), "No rule or check raised anything. That is a good sign, but it is not proof that the file is safe.") + 10.0 * s }
            for e in &r.evidence {
                let (t, c) = kind_text(&e.kind);
                self.pill(ui, [q[0], y], c, t);
                y += 28.0 * s;
                y += self.wrapped(ui, [q[0], y], w, self.fonts.bold, self.text_col(), &e.name) + 3.0 * s;
                y += self.wrapped(ui, [q[0], y], w, self.fonts.body, self.dim(), &e.detail) + 16.0 * s;
            }
            ui.set_cursor_screen_pos(q);
            ui.dummy([w, y - q[1]]);
        });
    }

    // ------------------------------------------------------------ archives
    pub(super) fn archive_page(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let mut y = p[1] + self.heading(ui, p, z[0], "Archive Explorer", "Looks inside ZIP, TAR, GZIP and BZIP2 files, including archives inside archives. RAR, 7Z, XZ, CAB and ISO are recognised, but not opened yet.");
        let bottom = p[1] + z[1].max(520.0 * s) - 20.0 * s;
        if self.lab.is_none() || self.lab_busy {
            self.need_file(ui, [p[0], y], [z[0], bottom - y], Pick::Archive, ic::ZIP, "Nothing is unpacked to your disk while looking inside.");
            return bottom - p[1] + 12.0 * s;
        }
        y += self.lab_bar(ui, [p[0], y], z[0], Pick::Archive);
        // locked archives
        let locked = |r: &FileReport| r.evidence.iter().any(|e| e.name.to_lowercase().contains("password") || e.name.to_lowercase().contains("encrypt") && e.kind == EvidenceKind::Limitation);
        let l = self.lab.as_ref().unwrap();
        if locked(&l.report) || l.report.members.iter().any(locked) {
            self.card(ui, [p[0], y], [z[0], 58.0 * s]);
            self.text(ui, [p[0] + 18.0 * s, y + 19.0 * s], self.fonts.body, self.text_col(), "Some files need a password.");
            let mut pw = std::mem::take(&mut self.password);
            let enter = self.field(ui, "arcpw", [p[0] + 250.0 * s, y + 13.0 * s], 240.0 * s, "Password", &mut pw, true);
            let go = self.button_at(ui, "arcpwgo", [p[0] + 504.0 * s, y + 11.0 * s], [96.0 * s, 36.0 * s], "", "Unlock", GREEN, !pw.is_empty());
            self.password = pw.clone();
            if (enter || go) && !pw.is_empty() { let f = std::path::PathBuf::from(&self.lab.as_ref().unwrap().report.path); self.open_file(&f, Some(pw)); return bottom - p[1] }
            y += 70.0 * s;
        }
        self.card(ui, [p[0], y], [z[0], bottom - y]);
        let l = self.lab.as_ref().unwrap();
        let m = &l.report.members;
        if m.is_empty() {
            let why = l.report.evidence.iter().find(|e| e.kind == EvidenceKind::Limitation).map_or("This file is not an archive Borealis can open, or it is empty.".into(), |e| format!("{}: {}", e.name, e.detail));
            self.empty(ui, [p[0], y], [z[0], bottom - y], ic::ZIP, "No contents to show", &why);
            return bottom - p[1] + 12.0 * s;
        }
        let parent = |i: usize| m.get(i + 1).is_some_and(|n| n.path.starts_with(&format!("{} > ", m[i].path))) || i > 0 && m[i - 1].path.starts_with(&format!("{} > ", m[i].path));
        let shown: Vec<usize> = (0..m.len()).filter(|i| !self.folded.iter().any(|f| m[*i].path.starts_with(&format!("{f} > ")))).collect();
        // column positions, from the right
        let c = [z[0] - 560.0 * s, z[0] - 420.0 * s, z[0] - 330.0 * s, z[0] - 240.0 * s, z[0] - 118.0 * s];
        for (x, t) in [(20.0 * s, "Name"), (c[0], "Result"), (c[1], "Packed"), (c[2], "Size"), (c[3], "SHA-256")] { self.text(ui, [p[0] + x, y + 14.0 * s], self.fonts.small, self.dim(), t); }
        let (mut fold, mut take) = (None, None);
        self.rows(ui, "arc", [p[0] + 8.0 * s, y + 38.0 * s], [z[0] - 14.0 * s, bottom - y - 48.0 * s], shown.len(), 40.0 * s, |k, q, w| {
            let i = shown[k];
            let r = &m[i];
            self.row_back(ui, q, w, 40.0 * s, false);
            let (d, n) = place(&r.path);
            let x = q[0] + 12.0 * s + d.min(8) as f32 * 18.0 * s;
            if parent(i) {
                ui.set_cursor_screen_pos([x - 6.0 * s, q[1] + 4.0 * s]);
                if ui.invisible_button(format!("fold{i}"), [30.0 * s, 32.0 * s]) { fold = Some(r.path.clone()) }
                self.text(ui, [x, q[1] + 12.0 * s], self.fonts.icon, self.text_col(), if self.folded.contains(&r.path) { ic::RIGHT } else { ic::DOWN });
            } else { self.text(ui, [x, q[1] + 11.0 * s], self.fonts.icon, self.dim(), ic::FILE); }
            let base = p[0];
            let t = self.fit(ui, self.fonts.body, n, base + c[0] - x - 40.0 * s);
            self.text(ui, [x + 26.0 * s, q[1] + 9.0 * s], self.fonts.body, self.text_col(), t);
            self.pill(ui, [base + c[0], q[1] + 8.0 * s], risk_color(r.score), match r.status { Status::NoIndicators => "Clean checks", Status::NotFullyInspected => "Partly checked", _ => verdict(r) });
            let packed = l.compressed.get(&r.path).map_or("-".into(), |v| bytes(*v));
            self.text(ui, [base + c[1], q[1] + 10.0 * s], self.fonts.small, self.dim(), packed);
            self.text(ui, [base + c[2], q[1] + 10.0 * s], self.fonts.small, self.dim(), bytes(r.size));
            self.text(ui, [base + c[3], q[1] + 10.0 * s], self.fonts.mono, self.dim(), if r.sha256.is_empty() { "-".into() } else { format!("{}...", &r.sha256[..10]) });
            if self.button_at(ui, &format!("ex{i}"), [base + c[4], q[1] + 4.0 * s], [84.0 * s, 30.0 * s], "", "Extract", NONE, !r.is_threat() && !r.sha256.is_empty()) { take = Some(r.path.clone()) }
            if r.is_threat() { self.tip(ui, "Flagged files are not extracted.") }
        });
        if let Some(f) = fold && !self.folded.remove(&f) { self.folded.insert(f); }
        if let Some(t) = take { self.pick(Pick::ExtractTo(t)) }
        bottom - p[1] + 12.0 * s
    }

    // --------------------------------------------------------- executables
    pub(super) fn exe_page(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let mut y = p[1] + self.heading(ui, p, z[0], "Executable Analyzer", "The structure of a Windows program, explained. The program is never started.");
        let bottom = p[1] + z[1].max(560.0 * s) - 20.0 * s;
        if self.lab.is_none() || self.lab_busy {
            self.need_file(ui, [p[0], y], [z[0], bottom - y], Pick::Exe, ic::CHIP, "Programs, libraries and drivers: EXE, DLL, SYS, SCR.");
            return bottom - p[1] + 12.0 * s;
        }
        y += self.lab_bar(ui, [p[0], y], z[0], Pick::Exe);
        self.card(ui, [p[0], y], [z[0], bottom - y]);
        if self.lab.as_ref().unwrap().pe.is_none() {
            self.empty(ui, [p[0], y], [z[0], bottom - y], ic::CHIP, "Not a Windows program", "Open an EXE, DLL or driver, or use the Threat Laboratory for other files.");
            return bottom - p[1] + 12.0 * s;
        }
        let mut tab = self.exe_tab;
        self.tabs(ui, "exetab", [p[0] + 12.0 * s, y + 10.0 * s], &["Overview", "Structure", "Imports", "Exports", "Strings", "Resources", "Disassembly", "Pseudocode", "Findings"], &mut tab);
        if tab != self.exe_tab { self.exe_tab = tab; self.search.clear() }
        let (q, qz) = ([p[0] + 16.0 * s, y + 54.0 * s], [z[0] - 28.0 * s, bottom - y - 64.0 * s]);
        match tab {
            4 => self.code_view(ui, "xstr", q, qz, 3),
            6 => self.code_view(ui, "xasm", q, qz, 1),
            7 => self.code_view(ui, "xpse", q, qz, 0),
            _ => {
                let l = self.lab.as_ref().unwrap();
                let e = l.pe.as_ref().unwrap();
                match tab {
                    0 => self.exe_overview(ui, q, qz, l),
                    1 => self.exe_sections(ui, q, qz, e),
                    2 => self.name_list(ui, q, qz, &e.imports, "This program lists no imported functions."),
                    3 => self.name_list(ui, q, qz, &e.exports, "This program offers no functions to others. That is normal for an EXE."),
                    5 => { let v: Vec<String> = l.resources.iter().map(|r| format!("{:<18} {:<24} language {:<6} {}", r.kind, r.id, r.language, bytes(r.size as u64))).collect(); self.name_list(ui, q, qz, &v, "This program contains no resources.") }
                    _ => self.exe_findings(ui, q, qz, &l.report),
                }
            }
        }
        bottom - p[1] + 12.0 * s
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
    fn exe_findings(&self, ui: &Ui, p: P, z: P, r: &FileReport) {
        let s = self.s;
        if r.evidence.is_empty() { return self.empty(ui, p, z, ic::CHECK, "Nothing suspicious was found", "No rule or check raised anything. That is not proof that the program is safe.") }
        self.rows(ui, "why", p, z, r.evidence.len(), 66.0 * s, |i, q, w| {
            let e = &r.evidence[i];
            self.row_back(ui, q, w, 66.0 * s, false);
            let (t, c) = kind_text(&e.kind);
            let pw = self.pill(ui, [q[0] + 12.0 * s, q[1] + 8.0 * s], c, t);
            let n = self.fit(ui, self.fonts.bold, &e.name, w - pw - 40.0 * s);
            self.text(ui, [q[0] + pw + 24.0 * s, q[1] + 8.0 * s], self.fonts.bold, self.text_col(), n);
            let d = self.fit(ui, self.fonts.body, &e.detail, w - 30.0 * s);
            self.text(ui, [q[0] + 14.0 * s, q[1] + 36.0 * s], self.fonts.body, self.dim(), d);
        });
    }
}
