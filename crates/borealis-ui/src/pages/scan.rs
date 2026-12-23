//! Smart, Full and Custom Scan share one live view.
use super::*;
use std::sync::atomic::Ordering::Relaxed;

pub fn reasons(r: &FileReport) -> String {
    let mut v: Vec<String> = r.evidence.iter().map(|e| e.name.clone()).collect();
    for m in &r.members { if m.is_threat() { v.push(format!("inside: {}", name_of(&m.path))) } }
    if v.is_empty() { verdict(r).into() } else { v.join(", ") }
}

impl App {
    pub(super) fn scan_page(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let (title, sub, icon) = match self.page {
            Page::Full => ("Full Scan", "Checks every file on every fixed drive. This can take hours; you can pause it at any time.", ic::DRIVE),
            Page::Custom => ("Custom Scan", "Checks only the folders you choose. You can also drop files or folders anywhere on this page.", ic::FOLDER),
            _ => ("Smart Scan", "Checks the places where unwanted programs usually land, such as downloads, the desktop and startup folders.", ic::SCAN),
        };
        let hh = self.heading(ui, p, z[0], title, sub);
        let q = [p[0], p[1] + hh];
        let zz = [z[0], (z[1] - hh - 20.0 * self.s).max(420.0 * self.s)];
        match self.scan.clone() { Some(j) => self.scan_live(ui, q, zz, &j), None => self.scan_start(ui, q, zz, icon) }
        hh + zz[1] + 12.0 * self.s
    }

    fn scan_start(&mut self, ui: &Ui, p: P, z: P, icon: &str) {
        let s = self.s;
        self.card(ui, p, z);
        let c = [p[0] + z[0] / 2.0, p[1] + z[1] / 2.0 - 60.0 * s];
        let r = 92.0 * s;
        let t = if self.prefs.reduced_motion { 0.0 } else { self.time };
        ui.get_window_draw_list().add_circle(c, r, a(GREEN, 0.07)).filled(true).num_segments(64).build();
        self.arc(ui, c, r, t * 0.5, t * 0.5 + 4.2, a(BLUE, 0.1), GREEN, 5.0 * s);
        self.arc(ui, c, r * 1.16, -t * 0.3, -t * 0.3 + 2.6, a(PURPLE, 0.0), a(PURPLE, 0.7), 2.0 * s);
        if !self.prefs.reduced_motion { *self.busy_anim.borrow_mut() = true }
        let i = self.measure(ui, self.fonts.icon_big, icon);
        self.text(ui, [c[0] - i[0] / 2.0, c[1] - i[1] / 2.0], self.fonts.icon_big, self.ok_col(), icon);
        let label = if self.page == Page::Custom { "Choose folders" } else { "Start scan" };
        let bw = self.button_width(ui, ic::PLAY, label);
        if self.button_at(ui, "scan_go", [c[0] - bw / 2.0, c[1] + 138.0 * s], [bw, 44.0 * s], if self.page == Page::Custom { ic::FOLDER } else { ic::PLAY }, label, GREEN, true) {
            match self.page { Page::Custom => self.pick(Pick::Scan), Page::Full => self.begin_scan("Full scan", Targets::Full), _ => self.begin_scan("Smart scan", Targets::Quick) }
        }
        let l = self.prefs.last_scan.as_ref().map_or("No scan has finished yet.".into(), |l| format!("Last: {} {}, {} files, {} finding(s){}", l.name, ago(l.time), l.files, l.found, if l.cancelled { ", cancelled" } else { "" }));
        self.centered(ui, c[0], c[1] + 200.0 * s, self.fonts.small, self.dim(), &l);
    }

    fn scan_live(&mut self, ui: &Ui, p: P, z: P, j: &Scan) {
        let s = self.s;
        let (done, paused, cancel) = (j.done.load(Relaxed), j.paused.load(Relaxed), j.cancel.load(Relaxed));
        let failed = j.failure.lock().unwrap().clone();
        let (files, secs, pr) = (j.files.load(Relaxed), j.seconds(), j.progress());
        let nfound = j.found.lock().unwrap().len();
        let th = 292.0 * s;
        self.card(ui, p, [z[0], th]);
        // the ring
        let c = [p[0] + 160.0 * s, p[1] + th / 2.0];
        let r = 104.0 * s;
        let up = -std::f32::consts::FRAC_PI_2;
        let t = if self.prefs.reduced_motion { 0.0 } else { self.time };
        self.arc(ui, c, r, 0.0, 6.2832, a(self.dim(), 0.2), a(self.dim(), 0.2), 11.0 * s);
        let tint = if failed.is_some() { RED } else if nfound > 0 { AMBER } else { GREEN };
        match pr {
            Some(v) => { let v = self.anim(ui, "scan_ring", v); let end = up + 6.2832 * v.max(0.004); self.arc(ui, c, r, up, end, BLUE, tint, 11.0 * s); self.arc(ui, c, r, up, end, a(PURPLE, 0.10), a(tint, 0.16), 24.0 * s) }
            None if !done => self.arc(ui, c, r, t * 2.2, t * 2.2 + 1.7, a(PURPLE, 0.0), GREEN, 11.0 * s),
            None => {}
        }
        if !done && !paused { *self.busy_anim.borrow_mut() = true }
        let big = pr.map_or(if done { "-".into() } else { "...".to_string() }, |v| format!("{:.0}%", v * 100.0));
        self.centered(ui, c[0], c[1] - 34.0 * s, self.fonts.huge, self.text_col(), &big);
        let stage = if failed.is_some() { "Failed" } else if done && cancel { "Cancelled" } else if done { "Finished" } else if cancel { "Stopping" } else if paused { "Paused" } else if !j.counted.load(Relaxed) { "Counting and scanning" } else { "Scanning" };
        self.centered(ui, c[0], c[1] + 18.0 * s, self.fonts.small, self.dim(), stage);
        // the numbers
        let x = p[0] + 310.0 * s;
        let w = z[0] - 334.0 * s;
        self.text(ui, [x, p[1] + 22.0 * s], self.fonts.bold, self.text_col(), &j.name);
        let cur = failed.clone().unwrap_or_else(|| if done { format!("{} checked", bytes(j.bytes.load(Relaxed))) } else { j.current.lock().unwrap().clone() });
        let cur = self.fit(ui, self.fonts.small, &cur, w);
        self.text(ui, [x, p[1] + 48.0 * s], self.fonts.small, self.dim(), cur);
        let eta = match pr { Some(v) if !done && v > 0.02 && secs > 2.0 => clock(secs * (1.0 - v) as f64 / v as f64), _ if done => "-".into(), _ => "Working it out".into() };
        let cells = [("Files checked", files.to_string()), ("Findings", nfound.to_string()), ("Elapsed", clock(secs)), ("Time left (estimate)", eta), ("Files per second", format!("{:.0}", files as f64 / secs.max(0.1))), ("Could not be opened", j.errors.load(Relaxed).to_string())];
        let cw = w / 3.0;
        for (i, (l, v)) in cells.iter().enumerate() {
            let q = [x + (i % 3) as f32 * cw, p[1] + 86.0 * s + (i / 3) as f32 * 62.0 * s];
            let vv = self.fit(ui, self.fonts.bold, v, cw - 8.0 * s);
            self.text(ui, q, self.fonts.bold, if i == 1 && nfound > 0 { AMBER } else { self.text_col() }, vv);
            let ll = self.fit(ui, self.fonts.small, l, cw - 8.0 * s);
            self.text(ui, [q[0], q[1] + 24.0 * s], self.fonts.small, self.dim(), ll);
        }
        let by = [x, p[1] + th - 62.0 * s];
        if done {
            let any = !self.findings.is_empty();
            match self.buttons(ui, "scan_end", by, &[(ic::SCAN, "New scan", if any { NONE } else { GREEN }, true), (ic::LOCK, "Quarantine all", RED, any)]) {
                Some(0) => self.scan = None,
                Some(_) => { let l = self.findings.clone(); self.question(Ask::Quarantine(l)) }
                None => {}
            }
        } else {
            match self.buttons(ui, "scan_run", by, &[(if paused { ic::PLAY } else { ic::PAUSE }, if paused { "Resume" } else { "Pause" }, NONE, !cancel), (ic::STOP, "Cancel", NONE, !cancel)]) {
                Some(0) => j.pause(!paused),
                Some(_) => j.cancel.store(true, Relaxed),
                None => {}
            }
        }
        // findings
        let q = [p[0], p[1] + th + 14.0 * s];
        let lz = [z[0], z[1] - th - 14.0 * s];
        self.card(ui, q, lz);
        self.text(ui, [q[0] + 20.0 * s, q[1] + 14.0 * s], self.fonts.bold, self.text_col(), if done { "Results" } else { "Live findings" });
        let part = j.partial.load(Relaxed);
        if part > 0 {
            let t = format!("{part} file(s) could only be checked in part");
            let tw = self.measure(ui, self.fonts.small, &t)[0];
            self.text(ui, [q[0] + z[0] - tw - 20.0 * s, q[1] + 17.0 * s], self.fonts.small, self.dim(), t);
        }
        let area = ([q[0] + 14.0 * s, q[1] + 46.0 * s], [lz[0] - 22.0 * s, lz[1] - 56.0 * s]);
        let mut act = None;
        {
            let live;
            let list: &[FileReport] = if done { &self.findings } else { live = j.found.lock().unwrap(); &live };
            if list.is_empty() {
                let t = if done { if nfound > 0 { "Everything found has been dealt with." } else if cancel || failed.is_some() { "The scan did not finish, so this is not a full result." } else if j.files.load(Relaxed) == 0 { "Nothing was scanned: there were no files that could be checked." } else { "Nothing suspicious was found. No scanner can promise a file is safe." } } else { "Nothing so far." };
                self.centered(ui, q[0] + z[0] / 2.0, q[1] + lz[1] / 2.0, self.fonts.body, self.dim(), t);
            } else {
                self.rows(ui, "found", area.0, area.1, list.len(), 62.0 * s, |i, p, w| {
                    let r = &list[i];
                    self.row_back(ui, p, w, 62.0 * s, false);
                    let pw = self.pill(ui, [p[0] + 12.0 * s, p[1] + 8.0 * s], risk_color(r.score), &format!("{} {}/100", verdict(r), r.score));
                    let bw = if done { 330.0 * s } else { 10.0 * s };
                    let f = self.fit(ui, self.fonts.body, &r.path, w - pw - bw - 34.0 * s);
                    self.text(ui, [p[0] + pw + 22.0 * s, p[1] + 9.0 * s], self.fonts.body, self.text_col(), f);
                    let why = self.fit(ui, self.fonts.small, &reasons(r), w - bw - 24.0 * s);
                    self.text(ui, [p[0] + 14.0 * s, p[1] + 36.0 * s], self.fonts.small, self.dim(), why);
                    if done {
                        for (k, (l, bw)) in [("Examine", 94.0), ("Trust", 74.0), ("Quarantine", 114.0)].iter().enumerate() {
                            let x = p[0] + w - [318.0, 216.0, 134.0][k] * s;
                            if self.button_at(ui, &format!("f{k}_{i}"), [x, p[1] + 14.0 * s], [bw * s, 32.0 * s], "", l, if k == 2 { RED } else { NONE }, true) { act = Some((k, i)) }
                        }
                    }
                });
            }
        }
        if let Some((k, i)) = act {
            let r = self.findings[i].clone();
            match k { 0 => { self.go(Page::Lab); self.open_file(std::path::Path::new(&r.path), None) } 1 => self.question(Ask::Trust(r)), _ => self.question(Ask::Quarantine(vec![r])) }
        }
    }
}
