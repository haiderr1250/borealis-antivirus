//! The fifteen pages. Everything shown here comes from the engine, the log or Windows.
mod lab;
mod more;
mod scan;

pub use lab::html_report;

use crate::backend::*;
use crate::ui::*;
use borealis_core::*;
use imgui::Ui;

pub fn page(app: &mut App, ui: &Ui, p: P, z: P) -> f32 {
    match app.page {
        Page::Overview => app.overview(ui, p, z),
        Page::Smart | Page::Full | Page::Custom => app.scan_page(ui, p, z),
        Page::Realtime => app.realtime(ui, p, z),
        Page::Lab => app.lab_page(ui, p, z),
        Page::Archive => app.archive_page(ui, p, z),
        Page::Exe => app.exe_page(ui, p, z),
        Page::Network => app.network(ui, p, z),
        Page::Ransomware => app.ransomware(ui, p, z),
        Page::Quarantine => app.quarantine_page(ui, p, z),
        Page::History => app.history_page(ui, p, z),
        Page::Intel => app.intel(ui, p, z),
        Page::Updates => app.updates(ui, p, z),
        Page::Settings => app.settings(ui, p, z),
    }
}

/// The last part of a path, for tight spaces.
pub fn name_of(p: &str) -> &str { p.rsplit(['\\', '/']).next().filter(|n| !n.is_empty()).unwrap_or(p) }

pub const NONE: C = [0.0; 4];

impl App {
    /// Page heading. Returns the height it used.
    pub(super) fn heading(&self, ui: &Ui, p: P, w: f32, title: &str, sub: &str) -> f32 {
        let s = self.s;
        self.text(ui, p, self.fonts.title, self.text_col(), title);
        let h = self.wrapped(ui, [p[0], p[1] + 38.0 * s], w, self.fonts.body, self.dim(), sub);
        38.0 * s + h + 16.0 * s
    }
    /// Buttons in a row, wrapping never needed at the minimum window size. Returns the index clicked.
    pub(super) fn buttons(&self, ui: &Ui, id: &str, p: P, list: &[(&str, &str, C, bool)]) -> Option<usize> {
        let mut x = p[0];
        let mut hit = None;
        for (i, (icon, label, col, on)) in list.iter().enumerate() {
            let w = self.button_width(ui, icon, label);
            if self.button_at(ui, &format!("{id}{i}"), [x, p[1]], [w, 40.0 * self.s], icon, label, *col, *on) { hit = Some(i) }
            x += w + 10.0 * self.s;
        }
        hit
    }
    pub(super) fn stat(&self, ui: &Ui, p: P, z: P, icon: &str, value: &str, label: &str, col: C) {
        let s = self.s;
        self.card(ui, p, z);
        ui.get_window_draw_list().add_rect([p[0] + 16.0 * s, p[1] + 18.0 * s], [p[0] + 56.0 * s, p[1] + 58.0 * s], a(col, 0.16)).filled(true).rounding(12.0 * s).build();
        let i = self.measure(ui, self.fonts.icon, icon);
        self.text(ui, [p[0] + 36.0 * s - i[0] / 2.0, p[1] + 38.0 * s - i[1] / 2.0], self.fonts.icon, col, icon);
        let w = z[0] - 80.0 * s;
        let v = self.fit(ui, self.fonts.bold, value, w);
        self.text(ui, [p[0] + 68.0 * s, p[1] + 17.0 * s], self.fonts.bold, self.text_col(), v);
        let l = self.fit(ui, self.fonts.small, label, w);
        self.text(ui, [p[0] + 68.0 * s, p[1] + 41.0 * s], self.fonts.small, self.dim(), l);
    }
    /// A label on the left and a value on the right.
    pub(super) fn pair(&self, ui: &Ui, p: P, w: f32, label: &str, value: &str, col: C) {
        let l = self.text(ui, p, self.fonts.body, self.dim(), label)[0];
        let v = self.fit(ui, self.fonts.body, value, w - l - 14.0 * self.s);
        let vw = self.measure(ui, self.fonts.body, &v)[0];
        self.text(ui, [p[0] + w - vw, p[1]], self.fonts.body, col, v);
    }
    fn meter(&self, ui: &Ui, p: P, w: f32, label: &str, v: f32) {
        let s = self.s;
        self.pair(ui, p, w, label, &format!("{v:.0}%"), self.text_col());
        let y = p[1] + 26.0 * s;
        let dl = ui.get_window_draw_list();
        dl.add_rect([p[0], y], [p[0] + w, y + 6.0 * s], a(self.dim(), 0.25)).filled(true).rounding(3.0 * s).build();
        let c = if v > 90.0 { RED } else if v > 75.0 { AMBER } else { BLUE };
        dl.add_rect([p[0], y], [p[0] + w * (v / 100.0).clamp(0.01, 1.0), y + 6.0 * s], c).filled(true).rounding(3.0 * s).build();
    }

    /// Colour, mark, headline and explanation, decided only by what is really going on.
    pub fn state(&self) -> (C, &'static str, String, String) {
        let known = self.findings.iter().filter(|f| f.status == Status::ConfirmedMatch).count();
        if known > 0 { return (RED, "!", "Threat found".into(), format!("{known} file(s) match a known threat. Quarantine them from the last scan's results.")) }
        if !self.findings.is_empty() { return (AMBER, "!", "Needs your attention".into(), format!("{} file(s) from the last scan look suspicious. Suspicious does not always mean harmful.", self.findings.len())) }
        if !self.guard_live { return (AMBER, "!", "Download protection is off".into(), "Borealis is not checking new downloads right now.".into()) }
        if self.prefs.last_scan.is_none() { return (self.ok_col(), "ok", "Protection is on".into(), "New downloads are being checked. Run a first Smart Scan to check what is already here.".into()) }
        if self.prefs.last_scan.as_ref().is_some_and(|l| l.cancelled || l.files == 0) { return (self.ok_col(), "ok", "Protection is on".into(), "New downloads are being checked. The last scan did not finish.".into()) }
        (self.ok_col(), "ok", "Protection is on".into(), "New downloads are being checked, and the last scan left nothing to deal with.".into())
    }

    fn overview(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let g = 14.0 * s;
        let (x, w) = (p[0], z[0]);
        let mut y = p[1];
        // hero
        let hh = 290.0 * s;
        let (col, mark, title, body) = self.state();
        self.glass(ui, [x, y], [w, hh], 22.0 * s, a(col, 0.5));
        let cx = x + (w * 0.22).clamp(150.0 * s, 230.0 * s);
        if !self.prefs.reduced_motion { *self.busy_anim.borrow_mut() = true }
        self.shield(ui, [cx, y + hh / 2.0], 84.0 * s, col, mark);
        let tx = cx + 165.0 * s;
        let tw = x + w - tx - 24.0 * s;
        let t = self.fit(ui, self.fonts.huge, &title, tw);
        self.text(ui, [tx, y + 62.0 * s], self.fonts.huge, self.text_col(), t);
        self.wrapped(ui, [tx, y + 118.0 * s], tw, self.fonts.body, self.dim(), &body);
        let busy = self.scanning();
        let mut list = vec![(ic::SCAN, if busy { "View scan" } else { "Smart Scan" }, GREEN, true)];
        if !self.findings.is_empty() && !busy { list.push((ic::BOX, "Review findings", NONE, true)) }
        else if !self.guard_live { list.push((ic::SHIELD, "Turn on protection", NONE, true)) }
        match self.buttons(ui, "hero", [tx, y + 196.0 * s], &list) {
            Some(0) => { self.go(Page::Smart); if !busy { self.begin_scan("Smart scan", Targets::Quick) } }
            Some(_) => if !self.findings.is_empty() { self.go(Page::Smart) } else { self.set_protection(true) },
            None => {}
        }
        y += hh + g;
        // totals
        let n = if w < 760.0 * s { 2 } else { 4 };
        let cw = (w - g * (n - 1) as f32) / n as f32;
        let last = self.prefs.last_scan.as_ref().map_or(("Never".to_string(), "Last scan".to_string()), |l| (ago(l.time), format!("Last scan: {}", l.name)));
        let cards = [
            (ic::FILE, self.prefs.total_files.to_string(), "Files scanned in total".to_string(), BLUE),
            (ic::INFO, self.prefs.total_threats.to_string(), "Findings in total".to_string(), if self.prefs.total_threats > 0 { AMBER } else { GREEN }),
            (ic::LOCK, self.items.len().to_string(), "In quarantine".to_string(), PURPLE),
            (ic::HISTORY, last.0, last.1, GREEN),
        ];
        for (i, (icon, v, l, c)) in cards.iter().enumerate() {
            self.stat(ui, [x + (i % n) as f32 * (cw + g), y + (i / n) as f32 * (76.0 * s + g)], [cw, 76.0 * s], icon, v, l, *c);
        }
        y += (4 / n) as f32 * (76.0 * s + g);
        // activity + computer
        let two = w > 760.0 * s;
        let lw = if two { (w - g) * 0.62 } else { w };
        let rw = if two { w - g - lw } else { w };
        let ch = 218.0 * s;
        self.activity(ui, [x, y], [lw, ch]);
        let q = if two { [x + lw + g, y] } else { [x, y + ch + g] };
        self.card(ui, q, [rw, ch]);
        let (ix, iw) = (q[0] + 20.0 * s, rw - 40.0 * s);
        self.text(ui, [ix, q[1] + 16.0 * s], self.fonts.bold, self.text_col(), "This computer");
        self.meter(ui, [ix, q[1] + 48.0 * s], iw, "Processor", self.usage.0);
        self.meter(ui, [ix, q[1] + 90.0 * s], iw, "Memory", self.usage.1);
        let (on, off) = (self.ok_col(), AMBER);
        self.pair(ui, [ix, q[1] + 134.0 * s], iw, "Download protection", if self.guard_live { "On" } else { "Off" }, if self.guard_live { on } else { off });
        let info = self.info.map_or("Loading...".into(), |(r, h)| format!("{r} rules, {h} known hashes"));
        self.pair(ui, [ix, q[1] + 162.0 * s], iw, "Detection data", &info, self.text_col());
        self.pair(ui, [ix, q[1] + 188.0 * s], iw, "Version", env!("CARGO_PKG_VERSION"), self.text_col());
        y = q[1] + ch + g;
        // recent events
        let rows = self.history.len().min(6);
        let eh = 56.0 * s + rows.max(2) as f32 * 40.0 * s + 12.0 * s;
        self.card(ui, [x, y], [w, eh]);
        self.text(ui, [x + 20.0 * s, y + 16.0 * s], self.fonts.bold, self.text_col(), "Recent events");
        if rows == 0 { self.text(ui, [x + 20.0 * s, y + 58.0 * s], self.fonts.body, self.dim(), "Nothing has happened yet."); }
        for (i, e) in self.history.iter().rev().take(6).enumerate() { self.event_row(ui, [x + 14.0 * s, y + 50.0 * s + i as f32 * 40.0 * s], w - 22.0 * s, 40.0 * s, e) }
        y + eh + 20.0 * s - p[1]
    }

    pub(super) fn event_row(&self, ui: &Ui, p: P, w: f32, h: f32, e: &HistoryEntry) {
        let s = self.s;
        self.row_back(ui, p, w, h, false);
        let y = p[1] + 9.0 * s;
        let c = risk_color(e.score);
        ui.get_window_draw_list().add_circle([p[0] + 16.0 * s, p[1] + h / 2.0], 4.0 * s, c).filled(true).build();
        let ev = self.fit(ui, self.fonts.body, &e.event, 170.0 * s);
        self.text(ui, [p[0] + 30.0 * s, y], self.fonts.body, self.text_col(), ev);
        let when = ago(e.time);
        let ww = self.measure(ui, self.fonts.small, &when)[0];
        self.text(ui, [p[0] + w - ww - 20.0 * s, y + 2.0 * s], self.fonts.small, self.dim(), when);
        let t = self.fit(ui, self.fonts.body, &e.path, w - 230.0 * s - ww - 30.0 * s);
        self.text(ui, [p[0] + 210.0 * s, y], self.fonts.body, self.dim(), t);
    }

    fn activity(&self, ui: &Ui, p: P, z: P) {
        let s = self.s;
        self.card(ui, p, z);
        self.text(ui, [p[0] + 20.0 * s, p[1] + 16.0 * s], self.fonts.bold, self.text_col(), "Logged events, last 14 days");
        let mut days = [0u32; 14];
        let t = now();
        for e in &self.history { let d = t.saturating_sub(e.time) / 86_400; if d < 14 { days[13 - d as usize] += 1 } }
        let max = *days.iter().max().unwrap();
        let (x, w, base, top) = (p[0] + 20.0 * s, z[0] - 40.0 * s, p[1] + z[1] - 38.0 * s, p[1] + 60.0 * s);
        for i in 0..4 { let y = base - (base - top) * i as f32 / 3.0; ui.get_window_draw_list().add_line([x, y], [x + w, y], a(self.dim(), 0.16)).build() }
        let bw = w / 14.0;
        for (i, n) in days.iter().enumerate() {
            let h = if max == 0 { 0.0 } else { (base - top) * *n as f32 / max as f32 };
            let q = [x + i as f32 * bw + bw * 0.18, base - h.max(2.0 * s)];
            let r = [q[0] + bw * 0.64, base];
            ui.get_window_draw_list().add_rect(q, r, a(mix(GREEN, PURPLE, i as f32 / 13.0), if *n > 0 { 0.9 } else { 0.25 })).filled(true).rounding(4.0 * s).build();
            if ui.is_mouse_hovering_rect([q[0], top], r) && ui.is_window_hovered() { ui.tooltip_text(format!("{n} events")) }
        }
        self.text(ui, [x, base + 10.0 * s], self.fonts.small, self.dim(), "14 days ago");
        let tw = self.measure(ui, self.fonts.small, "Today")[0];
        self.text(ui, [x + w - tw, base + 10.0 * s], self.fonts.small, self.dim(), "Today");
        if max == 0 { self.centered(ui, p[0] + z[0] / 2.0, (top + base) / 2.0 - 10.0 * s, self.fonts.body, self.dim(), "No events yet"); }
    }
}
