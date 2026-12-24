//! Borealis design system: theme, glass, widgets, window chrome, dialogs and notifications.
use crate::backend::*;
use crate::gfx::{TEX_BLUR, TEX_LOGO};
use borealis_core::*;
use borealis_quarantine as quarantine;
use imgui::{Condition, FontId, ListClipper, StyleColor, StyleVar, Ui, WindowFlags};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

pub type C = [f32; 4];
pub type P = [f32; 2];
const fn hex(v: u32) -> C { [((v >> 16) & 255) as f32 / 255.0, ((v >> 8) & 255) as f32 / 255.0, (v & 255) as f32 / 255.0, 1.0] }
pub const GREEN: C = hex(0x43EAB0);
pub const BLUE: C = hex(0x42BFFF);
pub const PURPLE: C = hex(0x916CFF);
pub const AMBER: C = hex(0xFFBE55);
pub const RED: C = hex(0xFF5268);
pub fn a(c: C, alpha: f32) -> C { [c[0], c[1], c[2], c[3] * alpha] }
pub fn mix(x: C, y: C, t: f32) -> C { std::array::from_fn(|i| x[i] + (y[i] - x[i]) * t) }

/// Segoe Fluent Icons (Windows 11) / Segoe MDL2 Assets (Windows 10) glyphs, read from Windows' own fonts.
pub mod ic {
    pub const HOME: &str = "\u{E80F}"; pub const SCAN: &str = "\u{E721}"; pub const FOLDER: &str = "\u{E8B7}";
    pub const SHIELD: &str = "\u{EA18}"; pub const CHIP: &str = "\u{E950}";
    pub const LOCK: &str = "\u{E72E}"; pub const BOX: &str = "\u{E7BA}"; pub const HISTORY: &str = "\u{E81C}";
    pub const GLOBE: &str = "\u{E774}"; pub const UPDATE: &str = "\u{E895}"; pub const GEAR: &str = "\u{E713}"; pub const BELL: &str = "\u{EA8F}";
    pub const MENU: &str = "\u{E700}"; pub const MIN: &str = "\u{E921}"; pub const MAX: &str = "\u{E922}"; pub const RESTORE: &str = "\u{E923}";
    pub const CLOSE: &str = "\u{E8BB}"; pub const PLAY: &str = "\u{E768}"; pub const PAUSE: &str = "\u{E769}"; pub const STOP: &str = "\u{E71A}";
    pub const FILE: &str = "\u{E8A5}"; pub const INFO: &str = "\u{E946}";
    pub const CHECK: &str = "\u{E73E}"; pub const ADD: &str = "\u{E710}"; pub const SAVE: &str = "\u{E74E}"; pub const DOWNLOAD: &str = "\u{E896}";
}
pub static ICON_RANGES: &[u32] = &[0xE700, 0xE77F, 0xE7A0, 0xE7C0, 0xE80F, 0xE81F, 0xE890, 0xE8C0, 0xE920, 0xE970, 0xEA10, 0xEA20, 0xEA80, 0xEA90, 0xEDA0, 0xEDA8, 0];

#[derive(Clone, Copy)]
pub struct Fonts { pub body: FontId, pub bold: FontId, pub title: FontId, pub huge: FontId, pub small: FontId, pub mono: FontId, pub icon: FontId, pub icon_big: FontId }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(usize)]
pub enum Page { Overview, Smart, Realtime, Exe, Ransomware, Keep, Quarantine, History, Intel, Updates, Settings }
pub const PAGES: [(Page, &str, &str); 11] = [
    (Page::Overview, ic::HOME, "Overview"), (Page::Smart, ic::SCAN, "Smart Scan"),
    (Page::Realtime, ic::SHIELD, "Real-Time Protection"), (Page::Exe, ic::CHIP, "Scanner"),
    (Page::Ransomware, ic::LOCK, "Ransomware Protection"), (Page::Keep, ic::SAVE, "DONT DELETE!"), (Page::Quarantine, ic::BOX, "Quarantine"), (Page::History, ic::HISTORY, "Detection History"),
    (Page::Intel, ic::GLOBE, "Threat Intelligence"), (Page::Updates, ic::UPDATE, "Updates"), (Page::Settings, ic::GEAR, "Settings"),
];

pub struct Toast { pub level: Level, pub title: String, pub body: String, pub time: u64, pub born: Instant, pub closed: bool }

#[derive(Clone, Copy, PartialEq)]
pub enum Choice { Allow, Delete, Quarantine, Leave }

#[derive(Clone)]
pub enum Ask { Alert(Box<Alert>), Background, Delete(quarantine::Item), Restore(quarantine::Item, bool), Quarantine(Vec<FileReport>), Trust(FileReport), Details(quarantine::Item), InstallUpdate }

#[derive(Clone, Copy, PartialEq)]
pub enum WindowCmd { Minimise, Maximise, Close, Quit }

pub struct App {
    pub tx: Tx,
    pub rx: Receiver<Msg>,
    pub fonts: Fonts,
    pub s: f32,
    pub size: P,
    pub maximised: bool,
    pub focused: bool,
    pub time: f32,
    pub prefs: Prefs,
    pub cfg: Config,
    pub page: Page,
    pub page_at: f32,
    pub anims: RefCell<HashMap<String, f32>>,
    pub busy_anim: RefCell<bool>,
    pub scan: Option<Arc<Scan>>,
    pub findings: Vec<FileReport>,
    pub guard: Option<Guard>,
    pub guard_live: bool,
    pub ransom: Option<Guard>,
    pub ransom_live: bool,
    pub items: Vec<quarantine::Item>,
    pub history: Vec<HistoryEntry>,
    pub info: Option<(usize, usize)>,
    pub lab: Option<Box<Lab>>,
    pub lab_busy: bool,
    pub lab_error: Option<String>,
    /// The file being shown, the one being read, and the archives it was opened from.
    pub lab_job: Option<Job>,
    pub lab_next: Option<Job>,
    pub lab_outer: Vec<(Box<Lab>, Job)>,
    pub lab_filter: usize,
    /// The part of the decompiled code being shown.
    pub lab_file: usize,
    /// Flagged downloads the user has not decided about yet.
    pub alerts: std::collections::VecDeque<Box<Alert>>,
    pub lab_password: String,
    pub exe_tab: usize,
    pub search: String,
    pub input_ext: String,
    pub input_domain: String,
    pub toasts: Vec<Toast>,
    pub balloons: Vec<(Level, String, String)>,
    pub bell: bool,
    pub ask: Option<Ask>,
    pub open_ask: bool,
    pub update: Option<borealis_updater::Update>,
    pub update_state: String,
    pub update_busy: bool,
    pub verified: Option<borealis_updater::Verified>,
    pub sys: sysinfo::System,
    pub usage: (f32, f32),
    pub usage_at: Option<Instant>,
    pub tick: Instant,
    pub autostart: bool,
    pub cmds: Vec<WindowCmd>,
}

pub fn ago(t: u64) -> String {
    let d = now().saturating_sub(t);
    match d { 0..=59 => "just now".into(), 60..=3599 => format!("{} min ago", d / 60), 3600..=86399 => format!("{} h ago", d / 3600), _ => format!("{} days ago", d / 86400) }
}
pub fn bytes(n: u64) -> String {
    let f = n as f64;
    if f >= 1e9 { format!("{:.2} GB", f / 1e9) } else if f >= 1e6 { format!("{:.1} MB", f / 1e6) } else if f >= 1e3 { format!("{:.1} KB", f / 1e3) } else { format!("{n} B") }
}
pub fn clock(s: f64) -> String { let s = s as u64; if s >= 3600 { format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60) } else { format!("{:02}:{:02}", s / 60, s % 60) } }
pub fn risk_color(score: u8) -> C { match score { 0..=19 => GREEN, 20..=39 => BLUE, 40..=59 => AMBER, _ => RED } }
pub fn level_color(l: Level) -> C { match l { Level::Good => GREEN, Level::Info => BLUE, Level::Warn => AMBER, Level::Bad => RED } }
pub fn verdict(r: &FileReport) -> &'static str {
    match r.status { Status::ConfirmedMatch => "Known threat", Status::Suspicious => "Suspicious", Status::NotFullyInspected => "Not fully inspected", Status::TrustedByUser => "Trusted by you", Status::NoIndicators => "Nothing suspicious found" }
}

// ------------------------------------------------------------------ widgets
impl App {
    pub fn text_col(&self) -> C { if self.prefs.light { hex(0x142033) } else { hex(0xF0F5FF) } }
    pub fn dim(&self) -> C { if self.prefs.light { hex(0x4F5F78) } else { hex(0x8391A6) } }
    pub fn panel(&self) -> C { if self.prefs.light { hex(0xFFFFFF) } else { hex(0x182535) } }
    pub fn ok_col(&self) -> C { if self.prefs.light { hex(0x0C8F63) } else { GREEN } }
    fn still(&self) -> bool { self.prefs.reduced_motion }

    /// Eases towards `target`; remembers the value between frames.
    pub fn anim(&self, ui: &Ui, id: &str, target: f32) -> f32 {
        let mut m = self.anims.borrow_mut();
        let v = m.entry(id.into()).or_insert(target);
        if self.still() { *v = target } else {
            *v += (target - *v) * (1.0 - (-ui.io().delta_time * (6.0 + 12.0 * self.prefs.animation)).exp());
            if (*v - target).abs() < 0.002 { *v = target } else { *self.busy_anim.borrow_mut() = true }
        }
        *v
    }

    pub fn text(&self, ui: &Ui, p: P, font: FontId, col: C, t: impl AsRef<str>) -> P {
        let _f = ui.push_font(font);
        ui.get_window_draw_list().add_text(p, col, t.as_ref());
        ui.calc_text_size(t.as_ref())
    }
    pub fn measure(&self, ui: &Ui, font: FontId, t: &str) -> P { let _f = ui.push_font(font); ui.calc_text_size(t) }
    pub fn centered(&self, ui: &Ui, cx: f32, y: f32, font: FontId, col: C, t: &str) { let w = self.measure(ui, font, t)[0]; self.text(ui, [(cx - w / 2.0).round(), y], font, col, t); }

    /// Shortens in the middle, so both the drive and the file name stay visible.
    pub fn fit(&self, ui: &Ui, font: FontId, t: &str, w: f32) -> String {
        let t = t.lines().next().unwrap_or("");
        let _f = ui.push_font(font);
        if t.len() < 400 && ui.calc_text_size(t)[0] <= w { return t.into() }
        let c: Vec<char> = t.chars().take(4000).collect();
        let (mut lo, mut hi) = (0, c.len());
        let make = |n: usize| { let head = n / 3; format!("{}...{}", c[..head].iter().collect::<String>(), c[c.len() - (n - head)..].iter().collect::<String>()) };
        while lo < hi { let m = (lo + hi).div_ceil(2); if ui.calc_text_size(make(m))[0] <= w { lo = m } else { hi = m - 1 } }
        make(lo)
    }

    pub fn wrapped(&self, ui: &Ui, p: P, w: f32, font: FontId, col: C, t: &str) -> f32 {
        let _f = ui.push_font(font);
        let _c = ui.push_style_color(StyleColor::Text, col);
        ui.set_cursor_screen_pos(p);
        let x = ui.cursor_pos()[0] + w;
        let _w = ui.push_text_wrap_pos_with_pos(x);
        ui.text(t);
        ui.item_rect_size()[1]
    }

    /// Liquid Glass: blurred northern lights sampled with a slight lens offset, tint, sheen and edge light.
    pub fn glass(&self, ui: &Ui, p: P, z: P, r: f32, glow: C) {
        let s = self.s;
        let q = [p[0] + z[0], p[1] + z[1]];
        let dl = ui.get_window_draw_list();
        if !self.prefs.low_gpu {
            for i in 1..=4 {
                let e = i as f32 * 3.0 * s;
                dl.add_rect([p[0] - e, p[1] - e + 4.0 * s], [q[0] + e, q[1] + e + 4.0 * s], [0.0, 0.0, 0.0, if self.prefs.light { 0.018 } else { 0.05 }]).filled(true).rounding(r + e).build();
            }
            let c = [(p[0] + q[0]) / 2.0, (p[1] + q[1]) / 2.0];
            let uv = |v: P| [((c[0] + (v[0] - c[0]) * 0.90) / self.size[0]).clamp(0.0, 1.0), ((c[1] + (v[1] - c[1]) * 0.90) / self.size[1]).clamp(0.0, 1.0)];
            dl.add_image_rounded(TEX_BLUR, p, q, r).uv_min(uv(p)).uv_max(uv(q)).build();
        }
        let tint = if self.prefs.low_gpu { 0.94 } else { 0.86 - 0.42 * self.prefs.glass };
        dl.add_rect(p, q, a(self.panel(), tint)).filled(true).rounding(r).build();
        let white = |v: f32| [1.0, 1.0, 1.0, if self.prefs.light { (v * 4.0).min(1.0) } else { v }];
        let sheen = (z[1] * 0.45).min(70.0 * s);
        if z[1] > 60.0 * s && z[0] > 2.0 * r {
            dl.add_rect_filled_multicolor([p[0] + r, p[1] + 1.0], [q[0] - r, p[1] + sheen], white(0.045), white(0.045), white(0.0), white(0.0));
        }
        dl.add_rect(p, q, if self.prefs.light { [0.1, 0.2, 0.35, 0.12] } else { white(0.085) }).rounding(r).build();
        dl.add_line([p[0] + r, p[1] + 0.5], [q[0] - r, p[1] + 0.5], white(0.20)).build();
        if glow[3] > 0.0 {
            for i in 0..3 { dl.add_rect([p[0] - i as f32, p[1] - i as f32], [q[0] + i as f32, q[1] + i as f32], a(glow, 0.5 / (1.0 + i as f32 * 1.6))).rounding(r + i as f32).build() }
        }
    }
    pub fn card(&self, ui: &Ui, p: P, z: P) { self.glass(ui, p, z, 16.0 * self.s, [0.0; 4]) }

    /// `accent` alpha 0 makes a quiet glass button.
    pub fn button_at(&self, ui: &Ui, id: &str, p: P, z: P, icon: &str, label: &str, accent: C, enabled: bool) -> bool {
        let s = self.s;
        ui.set_cursor_screen_pos(p);
        let clicked = ui.invisible_button(id, z) && enabled;
        let (hov, act) = (ui.is_item_hovered() && enabled, ui.is_item_active() && enabled);
        let h = self.anim(ui, id, if act { 0.6 } else if hov { 1.0 } else { 0.0 });
        let press = if act { s } else { 0.0 };
        let (p, q) = ([p[0] + press, p[1] + press], [p[0] + z[0] - press, p[1] + z[1] - press]);
        let solid = accent[3] > 0.0;
        let fade = if enabled { 1.0 } else { 0.4 };
        let r = (z[1] / 2.0).min(12.0 * s);
        {
            let dl = ui.get_window_draw_list();
            if solid && enabled { for i in 1..=3 { let e = i as f32 * 2.5 * s; dl.add_rect([p[0] - e, p[1] - e], [q[0] + e, q[1] + e], a(accent, 0.05 + 0.07 * h)).filled(true).rounding(r + e).build() } }
            let fill = if solid { a(mix(accent, [1.0; 4], 0.14 * h), 0.94 * fade) } else { a(self.text_col(), (0.06 + 0.09 * h) * fade) };
            dl.add_rect(p, q, fill).filled(true).rounding(r).build();
            dl.add_rect(p, q, [1.0, 1.0, 1.0, (0.10 + 0.16 * h) * fade]).rounding(r).build();
        }
        let col = a(if solid { hex(0x07131C) } else { self.text_col() }, fade);
        let (tw, iw) = (self.measure(ui, self.fonts.bold, label), if icon.is_empty() { [0.0; 2] } else { self.measure(ui, self.fonts.icon, icon) });
        let gap = if icon.is_empty() || label.is_empty() { 0.0 } else { 8.0 * s };
        let x = (p[0] + q[0] - tw[0] - iw[0] - gap) / 2.0;
        let cy = (p[1] + q[1]) / 2.0;
        if !icon.is_empty() { self.text(ui, [x.round(), (cy - iw[1] / 2.0).round()], self.fonts.icon, col, icon); }
        self.text(ui, [(x + iw[0] + gap).round(), (cy - tw[1] / 2.0).round()], self.fonts.bold, col, label);
        clicked
    }
    pub fn button_width(&self, ui: &Ui, icon: &str, label: &str) -> f32 { self.measure(ui, self.fonts.bold, label)[0] + if icon.is_empty() { 0.0 } else { 26.0 * self.s } + 34.0 * self.s }

    pub fn tip(&self, ui: &Ui, t: &str) {
        if !ui.is_item_hovered() { return }
        let _p = ui.push_style_var(StyleVar::WindowPadding([12.0 * self.s, 8.0 * self.s]));
        let _r = ui.push_style_var(StyleVar::PopupRounding(10.0 * self.s));
        ui.tooltip(|| { let _w = ui.push_text_wrap_pos_with_pos(360.0 * self.s); ui.text(t) });
    }

    pub fn toggle(&self, ui: &Ui, id: &str, p: P, v: &mut bool) -> bool {
        let s = self.s;
        ui.set_cursor_screen_pos(p);
        let hit = ui.invisible_button(id, [46.0 * s, 26.0 * s]);
        if hit { *v = !*v }
        let t = self.anim(ui, id, if *v { 1.0 } else { 0.0 });
        let dl = ui.get_window_draw_list();
        dl.add_rect(p, [p[0] + 46.0 * s, p[1] + 26.0 * s], mix(a(self.dim(), 0.35), a(self.ok_col(), 0.95), t)).filled(true).rounding(13.0 * s).build();
        let c = [p[0] + (13.0 + 20.0 * t) * s, p[1] + 13.0 * s];
        dl.add_circle(c, 11.5 * s, a(self.ok_col(), 0.25 * t)).filled(true).build();
        dl.add_circle(c, 9.5 * s, [1.0; 4]).filled(true).num_segments(28).build();
        hit
    }

    /// Returns true when the user lets go, so settings are saved once per drag.
    pub fn slider(&self, ui: &Ui, id: &str, p: P, w: f32, v: &mut f32, min: f32, max: f32) -> bool {
        let s = self.s;
        ui.set_cursor_screen_pos(p);
        ui.invisible_button(id, [w, 26.0 * s]);
        if ui.is_item_active() { *v = min + ((ui.io().mouse_pos[0] - p[0]) / w).clamp(0.0, 1.0) * (max - min) }
        let done = ui.is_item_deactivated();
        let h = self.anim(ui, id, if ui.is_item_hovered() || ui.is_item_active() { 1.0 } else { 0.0 });
        let x = p[0] + w * ((*v - min) / (max - min)).clamp(0.0, 1.0);
        let y = p[1] + 13.0 * s;
        let dl = ui.get_window_draw_list();
        dl.add_rect([p[0], y - 2.5 * s], [p[0] + w, y + 2.5 * s], a(self.dim(), 0.3)).filled(true).rounding(3.0 * s).build();
        if x > p[0] + 1.0 { dl.add_rect_filled_multicolor([p[0], y - 2.5 * s], [x, y + 2.5 * s], BLUE, GREEN, GREEN, BLUE) }
        dl.add_circle([x, y], (8.0 + 6.0 * h) * s, a(GREEN, 0.18)).filled(true).build();
        dl.add_circle([x, y], 8.0 * s, [1.0; 4]).filled(true).num_segments(24).build();
        done
    }

    pub fn tabs(&self, ui: &Ui, id: &str, p: P, labels: &[&str], sel: &mut usize) -> f32 {
        let s = self.s;
        let mut x = p[0];
        for (i, l) in labels.iter().enumerate() {
            let w = self.measure(ui, self.fonts.body, l)[0] + 24.0 * s;
            ui.set_cursor_screen_pos([x, p[1]]);
            let key = format!("{id}{i}");
            if ui.invisible_button(&key, [w, 32.0 * s]) { *sel = i }
            let t = self.anim(ui, &key, if *sel == i { 1.0 } else if ui.is_item_hovered() { 0.4 } else { 0.0 });
            ui.get_window_draw_list().add_rect([x, p[1]], [x + w, p[1] + 32.0 * s], a(GREEN, 0.17 * t)).filled(true).rounding(10.0 * s).build();
            self.text(ui, [x + 12.0 * s, p[1] + 6.0 * s], self.fonts.body, mix(self.dim(), self.text_col(), t), l);
            x += w + 4.0 * s;
        }
        x - p[0]
    }

    pub fn field(&self, ui: &Ui, id: &str, p: P, w: f32, hint: &str, v: &mut String, secret: bool) -> bool {
        ui.set_cursor_screen_pos(p);
        ui.set_next_item_width(w);
        ui.input_text(format!("##{id}"), v).hint(hint).password(secret).enter_returns_true(true).build()
    }

    /// A scrolling list that only draws visible rows.
    pub fn rows(&self, ui: &Ui, id: &str, p: P, z: P, n: usize, h: f32, mut draw: impl FnMut(usize, P, f32)) {
        ui.set_cursor_screen_pos(p);
        ui.child_window(id).size(z).build(|| {
            let (x, w) = (ui.cursor_screen_pos()[0], ui.content_region_avail()[0]);
            let clip = ListClipper::new(n as i32).items_height(h).begin(ui);
            for i in clip.iter() {
                let y = ui.cursor_screen_pos()[1];
                draw(i as usize, [x, y], w);
                ui.set_cursor_screen_pos([x, y]);
                ui.dummy([w, h]);
            }
        });
    }
    pub fn row_back(&self, ui: &Ui, p: P, w: f32, h: f32, selected: bool) {
        let hov = ui.is_mouse_hovering_rect(p, [p[0] + w, p[1] + h]) && ui.is_window_hovered();
        let c = if selected { a(GREEN, 0.14) } else { a(self.text_col(), if hov { 0.07 } else { 0.03 }) };
        ui.get_window_draw_list().add_rect([p[0], p[1] + 1.0], [p[0] + w - 6.0 * self.s, p[1] + h - 2.0], c).filled(true).rounding(9.0 * self.s).build();
    }
    pub fn pill(&self, ui: &Ui, p: P, col: C, t: &str) -> f32 {
        let z = self.measure(ui, self.fonts.small, t);
        let s = self.s;
        ui.get_window_draw_list().add_rect(p, [p[0] + z[0] + 16.0 * s, p[1] + 22.0 * s], a(col, 0.18)).filled(true).rounding(11.0 * s).build();
        let c = if self.prefs.light { mix(col, hex(0x101827), 0.45) } else { col };
        self.text(ui, [p[0] + 8.0 * s, p[1] + (22.0 * s - z[1]) / 2.0], self.fonts.small, c, t);
        z[0] + 16.0 * s
    }
    pub fn empty(&self, ui: &Ui, p: P, z: P, icon: &str, title: &str, body: &str) {
        let (cx, cy) = (p[0] + z[0] / 2.0, p[1] + z[1] / 2.0 - 40.0 * self.s);
        self.centered(ui, cx, cy - 30.0 * self.s, self.fonts.icon_big, a(self.ok_col(), 0.8), icon);
        self.centered(ui, cx, cy + 24.0 * self.s, self.fonts.bold, self.text_col(), title);
        let t = self.fit(ui, self.fonts.body, body, z[0] - 40.0 * self.s);
        self.centered(ui, cx, cy + 50.0 * self.s, self.fonts.body, self.dim(), &t);
    }

    pub fn arc(&self, ui: &Ui, c: P, r: f32, from: f32, to: f32, c0: C, c1: C, thick: f32) {
        let n = ((to - from).abs() * r / (5.0 * self.s)).ceil().clamp(2.0, 180.0) as usize;
        let at = |i: usize| { let t = from + (to - from) * i as f32 / n as f32; [c[0] + t.cos() * r, c[1] + t.sin() * r] };
        let dl = ui.get_window_draw_list();
        for i in 0..n { dl.add_line(at(i), at(i + 1), mix(c0, c1, i as f32 / n as f32)).thickness(thick).build() }
    }

    /// The protection shield. Its colour is decided by the caller from real module state.
    pub fn shield(&self, ui: &Ui, c: P, r: f32, col: C, mark: &str) {
        let t = if self.still() { 0.0 } else { self.time };
        let tilt = (t * 0.8).sin() * 0.10;
        for i in 0..7 { ui.get_window_draw_list().add_circle(c, r * (1.0 + 0.11 * i as f32) + (t * 1.4).sin() * 3.0 * self.s, a(col, 0.030)).filled(true).num_segments(64).build() }
        self.arc(ui, c, r * 1.32, t * 0.35, t * 0.35 + 2.4, a(GREEN, 0.0), a(col, 0.8), 2.5 * self.s);
        self.arc(ui, c, r * 1.32, t * 0.35 + 3.14, t * 0.35 + 5.4, a(PURPLE, 0.0), a(BLUE, 0.7), 2.5 * self.s);
        self.arc(ui, c, r * 1.48, -t * 0.22, -t * 0.22 + 1.6, a(BLUE, 0.0), a(PURPLE, 0.5), 1.5 * self.s);
        let half = |side: f32, k: f32| -> Vec<P> {
            let pts = [(0.0, -1.0), (0.30, -0.84), (0.60, -0.74), (0.80, -0.70), (0.80, -0.10), (0.72, 0.28), (0.52, 0.62), (0.26, 0.86), (0.0, 1.0)];
            pts.iter().map(|(x, y)| [c[0] + x * side * r * k * (1.0 + tilt * side), c[1] + y * r * k]).collect()
        };
        let deep = if self.prefs.light { hex(0xE4F3F1) } else { hex(0x0B1A26) };
        let dl = ui.get_window_draw_list();
        for (k, l, rr) in [(1.0, a(col, 1.0), a(mix(col, deep, 0.35), 1.0)), (0.91, mix(deep, col, 0.34), mix(deep, col, 0.16))] {
            dl.add_polyline(half(-1.0, k), l).filled(true).build();
            dl.add_polyline(half(1.0, k), rr).filled(true).build();
        }
        let y = c[1] - r * 0.60;
        dl.add_line([c[0] - r * 0.60 * (1.0 - tilt), y], [c[0] - r * 0.60 * (1.0 - tilt), y + r * 0.5], [1.0, 1.0, 1.0, 0.35]).thickness(3.0 * self.s).build();
        drop(dl);
        let z = self.measure(ui, self.fonts.huge, mark);
        if mark == "ok" {
            let dl = ui.get_window_draw_list();
            let p = [[c[0] - r * 0.30, c[1] + r * 0.02], [c[0] - r * 0.07, c[1] + r * 0.26], [c[0] + r * 0.34, c[1] - r * 0.24]];
            for (w, k) in [(16.0, 0.16), (7.5, 1.0)] { dl.add_line(p[0], p[1], a(col, k)).thickness(w * self.s).build(); dl.add_line(p[1], p[2], a(col, k)).thickness(w * self.s).build() }
            dl.add_circle(p[1], 3.7 * self.s, col).filled(true).build();
        } else { self.text(ui, [c[0] - z[0] / 2.0, c[1] - z[1] / 2.0], self.fonts.huge, col, mark); }
    }

    pub fn logo(&self, ui: &Ui, p: P, z: f32) {
        let f = if self.still() || self.prefs.low_gpu { 12 } else { (self.time * 16.0) as usize % 50 };
        let (u, v) = ((f % 8) as f32 / 8.0, (f / 8) as f32 / 7.0);
        ui.get_window_draw_list().add_image_rounded(TEX_LOGO, p, [p[0] + z, p[1] + z], z * 0.24).uv_min([u + 0.001, v + 0.001]).uv_max([u + 0.124, v + 1.0 / 7.0 - 0.001]).build();
    }

    pub fn go(&mut self, p: Page) { if self.page != p { self.page = p; self.page_at = self.time; self.search.clear() } }
    pub fn save(&mut self) { if let Err(e) = self.prefs.save() { self.toast(Level::Bad, "Settings were not saved", format!("{e:#}")) } }
    /// Changes the shared engine settings from the latest version on disk, so nothing else is overwritten.
    pub fn edit_config(&mut self, change: impl FnOnce(&mut Config)) {
        let r = Config::load().and_then(|mut c| { change(&mut c); c.save()?; Ok(c) });
        match r { Ok(c) => self.cfg = c, Err(e) => self.toast(Level::Bad, "Settings were not saved", format!("{e:#}")) }
    }
    pub fn toast(&mut self, level: Level, title: &str, body: String) {
        if self.toasts.len() > 100 { self.toasts.remove(0); }
        self.toasts.push(Toast { level, title: title.into(), body: body.clone(), time: now(), born: Instant::now(), closed: false });
        let quiet = !self.prefs.notifications || (self.prefs.gaming && level != Level::Bad);
        if quiet { self.toasts.last_mut().unwrap().closed = true } else if !self.focused { self.balloons.push((level, title.into(), body)) }
    }
    pub fn refresh(&mut self) {
        match quarantine::list() { Ok(mut l) => { l.sort_by(|a, b| b.time.cmp(&a.time)); self.items = l } Err(e) => self.toast(Level::Warn, "Quarantine could not be read", format!("{e:#}")) }
        self.history = history().unwrap_or_default();
    }
    pub fn scanning(&self) -> bool { self.scan.as_ref().is_some_and(|s| !s.done.load(Relaxed)) }
    pub fn begin_scan(&mut self, name: &str, t: Targets) {
        if self.scanning() { return self.toast(Level::Info, "A scan is already running", "Cancel it first, or wait for it to finish.".into()) }
        self.scan = Some(start_scan(name, t, &self.prefs, self.tx.clone()));
        self.go(Page::Smart)
    }
    pub fn open_file(&mut self, p: &std::path::Path) { self.open_job(Job { path: p.into(), inside: vec![], password: None }) }
    pub fn open_job(&mut self, job: Job) {
        if self.lab_busy { return }
        self.lab_busy = true;
        self.lab_error = None;
        self.lab_next = Some(job.clone());
        analyze(job, self.tx.clone());
    }
    /// Opens a file from the list of files inside the current one.
    pub fn open_inside(&mut self, index: usize) {
        let (Some(l), Some(mut job)) = (&self.lab, self.lab_job.clone()) else { return };
        let Some(m) = l.report.members.get(index) else { return };
        if m.sha256.is_empty() { let n = m.path.clone(); return self.toast(Level::Warn, "This file could not be read", n) }
        job.inside.push((index, m.path.clone()));
        self.open_job(job);
    }
    pub fn back(&mut self) {
        if self.lab_busy { return }
        if let Some((l, j)) = self.lab_outer.pop() { (self.lab, self.lab_job, self.exe_tab) = (Some(l), Some(j), 0); self.lab_file = 0; self.search.clear() }
    }
    fn lab_opened(&mut self, l: Box<Lab>) {
        let next = self.lab_next.take();
        let deeper = next.as_ref().zip(self.lab_job.as_ref()).is_some_and(|(n, j)| n.path == j.path && n.inside.len() > j.inside.len());
        // The same file again, now with a password: the way back stays.
        let again = next.as_ref().zip(self.lab_job.as_ref()).is_some_and(|(n, j)| n.path == j.path && n.inside.len() == j.inside.len() && n.password != j.password);
        match (self.lab.take(), self.lab_job.take()) { (Some(l), Some(j)) if deeper => self.lab_outer.push((l, j)), _ if again => {} _ => { self.lab_outer.clear(); self.lab_filter = 0 } }
        // Start at the class that holds the start of the program.
        self.lab_file = l.pseudo.iter().position(|t| t.trim() == "// The program starts here.").and_then(|i| l.files.iter().position(|f| (f.from..f.to).contains(&i))).unwrap_or(0);
        let code = deeper && !l.report.is_threat();
        (self.lab, self.lab_job, self.exe_tab) = (Some(l), next, 0);
        // A file picked from the list shows its code at once, unless it is a threat.
        if code { self.exe_tab = self.lab_tabs().iter().position(|t| matches!(t, crate::pages::Tab::Text | crate::pages::Tab::Decompiled) && self.lab.as_ref().is_some_and(|l| !l.text.is_empty() || !l.pseudo.is_empty())).unwrap_or(0) }
        self.search.clear();
        self.lab_password.clear();
    }
    /// Puts files and folders on the DONT DELETE! list.
    pub fn add_keep(&mut self, paths: Vec<PathBuf>) {
        let before = self.cfg.keep.len();
        self.edit_config(|c| for p in paths { if !c.keep.contains(&p) { c.keep.push(p) } });
        let n = self.cfg.keep.len().saturating_sub(before);
        if n > 0 { self.toast(Level::Good, "Added to DONT DELETE!", format!("{n} added. Borealis will not move or delete them.")) }
    }
    pub fn dropped(&mut self, paths: Vec<PathBuf>) {
        if self.page == Page::Keep { self.add_keep(paths) } else if self.page == Page::Exe && paths[0].is_file() { self.open_file(&paths[0]) } else { self.begin_scan("File scan", Targets::Paths(paths)) }
    }
    pub fn set_protection(&mut self, on: bool) {
        self.edit_config(|c| c.downloads.enabled = on);
        self.guard = None;
        self.guard_live = false;
        if on { self.guard = Some(start_protection(self.tx.clone())) } else { self.toast(Level::Warn, "Protection is off", "New downloads are no longer checked.".into()) }
    }
    pub fn set_ransomware(&mut self, on: bool) {
        self.prefs.ransomware = on;
        self.ransom = None;
        self.ransom_live = false;
        if on { self.ransom = Some(start_ransomware(self.prefs.protected.clone(), self.tx.clone())) }
        self.save();
    }
    pub fn check_updates(&mut self) {
        if self.update_busy { return }
        self.update_busy = true;
        self.update_state = "Checking GitHub...".into();
        self.prefs.last_update_check = now();
        self.save();
        let tx = self.tx.clone();
        std::thread::spawn(move || { let _ = tx.send(Msg::Update(borealis_updater::check(env!("CARGO_PKG_VERSION")).map_err(|e| format!("{e:#}")))); });
    }

    pub fn poll(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Toast(l, t, b) => self.toast(l, &t, b),
                Msg::Changed => self.refresh(),
                Msg::Alert(a) => self.alerts.push_back(a),
                Msg::Protection(v) => self.guard_live = v && self.guard.is_some(),
                Msg::Ransomware(v) => self.ransom_live = v && self.ransom.is_some(),
                Msg::Info { rules, hashes } => self.info = Some((rules, hashes)),
                Msg::Lab(r) => { self.lab_busy = false; match r { Ok(l) => self.lab_opened(l), Err(e) => { self.lab_error = Some(e.clone()); self.toast(Level::Warn, "The file could not be scanned", e) } } }
                Msg::Update(r) => { self.update_busy = false; self.update_state = match r { Ok(Some(u)) => { let t = format!("Version {} is available ({})", u.version, bytes(u.size)); self.toast(Level::Info, "Update available", t.clone()); self.update = Some(u); t } Ok(None) => "You have the latest version.".into(), Err(e) => format!("Could not check: {e}") } }
                Msg::UpdateReady(r) => { self.update_busy = false; match r { Ok(v) => { self.verified = Some(v); self.update_state = "Downloaded, and the signature is valid.".into(); self.question(Ask::InstallUpdate) } Err(e) => self.update_state = format!("Not installed: {e}") } }
                Msg::ScanDone => self.scan_done(),
                Msg::Picked(k, p) => self.picked(k, p),
            }
        }
        if self.tick.elapsed() > Duration::from_secs(20) {
            self.tick = Instant::now();
            let period = [0, 86_400, 604_800, 2_592_000][self.prefs.schedule.min(3)];
            if period > 0 && !self.prefs.gaming && !self.scanning() && now().saturating_sub(self.prefs.last_scan.as_ref().map_or(0, |l| l.time)) > period { self.begin_scan("Scheduled scan", Targets::Quick) }
            if self.prefs.update_check && now().saturating_sub(self.prefs.last_update_check) > 86_400 { self.check_updates() }
        }
        if self.usage_at.is_none_or(|t| t.elapsed() > Duration::from_millis(1500)) {
            self.usage_at = Some(Instant::now());
            let _ = self.sys.refresh_cpu_usage();
            let _ = self.sys.refresh_memory();
            self.usage = (self.sys.global_cpu_usage(), self.sys.used_memory() as f32 / self.sys.total_memory().max(1) as f32 * 100.0);
        }
    }
    fn scan_done(&mut self) {
        let Some(s) = self.scan.clone() else { return };
        self.findings = s.found.lock().unwrap().clone();
        let (files, found, cancelled) = (s.files.load(Relaxed), self.findings.len() as u64, s.cancel.load(Relaxed));
        self.prefs.total_files += files;
        self.prefs.total_threats += found;
        if s.failure.lock().unwrap().is_none() { self.prefs.last_scan = Some(LastScan { time: now(), name: s.name.clone(), files, found, seconds: s.seconds(), cancelled }) }
        self.save();
        self.refresh();
        if let Some(e) = s.failure.lock().unwrap().clone() { return self.toast(Level::Bad, "The scan failed", e) }
        if cancelled { self.toast(Level::Info, "Scan cancelled", format!("{files} files were checked.")) }
        else if found > 0 { self.toast(Level::Bad, "Scan found something", format!("{found} of {files} files need your attention.")) }
        else if files == 0 { self.toast(Level::Info, "Nothing was scanned", "There were no files that could be checked.".into()) }
        else { self.toast(Level::Good, "Scan completed", format!("{files} files checked. Nothing suspicious was found.")) }
    }
    fn picked(&mut self, k: Pick, p: Vec<PathBuf>) {
        let Some(first) = p.first().cloned() else { return };
        match k {
            Pick::Exe => self.open_file(&first),
            Pick::KeepFiles | Pick::KeepFolder => self.add_keep(p),
            Pick::Exclusion => { if !self.prefs.exclusions.contains(&first) { self.prefs.exclusions.push(first) } self.save() }
            Pick::Protected => { if !self.prefs.protected.contains(&first) { self.prefs.protected.push(first) } let on = self.prefs.ransomware; self.set_ransomware(on) }
            Pick::Watch => { self.edit_config(|c| { let mut f = c.downloads.watched(); if !f.contains(&first) { f.push(first) } c.downloads.folders = f }); if self.cfg.downloads.enabled { self.set_protection(true) } }
            Pick::Code => {
                let Some(l) = &self.lab else { return };
                let (files, lines, native, name, tx) = (l.files.clone(), l.pseudo.clone(), l.language == "native", crate::pages::name_of(&l.report.path).to_string(), self.tx.clone());
                std::thread::spawn(move || {
                    let _ = tx.send(match save_code(&first, &name, native, &files, &lines) {
                        Ok((p, n)) => Msg::Toast(Level::Good, "Code saved".into(), format!("{n} file(s) in {}", p.display())),
                        Err(e) => Msg::Toast(Level::Bad, "The code was not saved".into(), format!("{e:#}")),
                    });
                });
            }
            Pick::Report => {
                let Some(l) = &self.lab else { return };
                let r = if first.extension().is_some_and(|e| e.eq_ignore_ascii_case("html")) { Ok(crate::pages::html_report(l).into_bytes()) } else { serde_json::to_vec_pretty(&**l).map_err(anyhow::Error::from) };
                match r.and_then(|b| Ok(std::fs::write(&first, b)?)) { Ok(()) => self.toast(Level::Good, "Report saved", first.display().to_string()), Err(e) => self.toast(Level::Bad, "Report not saved", format!("{e:#}")) }
            }
        }
    }
    pub fn pick(&self, k: Pick) {
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let d = rfd::FileDialog::new();
            let p = match &k {
                Pick::KeepFiles => d.pick_files().unwrap_or_default(),
                Pick::KeepFolder => d.pick_folders().unwrap_or_default(),
                Pick::Exclusion | Pick::Protected | Pick::Watch | Pick::Code => d.pick_folder().into_iter().collect(),
                Pick::Report => d.add_filter("Web page", &["html"]).add_filter("JSON", &["json"]).set_file_name("borealis-report.html").save_file().into_iter().collect(),
                Pick::Exe => d.add_filter("Programs, archives and scripts", &["exe", "dll", "sys", "scr", "ocx", "cpl", "com", "msi", "zip", "rar", "7z", "tar", "gz", "tgz", "xz", "bz2", "cab", "jar", "class", "apk", "docx", "docm", "xlsx", "xlsm", "pptx", "bat", "cmd", "ps1", "js", "vbs", "hta", "wsf", "py"]).add_filter("All files", &["*"]).pick_file().into_iter().collect(),
            };
            let _ = tx.send(Msg::Picked(k, p));
        });
    }
    /// What the user chose for a flagged download.
    pub fn decide(&mut self, al: &Alert, c: Choice) {
        let item = al.item.as_ref().map(|id| quarantine::get(id));
        match (c, item) {
            (Choice::Leave, _) | (Choice::Quarantine, Some(_)) => {}
            (Choice::Allow, Some(Ok(i))) => self.confirm(Ask::Restore(i, true)),
            (Choice::Delete, Some(Ok(i))) => self.confirm(Ask::Delete(i)),
            (_, Some(Err(e))) => self.toast(Level::Bad, "The file is no longer in quarantine", format!("{e:#}")),
            (Choice::Allow, None) => self.confirm(Ask::Trust(al.report.clone())),
            (_, None) => self.confirm(Ask::Quarantine(vec![al.report.clone()])),
        }
    }
    fn alert_dialog(&mut self, ui: &Ui, al: &Alert) {
        let s = self.s;
        let blocked = al.item.is_some();
        let known = al.report.status == Status::ConfirmedMatch;
        let z = [600.0 * s, 430.0 * s];
        unsafe {
            // SAFETY: plain setters on the current Dear ImGui context, called between new_frame and render.
            imgui::sys::igSetNextWindowPos(imgui::sys::ImVec2 { x: (self.size[0] - z[0]) / 2.0, y: (self.size[1] - z[1]) / 2.0 }, 1, imgui::sys::ImVec2 { x: 0.0, y: 0.0 });
            imgui::sys::igSetNextWindowSize(imgui::sys::ImVec2 { x: z[0], y: z[1] }, 1);
        }
        let _c = ui.push_style_color(StyleColor::PopupBg, [0.0; 4]);
        let _p = ui.push_style_var(StyleVar::WindowPadding([0.0; 2]));
        let _b = ui.push_style_var(StyleVar::PopupBorderSize(0.0));
        let mut choice = None;
        ui.modal_popup_config("ask").title_bar(false).resizable(false).movable(false).build(|| {
            let p = ui.window_pos();
            let col = if known { RED } else { AMBER };
            ui.get_window_draw_list().add_rect(p, [p[0] + z[0], p[1] + z[1]], self.panel()).filled(true).rounding(18.0 * s).build();
            self.glass(ui, p, z, 18.0 * s, a(col, 0.5));
            let (x, w) = (p[0] + 26.0 * s, z[0] - 52.0 * s);
            self.text(ui, [x, p[1] + 20.0 * s], self.fonts.title, self.text_col(), if blocked { "Download blocked" } else { "Suspicious download" });
            let name = self.fit(ui, self.fonts.bold, crate::pages::name_of(&al.report.path), w);
            self.text(ui, [x, p[1] + 62.0 * s], self.fonts.bold, self.text_col(), name);
            let from = al.source.as_ref().map_or(al.report.path.clone(), |h| format!("Downloaded from {h}"));
            let from = self.fit(ui, self.fonts.small, &from, w);
            self.text(ui, [x, p[1] + 88.0 * s], self.fonts.small, self.dim(), from);
            self.pill(ui, [x, p[1] + 114.0 * s], col, if known { "Known threat" } else { "Suspicious, not proven" });
            let mut found: Vec<&Evidence> = al.report.evidence.iter().chain(al.report.members.iter().flat_map(|m| &m.evidence)).filter(|e| e.kind != EvidenceKind::Limitation).collect();
            found.sort_by_key(|e| std::cmp::Reverse(e.weight));
            let mut t = format!("Reason: {}.\n", al.reason);
            for e in found.iter().take(3) { t += &format!("\n- {}: {}", e.name, e.detail.chars().take(120).collect::<String>()) }
            if found.len() > 3 { t += &format!("\n- and {} more", found.len() - 3) }
            t += if blocked { "\n\nThe file is locked away in quarantine and cannot run." } else { "\n\nThe file is still there. Do not open it if you do not trust it." };
            self.wrapped(ui, [x, p[1] + 150.0 * s], w, self.fonts.body, self.dim(), &t);
            let y = p[1] + z[1] - 60.0 * s;
            if !self.alerts.is_empty() {
                let t = format!("{} more waiting", self.alerts.len());
                let tw = self.measure(ui, self.fonts.small, &t)[0];
                self.text(ui, [p[0] + z[0] - tw - 26.0 * s, p[1] + 28.0 * s], self.fonts.small, self.dim(), t);
            }
            let bw = (w - 20.0 * s) / 3.0;
            let list = if blocked { [("Always allow it", AMBER, Choice::Allow), ("Delete it", RED, Choice::Delete), ("Keep it blocked", GREEN, Choice::Quarantine)] }
                else { [("Always allow it", AMBER, Choice::Allow), ("Decide later", [0.0; 4], Choice::Leave), ("Quarantine", GREEN, Choice::Quarantine)] };
            for (i, (t, c, what)) in list.iter().enumerate() {
                if self.button_at(ui, &format!("alert{i}"), [x + i as f32 * (bw + 10.0 * s), y], [bw, 38.0 * s], "", t, *c, true) { choice = Some(*what) }
            }
            if ui.is_key_pressed(imgui::Key::Escape) { choice = Some(Choice::Leave) }
            if choice.is_some() { ui.close_current_popup() }
        });
        if let Some(c) = choice { self.ask = None; self.decide(al, c) }
    }
    pub fn question(&mut self, q: Ask) { self.ask = Some(q); self.open_ask = true }

    pub fn confirm(&mut self, q: Ask) {
        match q {
            Ask::Delete(i) => match quarantine::delete(&i.id) { Ok(()) => self.toast(Level::Info, "Deleted permanently", i.original_path.display().to_string()), Err(e) => self.toast(Level::Bad, "Not deleted", format!("{e:#}")) },
            Ask::Restore(i, trust) => {
                // Trust first, or live protection would take the file straight back.
                if trust { self.edit_config(|c| c.trust(&i.sha256, &i.original_path.display().to_string())) }
                match quarantine::restore(&i.id) { Ok(_) => self.toast(Level::Info, "Restored", i.original_path.display().to_string()), Err(e) => self.toast(Level::Bad, "Not restored", format!("{e:#}")) }
            }
            Ask::Quarantine(l) => {
                let (mut ok, mut bad) = (0, vec![]);
                for r in &l { match quarantine::add(r, &r.evidence.first().map_or("chosen by you".into(), |e| e.name.clone())) { Ok(_) => { ok += 1; let _ = log_event("quarantined", r, "chosen by you"); self.findings.retain(|f| f.path != r.path) } Err(e) => bad.push(format!("{e:#}")) } }
                if ok > 0 { self.toast(Level::Good, "Quarantine completed", format!("{ok} file(s) are encrypted and can no longer run.")) }
                if let Some(e) = bad.first() { self.toast(Level::Bad, &format!("{} file(s) could not be moved", bad.len()), e.clone()) }
            }
            Ask::Alert(_) => {}
            Ask::Background => match set_start_with_windows(true) { Ok(()) => { self.autostart = true; self.toast(Level::Good, "Background protection is ready", "Borealis starts with Windows and checks new downloads.".into()) } Err(e) => self.toast(Level::Bad, "Windows did not accept the change", format!("{e:#}")) },
            Ask::Trust(r) => { self.edit_config(|c| c.trust(&r.sha256, &r.path)); self.findings.retain(|f| f.sha256 != r.sha256) }
            Ask::InstallUpdate => if let Some(v) = self.verified.take() { crate::mark_closed(); match borealis_updater::launch(v) { Ok(()) => self.cmds.push(WindowCmd::Quit), Err(e) => { crate::mark_running(); self.toast(Level::Bad, "The update did not start", format!("{e:#}")) } } },
            Ask::Details(_) => {}
        }
        self.refresh();
    }

    // -------------------------------------------------------------- frame
    pub fn draw(&mut self, ui: &Ui) {
        let s = self.s;
        let (tb, sb) = (46.0 * s, 28.0 * s);
        let side = self.anim(ui, "sidebar", if self.prefs.collapsed { 68.0 } else { 236.0 }) * s;
        let flags = WindowFlags::NO_DECORATION | WindowFlags::NO_MOVE | WindowFlags::NO_BACKGROUND | WindowFlags::NO_BRING_TO_FRONT_ON_FOCUS | WindowFlags::NO_SAVED_SETTINGS;
        let _pad = ui.push_style_var(StyleVar::WindowPadding([0.0; 2]));
        let _bord = ui.push_style_var(StyleVar::WindowBorderSize(0.0));
        ui.window("main").position([0.0; 2], Condition::Always).size(self.size, Condition::Always).flags(flags).build(|| {
            self.titlebar(ui, tb);
            self.sidebar(ui, [12.0 * s, tb + 4.0 * s], [side, self.size[1] - tb - sb - 8.0 * s]);
            let x = side + 32.0 * s;
            let z = [self.size[0] - x - 8.0 * s, self.size[1] - tb - sb];
            let t = if self.prefs.reduced_motion { 1.0 } else { ((self.time - self.page_at) * 5.0).min(1.0) };
            if t < 1.0 { *self.busy_anim.borrow_mut() = true }
            let e = 1.0 - (1.0 - t).powi(3);
            ui.set_cursor_screen_pos([x, tb + 14.0 * s * (1.0 - e)]);
            let _a = ui.push_style_var(StyleVar::Alpha(0.15 + 0.85 * e));
            ui.child_window(format!("page{}", self.page as usize)).size(z).build(|| {
                let p = ui.cursor_screen_pos();
                let w = ui.content_region_avail()[0] - 14.0 * s;
                let h = crate::pages::page(self, ui, [p[0], p[1] + 6.0 * s], [w, z[1]]);
                ui.set_cursor_screen_pos(p);
                ui.dummy([w, h]);
            });
            drop(_a);
            self.statusbar(ui, sb);
        });
        self.dialog(ui);
        self.overlays(ui);
    }

    fn titlebar(&mut self, ui: &Ui, h: f32) {
        let (s, w) = (self.s, self.size[0]);
        // The shield is 64 px in the last cell of the 1280 x 1120 logo sheet.
        ui.get_window_draw_list().add_image(TEX_LOGO, [15.0 * s, 7.0 * s], [47.0 * s, 39.0 * s]).uv_min([0.875, 960.0 / 1120.0]).uv_max([0.925, 1024.0 / 1120.0]).build();
        self.text(ui, [54.0 * s, 13.0 * s], self.fonts.bold, self.text_col(), "BOREALIS");
        let x = 54.0 * s + self.measure(ui, self.fonts.bold, "BOREALIS")[0] + 8.0 * s;
        self.text(ui, [x, 13.0 * s], self.fonts.body, self.dim(), "Anti Virus");
        let b = 46.0 * s;
        let icons = [(ic::BELL, "Notifications"), (ic::MIN, "Minimise"), (if self.maximised { ic::RESTORE } else { ic::MAX }, "Maximise"), (ic::CLOSE, "Close")];
        for (i, (icon, name)) in icons.into_iter().enumerate() {
            let p = [w - b * (4 - i) as f32, 0.0];
            ui.set_cursor_screen_pos(p);
            let hit = ui.invisible_button(name, [b, h - 10.0 * s]);
            let t = self.anim(ui, name, ui.is_item_hovered() as u8 as f32);
            self.tip(ui, name);
            ui.get_window_draw_list().add_rect(p, [p[0] + b, h - 10.0 * s], if i == 3 { a(RED, 0.85 * t) } else { a(self.text_col(), 0.10 * t) }).filled(true).build();
            let z = self.measure(ui, self.fonts.icon, icon);
            self.text(ui, [p[0] + (b - z[0]) / 2.0, (h - 10.0 * s - z[1]) / 2.0], self.fonts.icon, self.text_col(), icon);
            if hit { match i { 0 => self.bell = !self.bell, 1 => self.cmds.push(WindowCmd::Minimise), 2 => self.cmds.push(WindowCmd::Maximise), _ => self.cmds.push(WindowCmd::Close) } }
        }
    }

    fn sidebar(&mut self, ui: &Ui, p: P, z: P) {
        let s = self.s;
        self.card(ui, p, z);
        ui.set_cursor_screen_pos([p[0], p[1] + 6.0 * s]);
        let mut target = None;
        let mut flip = false;
        ui.child_window("side").size([z[0], z[1] - 12.0 * s]).flags(WindowFlags::NO_SCROLLBAR | WindowFlags::NO_BACKGROUND).build(|| {
            let o = ui.cursor_screen_pos();
            let h = ((z[1] - 12.0 * s) / (PAGES.len() + 1) as f32).max(34.0 * s); // the tabs share the whole height
            let pill = (h - 4.0 * s).min(50.0 * s);
            let gap = (h - pill) / 2.0;
            let sel = self.anim(ui, "nav-sel", self.page as usize as f32);
            let q = [o[0] + 8.0 * s, o[1] + (sel + 1.0) * h + gap];
            {
                let dl = ui.get_window_draw_list();
                let e = [o[0] + z[0] - 8.0 * s, q[1] + pill];
                dl.add_rect(q, e, a(GREEN, 0.16)).filled(true).rounding(11.0 * s).build();
                dl.add_rect(q, e, a(GREEN, 0.34)).rounding(11.0 * s).build();
                dl.add_rect([q[0], q[1] + 9.0 * s], [q[0] + 3.0 * s, e[1] - 9.0 * s], self.ok_col()).filled(true).rounding(2.0 * s).build();
            }
            let full = z[0] > 150.0 * s;
            for i in 0..=PAGES.len() {
                let y = o[1] + i as f32 * h;
                let (icon, label) = if i == 0 { (ic::MENU, "Menu") } else { (PAGES[i - 1].1, PAGES[i - 1].2) };
                ui.set_cursor_screen_pos([o[0] + 8.0 * s, y + gap]);
                if ui.invisible_button(label, [z[0] - 16.0 * s, pill]) { if i == 0 { flip = true } else { target = Some(PAGES[i - 1].0) } }
                let on = i > 0 && self.page == PAGES[i - 1].0;
                let t = self.anim(ui, label, if on || ui.is_item_hovered() { 1.0 } else { 0.0 });
                if !full { self.tip(ui, label) }
                let iz = self.measure(ui, self.fonts.icon, icon);
                self.text(ui, [o[0] + 34.0 * s - iz[0] / 2.0, y + (h - iz[1]) / 2.0], self.fonts.icon, if on { self.ok_col() } else { mix(self.dim(), self.text_col(), t) }, icon);
                if full { let tz = self.measure(ui, self.fonts.body, label); self.text(ui, [o[0] + (56.0 + 2.0 * t) * s, y + (h - tz[1]) / 2.0], self.fonts.body, mix(self.dim(), self.text_col(), t), label); }
            }
        });
        if flip { self.prefs.collapsed = !self.prefs.collapsed; self.save() }
        if let Some(t) = target { self.go(t) }
    }

    fn statusbar(&self, ui: &Ui, h: f32) {
        let (s, y) = (self.s, self.size[1] - h + 5.0 * self.s);
        let (c, t) = if self.guard_live { (self.ok_col(), "Download protection is on") } else { (AMBER, "Download protection is off") };
        ui.get_window_draw_list().add_circle([22.0 * s, y + 9.0 * s], 4.0 * s, c).filled(true).build();
        let mut line = t.to_string();
        if let Some(j) = self.scan.as_ref().filter(|_| self.scanning()) { line += &format!("     {}: {} files", j.name, j.files.load(Relaxed)) }
        self.text(ui, [34.0 * s, y], self.fonts.small, self.dim(), line);
        let r = format!("CPU {:.0}%     RAM {:.0}%     v{}", self.usage.0, self.usage.1, env!("CARGO_PKG_VERSION"));
        let w = self.measure(ui, self.fonts.small, &r)[0];
        self.text(ui, [self.size[0] - w - 18.0 * s, y], self.fonts.small, self.dim(), r);
    }

    fn dialog(&mut self, ui: &Ui) {
        if self.ask.is_none() && let Some(a) = self.alerts.pop_front() { self.question(Ask::Alert(a)) }
        if self.open_ask { ui.open_popup("ask"); self.open_ask = false }
        let Some(q) = self.ask.clone() else { return };
        if let Ask::Alert(a) = &q { return self.alert_dialog(ui, a) }
        let s = self.s;
        let (title, body, go, col) = match &q {
            Ask::Alert(_) => return,
            Ask::Background => ("Protect you in the background?", "Borealis can start with Windows and stay next to the clock. It then checks every new file in your Downloads folder and on your desktop, and tells you when it blocks something.\n\nYou can change this in Settings.".into(), "Yes, start it", GREEN),
            Ask::Delete(i) => ("Delete permanently?", format!("{}\n\nThis cannot be undone.", i.original_path.display()), "Delete", RED),
            Ask::Restore(i, _) => ("Restore this file?", format!("{}\n\nIt was quarantined because: {}. Only restore it if you are sure it is safe.", i.original_path.display(), i.reason), "Restore", AMBER),
            Ask::Quarantine(l) if l.len() == 1 => ("Move to quarantine?", format!("{}\n\nThe file is encrypted and cannot run. You can restore it later.", l[0].path), "Quarantine", GREEN),
            Ask::Quarantine(l) => ("Move to quarantine?", format!("{} files will be encrypted so they cannot run. You can restore them later.", l.len()), "Quarantine", GREEN),
            Ask::Trust(r) => ("Trust this file?", format!("{}\n\nBorealis will stop flagging this exact file.", r.path), "Trust", AMBER),
            Ask::InstallUpdate => ("Install the update?", "Borealis closes and the installer opens. Your settings and quarantine are kept.".into(), "Install", GREEN),
            Ask::Details(i) => ("Quarantined file", format!("{}\n\nReason: {}\nRisk score: {} / 100 ({})\nSize: {}\nAdded: {}\nSHA-256: {}", i.original_path.display(), i.reason, i.score, risk_label(i.score), bytes(i.size), ago(i.time), i.sha256), "Close", GREEN),
        };
        let info = matches!(q, Ask::Details(_));
        let mut result = None;
        let z = [520.0 * s, 300.0 * s];
        unsafe {
            // SAFETY: plain setters on the current Dear ImGui context, called between new_frame and render.
            imgui::sys::igSetNextWindowPos(imgui::sys::ImVec2 { x: (self.size[0] - z[0]) / 2.0, y: (self.size[1] - z[1]) / 2.0 }, 1, imgui::sys::ImVec2 { x: 0.0, y: 0.0 });
            imgui::sys::igSetNextWindowSize(imgui::sys::ImVec2 { x: z[0], y: z[1] }, 1);
        }
        let _c = ui.push_style_color(StyleColor::PopupBg, [0.0; 4]);
        let _p = ui.push_style_var(StyleVar::WindowPadding([0.0; 2]));
        let _b = ui.push_style_var(StyleVar::PopupBorderSize(0.0));
        ui.modal_popup_config("ask").title_bar(false).resizable(false).movable(false).build(|| {
            let p = ui.window_pos();
            // Text behind a dialog must not shine through, so this glass sits on a solid base.
            ui.get_window_draw_list().add_rect(p, [p[0] + z[0], p[1] + z[1]], self.panel()).filled(true).rounding(18.0 * s).build();
            self.glass(ui, p, z, 18.0 * s, a(col, 0.35));
            self.text(ui, [p[0] + 26.0 * s, p[1] + 22.0 * s], self.fonts.title, self.text_col(), title);
            self.wrapped(ui, [p[0] + 26.0 * s, p[1] + 70.0 * s], z[0] - 52.0 * s, self.fonts.body, self.dim(), &body);
            let y = p[1] + z[1] - 60.0 * s;
            if let Ask::Restore(i, trust) = &q {
                let mut v = *trust;
                if self.toggle(ui, "trust-restore", [p[0] + 26.0 * s, y - 38.0 * s], &mut v) { self.ask = Some(Ask::Restore(i.clone(), v)) }
                self.text(ui, [p[0] + 82.0 * s, y - 36.0 * s], self.fonts.body, self.text_col(), "Also trust this exact file from now on");
            }
            if !info && self.button_at(ui, "ask-no", [p[0] + z[0] - 276.0 * s, y], [118.0 * s, 38.0 * s], "", "Cancel", [0.0; 4], true) { result = Some(false) }
            if self.button_at(ui, "ask-yes", [p[0] + z[0] - 148.0 * s, y], [122.0 * s, 38.0 * s], "", go, col, true) { result = Some(true) }
            if ui.is_key_pressed(imgui::Key::Escape) { result = Some(false) }
            if result.is_some() { ui.close_current_popup() }
        });
        if result.is_some() && matches!(q, Ask::Background) { self.prefs.asked_background = true; self.save() }
        if let Some(yes) = result { if let Some(q) = self.ask.take() && yes { self.confirm(q) } }
    }

    fn overlays(&mut self, ui: &Ui) {
        let s = self.s;
        let flags = WindowFlags::NO_DECORATION | WindowFlags::NO_MOVE | WindowFlags::NO_BACKGROUND | WindowFlags::NO_SAVED_SETTINGS | WindowFlags::NO_FOCUS_ON_APPEARING;
        let _p = ui.push_style_var(StyleVar::WindowPadding([0.0; 2]));
        let _b = ui.push_style_var(StyleVar::WindowBorderSize(0.0));
        if self.bell {
            let z = [380.0 * s, (self.size[1] - 120.0 * s).min(560.0 * s)];
            ui.window("bell").position([self.size[0] - z[0] - 16.0 * s, 50.0 * s], Condition::Always).size(z, Condition::Always).flags(flags).build(|| {
                let p = ui.window_pos();
                ui.get_window_draw_list().add_rect(p, [p[0] + z[0], p[1] + z[1]], a(self.panel(), 0.88)).filled(true).rounding(16.0 * s).build();
                self.card(ui, p, z);
                self.text(ui, [p[0] + 20.0 * s, p[1] + 16.0 * s], self.fonts.bold, self.text_col(), "Notifications");
                if self.toasts.is_empty() { self.empty(ui, p, z, ic::BELL, "Nothing new", "Alerts from this session appear here.") }
                self.rows(ui, "bell-rows", [p[0] + 14.0 * s, p[1] + 50.0 * s], [z[0] - 20.0 * s, z[1] - 64.0 * s], self.toasts.len(), 64.0 * s, |i, p, w| {
                    let t = &self.toasts[self.toasts.len() - 1 - i];
                    self.row_back(ui, p, w, 62.0 * s, false);
                    ui.get_window_draw_list().add_circle([p[0] + 14.0 * s, p[1] + 20.0 * s], 4.0 * s, level_color(t.level)).filled(true).build();
                    self.text(ui, [p[0] + 28.0 * s, p[1] + 9.0 * s], self.fonts.bold, self.text_col(), &t.title);
                    self.text(ui, [p[0] + 28.0 * s, p[1] + 33.0 * s], self.fonts.small, self.dim(), self.fit(ui, self.fonts.small, &format!("{} - {}", ago(t.time), t.body), w - 44.0 * s));
                });
            });
            if ui.is_mouse_clicked(imgui::MouseButton::Left) {
                let m = ui.io().mouse_pos;
                if m[0] < self.size[0] - z[0] - 16.0 * s || m[1] > 50.0 * s + z[1] { self.bell = false }
            }
        }
        let mut y = self.size[1] - 40.0 * s;
        let mut open = None;
        for i in (0..self.toasts.len()).rev().take(4) {
            let age = self.toasts[i].born.elapsed().as_secs_f32();
            if self.toasts[i].closed || age > 8.0 { continue }
            *self.busy_anim.borrow_mut() = true;
            let z = [390.0 * s, 104.0 * s];
            let k = if self.prefs.reduced_motion { 1.0 } else { (age * 4.0).min(1.0).min((8.0 - age) * 4.0) };
            y -= z[1] + 12.0 * s;
            let t = &self.toasts[i];
            let (level, title, body) = (t.level, t.title.clone(), t.body.clone());
            let mut close = false;
            ui.window(format!("toast{i}")).position([self.size[0] - z[0] - 20.0 * s + (1.0 - k) * 60.0 * s, y], Condition::Always).size(z, Condition::Always).flags(flags).build(|| {
                let _a = ui.push_style_var(StyleVar::Alpha(k.max(0.05)));
                let p = ui.window_pos();
                ui.get_window_draw_list().add_rect(p, [p[0] + z[0], p[1] + z[1]], a(self.panel(), 0.80 * k)).filled(true).rounding(16.0 * s).build();
                self.glass(ui, p, z, 16.0 * s, a(level_color(level), 0.6 * k));
                self.text(ui, [p[0] + 20.0 * s, p[1] + 14.0 * s], self.fonts.bold, self.text_col(), &title);
                self.text(ui, [p[0] + 20.0 * s, p[1] + 38.0 * s], self.fonts.small, self.dim(), self.fit(ui, self.fonts.small, &body, z[0] - 40.0 * s));
                if self.button_at(ui, "view", [p[0] + 20.0 * s, p[1] + 64.0 * s], [84.0 * s, 28.0 * s], "", "View", [0.0; 4], true) { open = Some(title.clone()); close = true }
                if self.button_at(ui, "dismiss", [p[0] + 112.0 * s, p[1] + 64.0 * s], [84.0 * s, 28.0 * s], "", "Dismiss", [0.0; 4], true) { close = true }
            });
            if close { self.toasts[i].closed = true }
        }
        if let Some(t) = open {
            self.go(if t.contains("quarantine") || t.contains("Quarantine") { Page::Quarantine } else if t.contains("Update") { Page::Updates } else if t.contains("Scan") { Page::Smart } else if t.contains("ansomware") { Page::Ransomware } else if t.contains("Protection") { Page::Realtime } else { Page::History })
        }
    }
}
