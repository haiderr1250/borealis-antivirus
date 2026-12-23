//! Joins the window, the renderer and the app, and decides when to draw.
use crate::backend::*;
use crate::gfx::Gfx;
use crate::ui::*;
use crate::window::{self, Ev};
use anyhow::{Context as _, Result};
use borealis_core::Config;
use imgui::{Context, Key, MouseCursor};
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::Shell::{NIM_ADD, NIM_DELETE, NIM_MODIFY};
use windows::Win32::UI::WindowsAndMessaging::*;

pub struct Shell {
    pub hwnd: HWND,
    pub app: App,
    pub ctx: Context,
    /// None only while the graphics device is being replaced.
    pub gfx: Option<Gfx>,
    last: Instant,
    start: Instant,
    input_at: Instant,
    light: f32,
    styled: (f32, bool),
    /// The last drawing error, read by the self-test.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub error: Option<String>,
    told_tray: bool,
}
thread_local! { pub static SHELL: RefCell<Option<Shell>> = const { RefCell::new(None) } }

/// Draws once, unless a frame is already being drawn further up the call stack.
pub fn frame() {
    SHELL.with(|s| if let Ok(mut s) = s.try_borrow_mut() && let Some(s) = s.as_mut() { s.frame() });
}

impl Shell {
    pub fn new() -> Result<Self> {
        let hwnd = window::create()?;
        let mut gfx = Gfx::new(hwnd)?;
        let mut ctx = Context::create();
        ctx.set_ini_filename(None);
        ctx.set_clipboard_backend(window::Clipboard);
        ctx.io_mut().config_windows_move_from_title_bar_only = true;
        let s = window::scale(hwnd);
        let fonts = crate::fonts::load(&mut ctx, &mut gfx, s)?;
        crate::fonts::logo(&mut gfx).context("logo")?;

        let (tx, rx) = channel();
        let prefs = Prefs::load();
        let mut problem = None;
        let cfg = Config::load().unwrap_or_else(|e| { problem = Some(format!("{e:#}")); Config::default() });
        let t2 = tx.clone();
        let c2 = cfg.clone();
        std::thread::spawn(move || {
            let _ = t2.send(match borealis_engine::Engine::new(&c2) {
                Ok(e) => Msg::Info { rules: e.rule_count(), hashes: e.hash_count() },
                Err(e) => Msg::Toast(Level::Bad, "The scan engine did not load".into(), format!("{e:#}")),
            });
        });
        let light = prefs.light;
        let mut app = App {
            tx, rx, fonts, s, size: [1.0; 2], maximised: false, focused: true, time: 0.0, page: Page::Overview, page_at: 0.0, anims: Default::default(), busy_anim: Default::default(),
            scan: None, findings: vec![], guard: None, guard_live: false, ransom: None, ransom_live: false, items: vec![], history: vec![], info: None,
            lab: None, lab_busy: false, lab_error: None, lab_member: None, lab_tab: 0, exe_tab: 0, folded: Default::default(),
            search: String::new(), password: String::new(), input_ext: String::new(), input_domain: String::new(), conns: vec![], conns_at: None,
            toasts: vec![], balloons: vec![], bell: false, ask: None, open_ask: false, update: None, update_state: String::new(), update_busy: false, verified: None,
            sys: sysinfo::System::new().map_err(|e| anyhow::anyhow!("system information: {e}"))?, usage: (0.0, 0.0), usage_at: None, tick: Instant::now(), autostart: starts_with_windows(), cmds: vec![], prefs, cfg,
        };
        if let Some(e) = problem { app.toast(Level::Bad, "Your settings could not be read, so the defaults are used", e) }
        app.refresh();
        if app.cfg.downloads.enabled { app.guard = Some(start_protection(app.tx.clone())) }
        if app.prefs.ransomware { app.ransom = Some(start_ransomware(app.prefs.protected.clone(), app.tx.clone())) }
        let n = Instant::now();
        Ok(Self { hwnd, app, ctx, gfx: Some(gfx), last: n, start: n, input_at: n, light: light as u8 as f32, styled: (0.0, light), error: None, told_tray: false })
    }

    fn quit(&mut self) {
        if let Some(s) = &self.app.scan { s.cancel.store(true, std::sync::atomic::Ordering::Relaxed); s.pause(false) }
        self.app.guard = None;
        self.app.ransom = None;
        window::tray(self.hwnd, NIM_DELETE, None);
        // SAFETY: only posts a message to this thread.
        unsafe { PostQuitMessage(0) }
    }
    fn close(&mut self) {
        if !self.app.prefs.close_to_tray { return self.quit() }
        window::hide(self.hwnd);
        if !std::mem::replace(&mut self.told_tray, true) {
            window::tray(self.hwnd, NIM_MODIFY, Some((false, "Borealis is still running", "Use the icon next to the clock to open it or to quit.")));
        }
    }

    fn events(&mut self) {
        for e in window::take_events() {
            self.input_at = Instant::now();
            let io = self.ctx.io_mut();
            match e {
                Ev::Mouse(p) => io.add_mouse_pos_event(p),
                Ev::Button(b, d) => io.add_mouse_button_event(b, d),
                Ev::Wheel(v) => io.add_mouse_wheel_event(v),
                Ev::Key(k, d) => io.add_key_event(k, d),
                Ev::Char(c) => io.add_input_character(c),
                Ev::Drop(p) => { window::show(self.hwnd); self.app.dropped(p) }
                Ev::Scan(p) => { self.app.go(Page::Custom); self.app.begin_scan("Custom scan", Targets::Paths(vec![p])) }
                Ev::Show => window::show(self.hwnd),
                Ev::QuickScan => { window::show(self.hwnd); self.app.go(Page::Smart); self.app.begin_scan("Smart scan", Targets::Quick) }
                Ev::Quit => self.quit(),
                Ev::CloseRequest => self.close(),
                Ev::TrayReset => window::tray(self.hwnd, NIM_ADD, None),
            }
        }
        let io = self.ctx.io_mut();
        for (k, v) in [(Key::ModCtrl, VK_CONTROL), (Key::ModShift, VK_SHIFT), (Key::ModAlt, VK_MENU)] { io.add_key_event(k, window::down(v)) }
        for c in std::mem::take(&mut self.app.cmds) {
            match c {
                WindowCmd::Minimise => window::minimise(self.hwnd),
                WindowCmd::Maximise => window::toggle_maximise(self.hwnd),
                WindowCmd::Close => self.close(),
                WindowCmd::Quit => self.quit(),
            }
        }
    }

    pub fn frame(&mut self) {
        self.app.focused = window::focused(self.hwnd);
        self.events();
        self.app.poll();
        for (l, t, b) in std::mem::take(&mut self.app.balloons) { window::tray(self.hwnd, NIM_MODIFY, Some((matches!(l, Level::Warn | Level::Bad), &t, &b))) }
        if !window::visible(self.hwnd) { self.last = Instant::now(); return }
        if let Err(e) = self.draw() {
            self.error = Some(format!("{e:#}"));
            if self.recover().is_err() { std::thread::sleep(Duration::from_millis(250)) }
        }
    }

    fn draw(&mut self) -> Result<()> {
        let gfx = self.gfx.as_mut().context("no graphics device")?;
        let (w, h) = window::client(self.hwnd);
        if w == 0 || h == 0 { return Ok(()) }
        if gfx.size != (w, h) { gfx.resize(w, h)?; gfx.invalidate() }
        let s = window::scale(self.hwnd);
        if s != self.app.s { self.app.fonts = crate::fonts::load(&mut self.ctx, gfx, s)?; self.app.s = s }
        if self.styled != (s, self.app.prefs.light) { self.styled = (s, self.app.prefs.light); crate::fonts::style(&mut self.ctx, s, self.app.prefs.light); gfx.invalidate() }

        let now = Instant::now();
        let dt = (now - self.last).clamp(Duration::from_micros(200), Duration::from_millis(100));
        self.last = now;
        self.app.time = (now - self.start).as_secs_f32();
        self.app.size = [w as f32, h as f32];
        self.app.maximised = window::maximised(self.hwnd);
        self.app.busy_anim.replace(false);
        let io = self.ctx.io_mut();
        io.display_size = self.app.size;
        io.update_delta_time(dt);
        let target = self.app.prefs.light as u8 as f32;
        let fading = self.light != target;
        let step = dt.as_secs_f32() * 4.0;
        self.light = if self.app.prefs.reduced_motion || (self.light - target).abs() <= step { target } else { self.light + step * (target - self.light).signum() };

        let ui = self.ctx.new_frame();
        self.app.draw(ui);
        cursor(ui.mouse_cursor());
        let animate = fading || !(self.app.prefs.reduced_motion || self.app.prefs.low_gpu);
        let vsync = self.app.prefs.high_refresh as u32;
        let time = self.app.time;
        gfx.render(self.ctx.render(), time, self.light, animate, vsync)
    }

    /// The graphics driver was updated or reset: start again with a new device.
    fn recover(&mut self) -> Result<()> {
        self.gfx = None;
        let mut g = Gfx::new(self.hwnd)?;
        self.app.fonts = crate::fonts::load(&mut self.ctx, &mut g, self.app.s)?;
        crate::fonts::logo(&mut g)?;
        self.gfx = Some(g);
        Ok(())
    }

    /// Time between frames. Nothing is drawn while hidden; that tick only collects messages.
    fn pace(&self) -> Duration {
        if !window::visible(self.hwnd) { return Duration::from_millis(400) }
        let busy = *self.app.busy_anim.borrow() || self.app.scanning() || self.app.lab_busy || self.input_at.elapsed() < Duration::from_secs(4);
        let still = self.app.prefs.reduced_motion || self.app.prefs.low_gpu;
        let fps = match (self.app.focused, busy) {
            // Presenting then waits for the screen itself.
            (true, true) if self.app.prefs.high_refresh => return Duration::ZERO,
            (true, true) => 60.0,
            (true, false) => if still { 5.0 } else { 30.0 },
            (false, true) => 15.0,
            (false, false) => if still { 2.0 } else { 10.0 },
        };
        Duration::from_secs_f64(1.0 / fps)
    }
}

fn cursor(c: Option<MouseCursor>) {
    let id = match c {
        Some(MouseCursor::TextInput) => IDC_IBEAM, Some(MouseCursor::Hand) => IDC_HAND, Some(MouseCursor::ResizeEW) => IDC_SIZEWE, Some(MouseCursor::ResizeNS) => IDC_SIZENS, _ => IDC_ARROW,
    };
    // Only inside our own area, so Windows' resize arrows at the edges are left alone.
    thread_local! { static LAST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) } }
    if LAST.replace(id.0 as usize) != id.0 as usize { unsafe { if let Ok(c) = LoadCursorW(None, id) { SetCursor(Some(c)); } } }
}

/// Handles waiting window messages. False when the app should end.
pub fn pump() -> bool {
    let mut m = MSG::default();
    // SAFETY: the standard message loop on the thread that owns the window.
    unsafe {
        while PeekMessageW(&mut m, None, 0, 0, PM_REMOVE).as_bool() {
            if m.message == WM_QUIT { return false }
            let _ = TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    true
}

pub fn run(tray: bool, scan: Option<PathBuf>) -> Result<()> {
    let shell = Shell::new()?;
    let hwnd = shell.hwnd;
    SHELL.set(Some(shell));
    window::on_frame(frame);
    if let Some(p) = scan { window::push(Ev::Scan(p)) }
    if !tray { window::show(hwnd) }
    // SAFETY: creates an unnamed timer; null attributes are allowed. A missing timer falls back to plain waits.
    let timer: Option<HANDLE> = unsafe { CreateWaitableTimerExW(None, None, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS.0).ok() };
    let mut due = Instant::now();
    while pump() {
        let now = Instant::now();
        if now >= due {
            frame();
            let step = SHELL.with_borrow(|s| s.as_ref().map_or(Duration::from_millis(100), |s| s.pace()));
            due = (due + step).max(Instant::now());
            if due > now + step { due = now + step }
        }
        // New input shortens a long idle wait, so the window reacts at once.
        let step = SHELL.with_borrow(|s| s.as_ref().map_or(Duration::ZERO, |s| s.pace()));
        due = due.min(Instant::now() + step);
        let left = due.saturating_duration_since(Instant::now());
        if left.is_zero() { continue }
        unsafe {
            let ticks = -(left.as_nanos() as i64 / 100);
            let armed = timer.is_some_and(|t| SetWaitableTimer(t, &ticks, 0, None, None, false).is_ok());
            let handles = if armed { timer.as_slice() } else { &[] };
            let limit = if armed { INFINITE } else { left.as_millis() as u32 };
            let woke = MsgWaitForMultipleObjectsEx(Some(handles), limit, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            if woke.0 == handles.len() as u32 { due = due.min(Instant::now() + Duration::from_millis(16)) }
        }
    }
    SHELL.set(None);
    Ok(())
}
