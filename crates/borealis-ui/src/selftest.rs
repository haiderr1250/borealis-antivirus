//! Developer check (`--features selftest`): drives the real window with real window messages and saves pictures.
//! Run it with BOREALIS_DATA pointing at an empty folder, so it never touches real settings.
use crate::backend::*;
use crate::shell::{SHELL, Shell, frame, pump};
use crate::ui::*;
use crate::window::{self, Ev};
use std::fmt::Write;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::*;

struct Test<'a> { h: HWND, dir: &'a Path, log: String, bad: usize }

fn app<R>(f: impl FnOnce(&mut App) -> R) -> R { SHELL.with_borrow_mut(|s| f(&mut s.as_mut().unwrap().app)) }

impl Test<'_> {
    fn check(&mut self, name: &str, ok: bool) {
        if !ok { self.bad += 1 }
        let _ = writeln!(self.log, "{} {name}", if ok { "ok  " } else { "FAIL" });
        let _ = std::fs::write(self.dir.join("report.txt"), &self.log);
    }
    fn spin(&self, ms: u64) { let t = Instant::now(); while t.elapsed() < Duration::from_millis(ms) { pump(); frame(); std::thread::sleep(Duration::from_millis(4)) } }
    fn until(&self, secs: u64, mut f: impl FnMut(&mut App) -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(secs) { self.spin(20); if app(&mut f) { return true } }
        false
    }
    fn send(&self, m: u32, w: usize, l: isize) { unsafe { let _ = PostMessageW(Some(self.h), m, WPARAM(w), LPARAM(l)); } self.spin(45) }
    fn click(&self, x: f32, y: f32) { let l = ((y as isize) << 16) | (x as isize & 0xFFFF); self.send(WM_MOUSEMOVE, 0, l); self.send(WM_LBUTTONDOWN, 1, l); self.send(WM_LBUTTONUP, 0, l) }
    fn size(&self, w: i32, h: i32) { unsafe { let _ = SetWindowPos(self.h, None, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); } self.spin(120) }
    /// Saves what the window shows and returns how many different colours it has.
    fn picture(&mut self, name: &str) -> usize {
        SHELL.with_borrow_mut(|s| s.as_mut().unwrap().gfx.as_mut().unwrap().want = true);
        self.spin(30);
        let Some((w, h, px)) = SHELL.with_borrow_mut(|s| s.as_mut().unwrap().gfx.as_mut().unwrap().shot.take()) else {
            // A person using the PC can minimise the window during the test. Say so instead of blaming the drawing.
            let _ = writeln!(self.log, "note {name}: no frame; minimised or hidden = {}, last error = {:?}", !window::visible(self.h), SHELL.with_borrow(|s| s.as_ref().unwrap().error.clone()));
            return 0
        };
        let colours: std::collections::HashSet<[u8; 3]> = px.chunks_exact(4).step_by(7).map(|p| [p[0], p[1], p[2]]).collect();
        let f = std::fs::File::create(self.dir.join(format!("{name}.png"))).unwrap();
        let mut e = png::Encoder::new(std::io::BufWriter::new(f), w, h);
        e.set_color(png::ColorType::Rgb);
        e.set_compression(png::Compression::Fast);
        e.write_header().unwrap().write_image_data(&px.chunks_exact(4).flat_map(|p| [p[0], p[1], p[2]]).collect::<Vec<_>>()).unwrap();
        colours.len()
    }
    fn nav(&self, i: usize) {
        let (s, size) = app(|a| (a.s, a.size));
        let h = ((size[1] - (46.0 + 28.0 + 8.0 + 12.0) * s) / (PAGES.len() + 1) as f32).max(34.0 * s);
        self.click(40.0 * s, (46.0 + 4.0 + 6.0) * s + (i as f32 + 0.5) * h);
    }

    /// Shows every tab of the open file and checks that each one draws.
    fn tabs(&mut self, of: &str) {
        for (i, t) in app(|a| a.lab_tabs()).into_iter().enumerate() {
            app(|a| a.exe_tab = i);
            self.spin(260);
            let c = self.picture(&format!("{of}-tab{i}"));
            self.check(&format!("{of}: \"{}\" draws ({c} colours)", t.label()), c > 100);
        }
        app(|a| a.exe_tab = 0);
    }

    fn all(&mut self) {
        let d = self.dir.to_path_buf();
        self.check("the engine loaded", self.until(20, |a| a.info.is_some()));
        for (i, p) in PAGES.iter().enumerate() { self.nav(i + 1); let now = app(|a| a.page); self.check(&format!("click opens {}", p.2), now == p.0) }
        app(|a| a.prefs.collapsed = false);
        self.nav(0);
        self.check("the menu button collapses the sidebar", app(|a| a.prefs.collapsed) && Prefs::load().collapsed);
        self.spin(500);
        self.picture("collapsed");
        self.nav(0);

        // Off for now: it would take the marked file before the scan sees it.
        app(|a| a.set_protection(false));
        // The mouse is always the arrow, even right after a resize arrow at the window edge.
        for hit in [HTBOTTOM, HTTOP, HTLEFT, HTBOTTOMRIGHT, HTCAPTION, HTCLIENT] {
            let ok = unsafe {
                SetCursor(LoadCursorW(None, IDC_SIZENS).ok());
                SendMessageW(self.h, WM_SETCURSOR, Some(WPARAM(self.h.0 as usize)), Some(LPARAM(hit as isize)));
                GetCursor() == LoadCursorW(None, IDC_ARROW).unwrap()
            };
            self.check(&format!("normal mouse arrow at window area {hit}"), ok);
        }
        // Scanning. "marked.bin" is a harmless file whose hash is put on the test block list.
        let many = d.join("files");
        std::fs::create_dir_all(&many).unwrap();
        for i in 0..4000 { std::fs::write(many.join(format!("{i}.txt")), format!("file {i} ").repeat(3000)).unwrap() }
        let marked = many.join("marked.bin");
        std::fs::write(&marked, b"harmless Borealis self-test file").unwrap();
        app(|a| a.prefs.cpu_percent = 5);
        app(|a| a.begin_scan("Test scan", Targets::Paths(vec![many.clone()])));
        self.check("the scan starts", self.until(20, |a| a.scan.as_ref().is_some_and(|s| s.files.load(Relaxed) > 5)));
        self.spin(200);
        self.picture("scanning");
        app(|a| a.scan.as_ref().unwrap().pause(true));
        self.spin(500);
        let n = app(|a| a.scan.as_ref().unwrap().files.load(Relaxed));
        self.spin(700);
        let (n2, live) = app(|a| (a.scan.as_ref().unwrap().files.load(Relaxed), a.scanning()));
        self.check(&format!("pause holds at {n} files"), n == n2 && live);
        app(|a| { a.scan.as_ref().unwrap().pause(false); a.prefs.cpu_percent = 50 });
        self.check("the scan resumes and finishes", self.until(90, |a| !a.scanning() && a.prefs.last_scan.is_some()));
        let (files, found) = app(|a| (a.prefs.last_scan.as_ref().unwrap().files, a.findings.len()));
        self.check(&format!("all files counted ({files}), one finding ({found})"), files == 4001 && found == 1);
        self.spin(400);
        self.picture("scan-result");
        app(|a| { let l = a.findings.clone(); a.confirm(Ask::Quarantine(l)) });
        self.check("the finding is quarantined", !marked.exists() && app(|a| a.items.len()) == 1);
        app(|a| a.go(Page::Quarantine));
        self.spin(500);
        self.picture("quarantine-item");
        app(|a| { let i = a.items[0].clone(); a.question(Ask::Delete(i)) });
        self.spin(400);
        self.picture("dialog");
        self.send(WM_KEYDOWN, 0x1B, 0);
        self.send(WM_KEYUP, 0x1B, 0);
        app(|a| { let i = a.items[0].clone(); a.confirm(Ask::Restore(i, false)) });
        self.check("restore brings the same file back", std::fs::read(&marked).is_ok_and(|b| b == b"harmless Borealis self-test file"));
        app(|a| { a.prefs.last_scan = None; a.prefs.cpu_percent = 5; a.begin_scan("Cancel test", Targets::Paths(vec![many.clone()])) });
        self.spin(300);
        app(|a| a.scan.as_ref().unwrap().cancel.store(true, Relaxed));
        self.check("cancel stops the scan", self.until(20, |a| !a.scanning()) && self.until(5, |a| a.prefs.last_scan.as_ref().is_some_and(|l| l.cancelled && l.files < 4001)));
        app(|a| a.begin_scan("Missing", Targets::Paths(vec![d.join("does not exist")])));
        self.check("scanning a missing folder reports a failure", self.until(20, |a| !a.scanning() && a.scan.as_ref().unwrap().failure.lock().unwrap().is_some()));

        let watched = d.join("watched");
        std::fs::create_dir_all(&watched).unwrap();
        app(|a| { a.edit_config(|c| { c.downloads.folders = vec![d.join("watched")]; c.downloads.action = borealis_core::GuardAction::Quarantine }); a.set_protection(true) });
        self.check("live protection starts", self.until(15, |a| a.guard_live));
        let _ = std::fs::remove_file(&marked);
        std::fs::write(watched.join("arrives.bin"), b"harmless Borealis self-test file").unwrap();
        self.check("live protection quarantines an arriving marked file", self.until(30, |_| !d.join("watched/arrives.bin").exists()));

        // DONT DELETE! wins over automatic quarantine.
        let kept = watched.join("kept.bin");
        app(|a| { a.go(Page::Keep); a.dropped(vec![watched.join("kept.bin")]) });
        self.spin(500);
        self.picture("dont-delete");
        std::fs::write(&kept, b"harmless Borealis self-test file").unwrap();
        self.check("a DONT DELETE! file is reported but stays", self.until(20, |a| a.alerts.iter().any(|l| l.report.path.ends_with("kept.bin") && l.item.is_none())) && kept.exists());
        app(|a| { a.alerts.retain(|l| !l.report.path.ends_with("kept.bin")); a.edit_config(|c| c.keep.clear()) });
        let _ = std::fs::remove_file(&kept);

        // The user allows the blocked file: it comes back and stays, although it is still marked.
        self.check("a blocked download asks what to do", self.until(10, |a| matches!(a.ask, Some(Ask::Alert(_)))));
        self.spin(300);
        self.picture("alert");
        app(|a| if let Some(Ask::Alert(al)) = a.ask.take() { a.decide(&al, Choice::Allow) });
        self.spin(6000);
        self.check("an allowed file comes back and is not taken again", d.join("watched/arrives.bin").exists() && app(|a| a.alerts.is_empty() && a.ask.is_none()));
        app(|a| { a.edit_config(|c| { c.trusted_hashes.clear(); c.trusted_names.clear() }); a.ask = None });
        let _ = std::fs::remove_file(watched.join("arrives.bin"));

        // Scanner: a program first, then archives.
        let exe = std::path::PathBuf::from(std::env::var_os("WINDIR").unwrap()).join("System32\\notepad.exe");
        app(|a| { a.go(Page::Exe); a.open_file(&exe) });
        self.check("the scanner reads and decompiles a program", self.until(60, |a| !a.lab_busy && a.lab.as_ref().is_some_and(|l| l.pe.is_some() && l.functions > 50 && l.pseudo.len() > 500 && !l.disasm.is_empty())));
        self.tabs("exe");
        let open = |a: &mut App, name: &str| a.open_file(&d.join(name));
        for kind in ["zip", "rar", "7z"] {
            let name = format!("sample.{kind}");
            if !d.join(&name).exists() { let _ = writeln!(self.log, "note {name} was not made: the tool for it is not installed"); continue }
            app(|a| open(a, &name));
            self.check(&format!("{name} lists its 4 files"), self.until(60, |a| !a.lab_busy && a.lab_error.is_none() && a.lab.as_ref().is_some_and(|l| l.report.path.ends_with(&name) && l.report.members.len() == 4)));
            let find = |a: &App, n: &str| a.lab.as_ref().and_then(|l| l.report.members.iter().position(|m| m.path.ends_with(n)));
            self.check(&format!("{name}: only the marked file is a threat"), app(|a| a.lab.as_ref().is_some_and(|l| l.report.members.iter().all(|m| (m.status == borealis_core::Status::ConfirmedMatch) == m.path.ends_with("marked.bin")))));
            self.tabs(kind);
            for f in 1..4 { app(|a| { a.exe_tab = 0; a.lab_filter = f }); self.spin(200); self.picture(&format!("{kind}-filter{f}")); }
            app(|a| a.lab_filter = 0);
            for (inner, want) in [("where.exe", "code"), ("script.bat", "text"), ("marked.bin", "threat")] {
                if let Some(i) = app(|a| find(a, inner)) { app(|a| a.open_inside(i)) }
                let ok = self.until(60, |a| !a.lab_busy && a.lab.as_ref().is_some_and(|l| l.report.path.ends_with(inner) && match want {
                    "code" => l.pe.is_some() && l.functions > 10 && l.pseudo.len() > 100,
                    "text" => l.text.iter().any(|t| t.contains("hello from the script")),
                    _ => l.report.is_threat(),
                }));
                self.check(&format!("{name}: {inner} opens from inside ({want})"), ok);
                self.spin(250);
                self.picture(&format!("{kind}-inside-{want}"));
                app(|a| a.back());
                self.check(&format!("{name}: Back returns to the archive"), app(|a| a.lab.as_ref().is_some_and(|l| l.report.members.len() == 4)));
            }
        }
        for name in ["locked.7z", "locked.rar"] {
            if !d.join(name).exists() { continue }
            app(|a| open(a, name));
            self.check(&format!("{name} is not called clean without its password"), self.until(60, |a| !a.lab_busy && a.lab.as_ref().is_some_and(|l| l.report.path.ends_with(name) && l.report.status == borealis_core::Status::NotFullyInspected)));
            self.spin(250);
            self.picture(&name.replace('.', "-"));
            for (pw, good) in [("wrong", false), ("borealis", true)] {
                app(|a| { let mut j = a.lab_job.clone().unwrap(); j.password = Some(pw.into()); a.open_job(j) });
                let done = self.until(60, |a| !a.lab_busy);
                let threat = app(|a| a.lab.as_ref().is_some_and(|l| l.report.members.iter().any(|m| m.is_threat() && m.path.ends_with("marked.bin"))));
                self.check(&format!("{name} with the {} password", if good { "right" } else { "wrong" }), done && threat == good);
            }
            self.spin(250);
            self.picture(&format!("{}-open", name.replace('.', "-")));
        }
        // A Java program, plain and packed behind a Windows starter.
        if let Some(jar) = std::env::var_os("BOREALIS_TEST_JAR") {
            let mut both = std::fs::read(std::path::PathBuf::from(std::env::var_os("WINDIR").unwrap()).join("System32\\where.exe")).unwrap();
            let jar = std::fs::read(jar).unwrap();
            both.extend(&jar);
            std::fs::write(d.join("app.jar"), jar).unwrap();
            std::fs::write(d.join("app.exe"), both).unwrap();
            for name in ["app.jar", "app.exe"] {
                app(|a| open(a, name));
                self.check(&format!("{name} is split into its Java files"), self.until(60, |a| !a.lab_busy && a.lab.as_ref().is_some_and(|l| l.report.path.ends_with(name) && l.language == "Java" && l.files.len() > 1)));
                app(|a| { a.exe_tab = a.lab_tabs().iter().position(|t| *t == crate::pages::Tab::Decompiled).unwrap_or(0); a.lab_file = 1 });
                self.spin(400);
                self.picture(&name.replace('.', "-"));
            }
        }
        app(|a| a.open_file(&d.join("nope.bin")));
        self.check("a missing file gives an error message", self.until(30, |a| !a.lab_busy && a.lab_error.is_some()));
        app(|a| a.bell = true);
        self.spin(400);
        self.picture("notifications");
        app(|a| a.bell = false);

        // Typing goes through the real keyboard messages.
        app(|a| a.go(Page::Settings));
        self.check("settings save and load", app(|a| { a.prefs.glass = 0.33; a.save(); (Prefs::load().glass - 0.33).abs() < 0.001 }));

        // Every page, both themes, three sizes.
        let s = app(|a| a.s);
        for (light, w, h) in [(false, 1440, 900), (true, 1440, 900), (false, 1000, 640), (true, 1000, 640)] {
            app(|a| { a.prefs.light = light; a.prefs.glass = 0.7; a.toasts.clear() });
            self.size((w as f32 * s) as i32, (h as f32 * s) as i32);
            self.spin(500);
            let mut low = vec![];
            for (i, p) in PAGES.iter().enumerate() {
                app(|a| a.go(p.0));
                self.spin(420);
                let c = self.picture(&format!("{}-{w}-{i:02}-{:?}", if light { "light" } else { "dark" }, p.0));
                if c < 150 { low.push(p.2) }
            }
            self.check(&format!("all pages draw, {} {w}x{h} {low:?}", if light { "light" } else { "dark" }), low.is_empty());
        }
        app(|a| { a.prefs.light = false; a.go(Page::Overview) });
        self.size((1440.0 * s) as i32, (900.0 * s) as i32);

        window::toggle_maximise(self.h);
        self.spin(400);
        self.check("maximise", window::maximised(self.h));
        self.picture("maximised");
        window::toggle_maximise(self.h);
        self.spin(300);
        for i in 0..60 { self.size(((1000 + i * 8) as f32 * s) as i32, ((660 + i * 4) as f32 * s) as i32) }
        let c = self.picture("resized");
        self.check("60 resizes in a row", c > 150);

        let (t, mut n, mut worst) = (Instant::now(), 0u32, Duration::ZERO);
        while t.elapsed() < Duration::from_secs(3) { pump(); let f = Instant::now(); frame(); worst = worst.max(f.elapsed()); n += 1 }
        let ms = t.elapsed().as_secs_f64() * 1000.0 / n as f64;
        self.check(&format!("frame time {ms:.2} ms on average, {:.1} ms worst (60 FPS needs 16.7)", worst.as_secs_f64() * 1000.0), ms < 16.0);

        window::minimise(self.h);
        self.spin(200);
        self.check("minimise", !window::visible(self.h));
        window::push(Ev::Show);
        self.spin(500);
        self.check("restore", window::visible(self.h));
        app(|a| a.prefs.close_to_tray = true);
        self.send(WM_CLOSE, 0, 0);
        self.check("close hides to the tray", !window::visible(self.h));
        window::push(Ev::Show);
        self.spin(300);
        self.check("reopen from the tray", window::visible(self.h));
        app(|a| a.prefs.close_to_tray = false);
        unsafe { let _ = PostMessageW(Some(self.h), WM_CLOSE, WPARAM(0), LPARAM(0)); }
        let t = Instant::now();
        let mut open = true;
        while open && t.elapsed() < Duration::from_secs(5) { open = pump(); if open { frame() } }
        self.check("close ends the app when the tray is off", !open);
    }
}

pub fn run(dir: &Path) {
    let crash = dir.join("crash.txt");
    std::panic::set_hook(Box::new(move |i| { let _ = std::fs::write(&crash, i.to_string()); }));
    assert!(std::env::var_os("BOREALIS_DATA").is_some(), "set BOREALIS_DATA to an empty folder first");
    let shell = Shell::new().expect("start");
    let h = shell.hwnd;
    SHELL.set(Some(shell));
    window::on_frame(frame);
    window::show(h);
    let mut t = Test { h, dir, log: String::new(), bad: 0 };
    t.all();
    let _ = writeln!(t.log, "\n{} problem(s)", t.bad);
    let _ = std::fs::write(dir.join("report.txt"), &t.log);
    SHELL.set(None);
}
