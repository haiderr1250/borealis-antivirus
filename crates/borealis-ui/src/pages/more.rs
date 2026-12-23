use super::*;

impl App {
    /// One setting: title and explanation on the left, room for a control on the right. Returns its height.
    fn line(&self, ui: &Ui, p: P, w: f32, title: &str, sub: &str) -> f32 {
        let s = self.s;
        self.text(ui, [p[0], p[1]], self.fonts.body, self.text_col(), title);
        let h = self.wrapped(ui, [p[0], p[1] + 23.0 * s], w - 250.0 * s, self.fonts.small, self.dim(), sub);
        (h + 40.0 * s).max(56.0 * s)
    }
    fn switch(&self, ui: &Ui, id: &str, p: P, w: f32, title: &str, sub: &str, v: &mut bool, hit: &mut bool) -> f32 {
        let h = self.line(ui, p, w, title, sub);
        if self.toggle(ui, id, [p[0] + w - 46.0 * self.s, p[1] + 6.0 * self.s], v) { *hit = true }
        h
    }
    /// A titled card with folders or words that can be removed. Returns (height, index to remove, add clicked).
    fn list_card(&self, ui: &Ui, id: &str, p: P, w: f32, title: &str, sub: &str, v: &[String], add: &str) -> (f32, Option<usize>, bool) {
        let s = self.s;
        let h = 72.0 * s + v.len().max(1) as f32 * 38.0 * s + 14.0 * s;
        self.card(ui, p, [w, h]);
        self.text(ui, [p[0] + 20.0 * s, p[1] + 14.0 * s], self.fonts.bold, self.text_col(), title);
        let bw = if add.is_empty() { 0.0 } else { self.button_width(ui, ic::ADD, add) };
        let t = self.fit(ui, self.fonts.small, sub, w - bw - 50.0 * s);
        self.text(ui, [p[0] + 20.0 * s, p[1] + 38.0 * s], self.fonts.small, self.dim(), t);
        let added = bw > 0.0 && self.button_at(ui, &format!("{id}add"), [p[0] + w - bw - 16.0 * s, p[1] + 14.0 * s], [bw, 36.0 * s], ic::ADD, add, NONE, true);
        if v.is_empty() { self.text(ui, [p[0] + 20.0 * s, p[1] + 76.0 * s], self.fonts.body, self.dim(), "None"); }
        let mut gone = None;
        for (i, t) in v.iter().enumerate() {
            let q = [p[0] + 14.0 * s, p[1] + 68.0 * s + i as f32 * 38.0 * s];
            self.row_back(ui, q, w - 22.0 * s, 36.0 * s, false);
            let t = self.fit(ui, self.fonts.body, t, w - 100.0 * s);
            self.text(ui, [q[0] + 12.0 * s, q[1] + 7.0 * s], self.fonts.body, self.text_col(), t);
            if self.button_at(ui, &format!("{id}{i}"), [q[0] + w - 68.0 * s, q[1] + 4.0 * s], [32.0 * s, 27.0 * s], ic::CLOSE, "", NONE, true) { gone = Some(i) }
            self.tip(ui, "Remove");
        }
        (h + 14.0 * s, gone, added)
    }
    fn status_card(&self, ui: &Ui, id: &str, p: P, w: f32, on: bool, live: bool, title: &str, body: &str) -> (f32, bool) {
        let s = self.s;
        let h = 150.0 * s;
        let c = if live { self.ok_col() } else { AMBER };
        self.glass(ui, p, [w, h], 18.0 * s, a(c, 0.4));
        if live && !self.prefs.reduced_motion { *self.busy_anim.borrow_mut() = true }
        self.shield(ui, [p[0] + 88.0 * s, p[1] + h / 2.0], 38.0 * s, c, if live { "ok" } else { "!" });
        self.text(ui, [p[0] + 178.0 * s, p[1] + 34.0 * s], self.fonts.title, self.text_col(), title);
        self.wrapped(ui, [p[0] + 178.0 * s, p[1] + 74.0 * s], w - 290.0 * s, self.fonts.body, self.dim(), body);
        let mut v = on;
        (h + 14.0 * s, self.toggle(ui, id, [p[0] + w - 76.0 * s, p[1] + h / 2.0 - 13.0 * s], &mut v))
    }

    pub(super) fn realtime(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let w = z[0];
        let mut y = p[1] + self.heading(ui, p, w, "Real-Time Protection", "Checks new files in your download folders as they arrive. It works while Borealis is open or in the tray. Keep Microsoft Defender on as well.");
        let (on, live) = (self.guard.is_some(), self.guard_live);
        let (h, hit) = self.status_card(ui, "rt", [p[0], y], w, on, live, if live { "Watching" } else if on { "Starting..." } else { "Off" }, if live { "Files are checked once they finish downloading." } else { "New downloads are not being checked." });
        if hit { self.set_protection(!on) }
        y += h;
        // reaction
        self.card(ui, [p[0], y], [w, 146.0 * s]);
        let (ix, iw) = (p[0] + 20.0 * s, w - 40.0 * s);
        self.line(ui, [ix, y + 16.0 * s], iw, "When a file is flagged", "Quarantine moves it to an encrypted store. Warn only tells you.");
        let mut sel = usize::from(self.cfg.downloads.action == GuardAction::Quarantine);
        let old = sel;
        self.tabs(ui, "guardact", [p[0] + w - 196.0 * s, y + 18.0 * s], &["Warn", "Quarantine"], &mut sel);
        if sel != old { self.edit_config(|c| c.downloads.action = if sel == 1 { GuardAction::Quarantine } else { GuardAction::Warn }); if on { self.set_protection(true) } }
        self.line(ui, [ix, y + 82.0 * s], iw, "Sensitivity", &format!("React at a risk score of {} or higher. Lower catches more, but also flags more harmless files.", self.cfg.downloads.block_score));
        let mut v = self.cfg.downloads.block_score as f32;
        if self.slider(ui, "guardscore", [p[0] + w - 216.0 * s, y + 90.0 * s], 190.0 * s, &mut v, 20.0, 100.0) { let n = v.round() as u8; self.edit_config(|c| c.downloads.block_score = n); if on { self.set_protection(true) } } else { self.cfg.downloads.block_score = v.round() as u8 }
        y += 160.0 * s;
        // folders
        let f = self.cfg.downloads.watched();
        let names: Vec<String> = f.iter().map(|p| p.display().to_string()).collect();
        let (h, gone, add) = self.list_card(ui, "wf", [p[0], y], w, "Watched folders", "New files in these folders are checked.", &names, "Add folder");
        if add { self.pick(Pick::Watch) }
        if let Some(i) = gone {
            if f.len() == 1 { self.toast(Level::Info, "At least one folder is needed", "Turn protection off instead if you do not want it.".into()) }
            else { let mut f = f; f.remove(i); self.edit_config(|c| c.downloads.folders = f); if on { self.set_protection(true) } }
        }
        y += h;
        // blocked types and websites
        for site in [false, true] {
            let v = if site { self.cfg.downloads.blocked_domains.clone() } else { self.cfg.downloads.blocked_extensions.clone() };
            let (title, sub, hint) = if site { ("Blocked websites", "Downloads from these sites are always flagged. This relies on the source that browsers write into the file.", "example.com") } else { ("Blocked file types", "Downloads of these types are always flagged.", "scr") };
            let (h, gone, _) = self.list_card(ui, if site { "bd" } else { "be" }, [p[0], y], w, title, sub, &v, "");
            let mut t = std::mem::take(if site { &mut self.input_domain } else { &mut self.input_ext });
            let enter = self.field(ui, if site { "indom" } else { "inext" }, [p[0] + w - 276.0 * s, y + 16.0 * s], 180.0 * s, hint, &mut t, false);
            let go = self.button_at(ui, if site { "adddom" } else { "addext" }, [p[0] + w - 86.0 * s, y + 14.0 * s], [70.0 * s, 34.0 * s], "", "Add", NONE, !t.trim().is_empty());
            let clean = t.trim().trim_start_matches('.').to_lowercase();
            let mut change = false;
            if (enter || go) && !clean.is_empty() {
                let clean = if site { clean.trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("").to_string() } else { clean };
                self.edit_config(|c| { let l = if site { &mut c.downloads.blocked_domains } else { &mut c.downloads.blocked_extensions }; if !l.contains(&clean) { l.push(clean) } });
                t.clear();
                change = true;
            }
            *(if site { &mut self.input_domain } else { &mut self.input_ext }) = t;
            if let Some(i) = gone { self.edit_config(|c| { let l = if site { &mut c.downloads.blocked_domains } else { &mut c.downloads.blocked_extensions }; if i < l.len() { l.remove(i); } }); change = true }
            if change && on { self.set_protection(true) }
            y += h;
        }
        y - p[1] + 12.0 * s
    }

    pub(super) fn network(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let hh = self.heading(ui, p, z[0], "Network Monitor", "The TCP connections of this computer right now, and the program behind each. This is a list to look at: Borealis does not block or judge connections.");
        let y = p[1] + hh;
        let h = (z[1] - hh - 20.0 * s).max(320.0 * s);
        self.card(ui, [p[0], y], [z[0], h]);
        let mut q = std::mem::take(&mut self.search);
        self.field(ui, "netq", [p[0] + 16.0 * s, y + 12.0 * s], 280.0 * s, "Search program or address", &mut q, false);
        let f = q.trim().to_lowercase();
        self.search = q;
        let l: Vec<&Conn> = self.conns.iter().filter(|c| f.is_empty() || c.process.to_lowercase().contains(&f) || c.remote.contains(&f) || c.local.contains(&f)).collect();
        let on = self.conns.iter().filter(|c| c.state == "Connected").count();
        self.text(ui, [p[0] + 316.0 * s, y + 18.0 * s], self.fonts.small, self.dim(), if self.conns_at.is_none() || self.conns.is_empty() { "Reading...".into() } else { format!("{on} connected, {} in total, refreshed every 4 seconds", self.conns.len()) });
        let w = z[0] - 28.0 * s;
        let c = [14.0 * s, w * 0.27, w * 0.36, w * 0.62, w * 0.87];
        for (x, t) in c.iter().zip(["Program", "ID", "This computer", "Remote address", "State"]) { self.text(ui, [p[0] + 14.0 * s + x, y + 54.0 * s], self.fonts.small, self.dim(), t); }
        self.rows(ui, "net", [p[0] + 14.0 * s, y + 76.0 * s], [z[0] - 22.0 * s, h - 88.0 * s], l.len(), 34.0 * s, |i, q, w| {
            let r = l[i];
            self.row_back(ui, q, w, 34.0 * s, false);
            for (k, t) in [&r.process, &r.pid.to_string(), &r.local, &r.remote].into_iter().enumerate() {
                let t = self.fit(ui, self.fonts.body, t, c[k + 1] - c[k] - 10.0 * s);
                self.text(ui, [q[0] + c[k], q[1] + 6.0 * s], self.fonts.body, if k == 0 { self.text_col() } else { self.dim() }, t);
            }
            self.pill(ui, [q[0] + c[4], q[1] + 5.0 * s], match r.state { "Connected" => GREEN, "Listening" => BLUE, _ => self.dim() }, r.state);
        });
        hh + h + 12.0 * s
    }

    pub(super) fn ransomware(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let w = z[0];
        let mut y = p[1] + self.heading(ui, p, w, "Ransomware Protection", "Watches chosen folders for many files being changed or scrambled in a short time.");
        let (on, live) = (self.prefs.ransomware, self.ransom_live);
        let none = self.prefs.protected.is_empty();
        let (h, hit) = self.status_card(ui, "rw", [p[0], y], w, on, live, if live { "Watching" } else if on && none { "Add a folder" } else if on { "Not running" } else { "Off" }, if on && none { "Choose at least one folder to watch below." } else { "You get a warning if a folder starts changing in a way that looks like ransomware." });
        if hit { self.set_ransomware(!on) }
        y += h;
        let names: Vec<String> = self.prefs.protected.iter().map(|p| p.display().to_string()).collect();
        let (h, gone, add) = self.list_card(ui, "pf", [p[0], y], w, "Protected folders", "For example Documents and Pictures.", &names, "Add folder");
        if add { self.pick(Pick::Protected) }
        if let Some(i) = gone { self.prefs.protected.remove(i); self.set_ransomware(on) }
        y += h;
        self.card(ui, [p[0], y], [w, 122.0 * s]);
        self.text(ui, [p[0] + 20.0 * s, y + 14.0 * s], self.fonts.bold, self.text_col(), "What this can and cannot do");
        self.wrapped(ui, [p[0] + 20.0 * s, y + 42.0 * s], w - 40.0 * s, self.fonts.body, self.dim(), "This is an early warning. It cannot stop a program or undo changes, because that needs a signed Windows driver. The best protection is a backup that is not connected to this computer. Windows also has \"Controlled folder access\", which can block changes.");
        y + 136.0 * s - p[1]
    }

    pub(super) fn quarantine_page(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let hh = self.heading(ui, p, z[0], "Quarantine", "Files here are encrypted and cannot run. Nothing is deleted unless you say so.");
        let y = p[1] + hh;
        let h = (z[1] - hh - 20.0 * s).max(320.0 * s);
        self.card(ui, [p[0], y], [z[0], h]);
        if self.items.is_empty() { self.empty(ui, [p[0], y], [z[0], h], ic::LOCK, "Quarantine is empty", "Files you quarantine will appear here."); return hh + h + 12.0 * s }
        let w = z[0] - 28.0 * s;
        let act = 284.0 * s;
        let c = [14.0 * s, 14.0 * s + (w - act) * 0.42, 14.0 * s + (w - act) * 0.62, 14.0 * s + (w - act) * 0.82];
        for (x, t) in c.iter().zip(["File", "Severity", "Date", "Size"]) { self.text(ui, [p[0] + 14.0 * s + x, y + 14.0 * s], self.fonts.small, self.dim(), t); }
        let mut hit = None;
        self.rows(ui, "quar", [p[0] + 14.0 * s, y + 38.0 * s], [z[0] - 22.0 * s, h - 50.0 * s], self.items.len(), 62.0 * s, |i, q, w| {
            let r = &self.items[i];
            self.row_back(ui, q, w, 62.0 * s, false);
            let path = r.original_path.display().to_string();
            let cw = c[1] - c[0] - 10.0 * s;
            let n = self.fit(ui, self.fonts.body, name_of(&path), cw);
            self.text(ui, [q[0] + c[0], q[1] + 9.0 * s], self.fonts.body, self.text_col(), n);
            let l = self.fit(ui, self.fonts.small, &format!("{}  -  {path}", r.reason), cw);
            self.text(ui, [q[0] + c[0], q[1] + 34.0 * s], self.fonts.small, self.dim(), l);
            self.pill(ui, [q[0] + c[1], q[1] + 19.0 * s], risk_color(r.score), &format!("{} {}", risk_label(r.score), r.score));
            let t = self.fit(ui, self.fonts.body, &ago(r.time), c[3] - c[2] - 6.0 * s);
            self.text(ui, [q[0] + c[2], q[1] + 20.0 * s], self.fonts.body, self.dim(), t);
            self.text(ui, [q[0] + c[3], q[1] + 20.0 * s], self.fonts.body, self.dim(), bytes(r.size));
            for (k, (t, bw)) in [("Details", 82.0), ("Restore", 82.0), ("Delete", 76.0)].iter().enumerate() {
                if self.button_at(ui, &format!("q{k}_{i}"), [q[0] + w - [272.0, 184.0, 96.0][k] * s, q[1] + 14.0 * s], [bw * s, 32.0 * s], "", t, if k == 2 { RED } else { NONE }, true) { hit = Some((k, i)) }
            }
        });
        if let Some((k, i)) = hit { let r = self.items[i].clone(); self.question(match k { 0 => Ask::Details(r), 1 => Ask::Restore(r, false), _ => Ask::Delete(r) }) }
        hh + h + 12.0 * s
    }

    pub(super) fn history_page(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let hh = self.heading(ui, p, z[0], "Detection History", "What Borealis found and did. This log stays on your computer.");
        let y = p[1] + hh;
        let h = (z[1] - hh - 20.0 * s).max(320.0 * s);
        self.card(ui, [p[0], y], [z[0], h]);
        let mut q = std::mem::take(&mut self.search);
        self.field(ui, "histq", [p[0] + 16.0 * s, y + 12.0 * s], 280.0 * s, "Search", &mut q, false);
        let f = q.trim().to_lowercase();
        self.search = q;
        let l: Vec<&HistoryEntry> = self.history.iter().rev().filter(|e| f.is_empty() || e.path.to_lowercase().contains(&f) || e.event.to_lowercase().contains(&f) || e.sha256.starts_with(&f)).collect();
        if l.is_empty() { self.empty(ui, [p[0], y], [z[0], h], ic::HISTORY, if f.is_empty() { "No events yet" } else { "No match" }, if f.is_empty() { "Findings and quarantine actions will appear here." } else { "Try another word." }) }
        else {
            self.rows(ui, "hist", [p[0] + 14.0 * s, y + 54.0 * s], [z[0] - 22.0 * s, h - 66.0 * s], l.len(), 40.0 * s, |i, q, w| {
                self.event_row(ui, q, w, 40.0 * s, l[i]);
                if !l[i].detail.is_empty() && ui.is_mouse_hovering_rect(q, [q[0] + w, q[1] + 40.0 * s]) && ui.is_window_hovered() { ui.tooltip_text(format!("Score {}/100. {}", l[i].score, l[i].detail)) }
            });
        }
        hh + h + 12.0 * s
    }

    pub(super) fn intel(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let w = z[0];
        let mut y = p[1] + self.heading(ui, p, w, "Threat Intelligence", "The knowledge Borealis uses to recognise threats.");
        let g = 14.0 * s;
        let cw = (w - 2.0 * g) / 3.0;
        let (r, h) = self.info.map_or(("...".into(), "...".into()), |(r, h)| (r.to_string(), h.to_string()));
        self.stat(ui, [p[0], y], [cw, 76.0 * s], ic::FILE, &r, "YARA rules loaded", GREEN);
        self.stat(ui, [p[0] + cw + g, y], [cw, 76.0 * s], ic::GLOBE, &h, "Known-bad file hashes", BLUE);
        self.stat(ui, [p[0] + 2.0 * (cw + g), y], [cw, 76.0 * s], ic::CHECK, &self.cfg.trusted_hashes.len().to_string(), "Files you trust", PURPLE);
        y += 90.0 * s;
        self.card(ui, [p[0], y], [w, 130.0 * s]);
        self.text(ui, [p[0] + 20.0 * s, y + 14.0 * s], self.fonts.bold, self.text_col(), "This is still a small set");
        self.wrapped(ui, [p[0] + 20.0 * s, y + 42.0 * s], w - 40.0 * s, self.fonts.body, self.dim(), "Big antivirus companies know hundreds of millions of files. Borealis mostly relies on how a file is built, so it will miss many real threats. Use it next to Microsoft Defender, not instead of it.");
        y += 144.0 * s;
        self.card(ui, [p[0], y], [w, 168.0 * s]);
        self.text(ui, [p[0] + 20.0 * s, y + 14.0 * s], self.fonts.bold, self.text_col(), "Add your own");
        self.wrapped(ui, [p[0] + 20.0 * s, y + 42.0 * s], w - 40.0 * s, self.fonts.body, self.dim(), "Put YARA rules in the \"rules\" folder and SHA-256 hashes, one per line, in \"hashes.txt\". They are used from the next scan on.");
        let dir = data_dir();
        let t = self.fit(ui, self.fonts.mono, &dir.as_ref().map_or("-".into(), |d| d.display().to_string()), w - 240.0 * s);
        self.text(ui, [p[0] + 20.0 * s, y + 118.0 * s], self.fonts.mono, self.text_col(), t);
        let bw = self.button_width(ui, ic::FOLDER, "Open folder");
        if self.button_at(ui, "opendata", [p[0] + w - bw - 20.0 * s, y + 108.0 * s], [bw, 40.0 * s], ic::FOLDER, "Open folder", NONE, dir.is_ok()) && let Ok(d) = dir {
            let r = std::fs::create_dir_all(d.join("rules")).and_then(|_| std::process::Command::new("explorer.exe").arg(&d).spawn().map(|_| ()));
            if let Err(e) = r { self.toast(Level::Warn, "The folder did not open", e.to_string()) }
        }
        y += 182.0 * s;
        let t = self.cfg.trusted_hashes.clone();
        let (h, gone, _) = self.list_card(ui, "th", [p[0], y], w, "Files you trust", "These exact files are never flagged. The list shows their SHA-256.", &t, "");
        if let Some(i) = gone { self.edit_config(|c| if i < c.trusted_hashes.len() { c.trusted_hashes.remove(i); }) }
        y + h - p[1] + 12.0 * s
    }

    pub(super) fn updates(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let w = z[0];
        let mut y = p[1] + self.heading(ui, p, w, "Updates", "Updates come from GitHub. Each one must carry a valid signature before it can be installed.");
        self.glass(ui, [p[0], y], [w, 210.0 * s], 18.0 * s, a(BLUE, 0.25));
        self.logo(ui, [p[0] + 26.0 * s, y + 28.0 * s], 92.0 * s);
        let x = p[0] + 146.0 * s;
        self.text(ui, [x, y + 28.0 * s], self.fonts.title, self.text_col(), format!("Version {}", env!("CARGO_PKG_VERSION")));
        let st = if self.update_state.is_empty() { if self.prefs.last_update_check == 0 { "Not checked yet.".into() } else { format!("Last checked {}.", ago(self.prefs.last_update_check)) } } else { self.update_state.clone() };
        self.wrapped(ui, [x, y + 68.0 * s], w - 180.0 * s, self.fonts.body, self.dim(), &st);
        let ready = self.verified.is_some();
        let list = [(ic::UPDATE, "Check for updates", if self.update.is_none() { GREEN } else { NONE }, !self.update_busy), (ic::DOWNLOAD, if ready { "Install" } else { "Download" }, GREEN, !self.update_busy && self.update.is_some())];
        match self.buttons(ui, "upd", [x, y + 142.0 * s], if self.update.is_some() { &list } else { &list[..1] }) {
            Some(0) => self.check_updates(),
            Some(_) if ready => self.question(Ask::InstallUpdate),
            Some(_) => if let Some(u) = self.update.clone() {
                self.update_busy = true;
                self.update_state = format!("Downloading {}...", bytes(u.size));
                let tx = self.tx.clone();
                std::thread::spawn(move || { let _ = tx.send(Msg::UpdateReady(borealis_updater::download(&u).map_err(|e| format!("{e:#}")))); });
            },
            None => {}
        }
        y += 224.0 * s;
        self.card(ui, [p[0], y], [w, 84.0 * s]);
        let mut hit = false;
        let mut v = self.prefs.update_check;
        self.switch(ui, "autoupd", [p[0] + 20.0 * s, y + 16.0 * s], w - 40.0 * s, "Check once a day", "Asks GitHub for the newest version. Nothing is installed without your approval.", &mut v, &mut hit);
        if hit { self.prefs.update_check = v; self.save() }
        y + 98.0 * s - p[1]
    }

    pub(super) fn settings(&mut self, ui: &Ui, p: P, z: P) -> f32 {
        let s = self.s;
        let w = z[0];
        let mut y = p[1] + self.heading(ui, p, w, "Settings", "Changes are saved right away.");
        let (x, iw) = (p[0] + 20.0 * s, w - 40.0 * s);
        let section = |y: f32, h: f32, t: &str| { self.card(ui, [p[0], y], [w, h]); self.text(ui, [x, y + 14.0 * s], self.fonts.bold, self.ok_col(), t); y + 48.0 * s };
        let mut pr = self.prefs.clone();
        let mut hit = false;
        // The text can wrap on narrow windows, so each card uses the height measured last time.
        let height = |id: &str| self.anims.borrow().get(id).copied().unwrap_or(300.0 * s);

        let top = y;
        y = section(y, height("h_prot"), "Protection");
        let (mut rt, mut rthit) = (self.guard.is_some(), false);
        y += self.switch(ui, "s_rt", [x, y], iw, "Real-time protection", "Check new downloads while Borealis is open or in the tray.", &mut rt, &mut rthit);
        let (mut au, mut auhit) = (self.autostart, false);
        y += self.switch(ui, "s_auto", [x, y], iw, "Start with Windows", "Opens quietly in the tray when you sign in.", &mut au, &mut auhit);
        y += self.switch(ui, "s_tray", [x, y], iw, "Keep running when closed", "Closing the window leaves protection on in the tray.", &mut pr.close_to_tray, &mut hit);
        y += self.switch(ui, "s_upd", [x, y], iw, "Automatic update checks", "Once a day, from GitHub. You approve every install.", &mut pr.update_check, &mut hit);
        let h1 = y - top + 6.0 * s;
        y = top + h1 + 14.0 * s;

        let top = y;
        y = section(y, height("h_scan"), "Scanning");
        let h = self.line(ui, [x, y], iw, "Scheduled Smart Scan", "Runs when it is due and Borealis is open or in the tray.");
        self.tabs(ui, "s_sched", [x + iw - 262.0 * s, y + 4.0 * s], &["Off", "Daily", "Weekly", "Monthly"], &mut pr.schedule);
        hit |= pr.schedule != self.prefs.schedule;
        y += h;
        let h = self.line(ui, [x, y], iw, "Processor limit", &format!("Scans use up to {}% of your processor cores. Used from the next scan on.", pr.cpu_percent));
        let mut v = pr.cpu_percent as f32;
        hit |= self.slider(ui, "s_cpu", [x + iw - 200.0 * s, y + 6.0 * s], 190.0 * s, &mut v, 10.0, 100.0);
        pr.cpu_percent = v.round() as i32;
        y += h;
        y += self.switch(ui, "s_game", [x, y], iw, "Gaming mode", "No scheduled scans, and only serious alerts.", &mut pr.gaming, &mut hit);
        y += self.switch(ui, "s_note", [x, y], iw, "Notifications", "Show alerts in the corner and from the tray. The bell always keeps a list.", &mut pr.notifications, &mut hit);
        let h2 = y - top + 6.0 * s;
        y = top + h2 + 14.0 * s;

        let top = y;
        y = section(y, height("h_look"), "Appearance");
        let mut dark = !pr.light;
        y += self.switch(ui, "s_dark", [x, y], iw, "Dark mode", "Turn off for a light look.", &mut dark, &mut hit);
        pr.light = !dark;
        for (id, t, sub, v) in [("s_glass", "Glass intensity", "How see-through the panels are.", &mut pr.glass), ("s_anim", "Animation speed", "How quickly things move.", &mut pr.animation)] {
            let h = self.line(ui, [x, y], iw, t, sub);
            hit |= self.slider(ui, id, [x + iw - 200.0 * s, y + 6.0 * s], 190.0 * s, v, 0.0, 1.0);
            y += h;
        }
        y += self.switch(ui, "s_motion", [x, y], iw, "Reduced motion", "Turns animations off.", &mut pr.reduced_motion, &mut hit);
        y += self.switch(ui, "s_gpu", [x, y], iw, "Low graphics use", "A still background, for laptops and older computers.", &mut pr.low_gpu, &mut hit);
        y += self.switch(ui, "s_hz", [x, y], iw, "High refresh rate", "Follows your monitor instead of 60 frames per second.", &mut pr.high_refresh, &mut hit);
        let h3 = y - top + 6.0 * s;
        y = top + h3 + 14.0 * s;

        { let mut m = self.anims.borrow_mut(); for (k, v) in [("h_prot", h1), ("h_scan", h2), ("h_look", h3)] { m.insert(k.into(), v); } }
        self.prefs = pr;
        if hit { self.save() }
        if rthit { self.set_protection(rt) }
        if auhit { match set_start_with_windows(au) { Ok(()) => self.autostart = starts_with_windows(), Err(e) => self.toast(Level::Bad, "Windows did not accept the change", format!("{e:#}")) } }

        let names: Vec<String> = self.prefs.exclusions.iter().map(|p| p.display().to_string()).collect();
        let (h, gone, add) = self.list_card(ui, "exc", [p[0], y], w, "Folders to skip", "Scans ignore these folders. Threats inside them will not be found.", &names, "Add folder");
        if add { self.pick(Pick::Exclusion) }
        if let Some(i) = gone { self.prefs.exclusions.remove(i); self.save() }
        y += h;
        self.card(ui, [p[0], y], [w, 112.0 * s]);
        self.text(ui, [x, y + 14.0 * s], self.fonts.bold, self.ok_col(), "Privacy");
        self.wrapped(ui, [x, y + 44.0 * s], iw, self.fonts.body, self.dim(), "Your files, file names and results never leave this computer. There is no account and no tracking. The only internet connection Borealis makes is to GitHub, when it checks for or downloads an update.");
        y + 126.0 * s - p[1]
    }
}
