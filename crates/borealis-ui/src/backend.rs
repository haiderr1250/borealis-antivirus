//! Connects the window to the engine. Everything slow runs on worker threads.
use crate::{decompile, dotnet, java, stack};
use anyhow::{Context, Result, anyhow, bail};
use borealis_core::*;
use borealis_engine::Engine;
use borealis_monitor::Outcome;
use borealis_pe as pe;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Sender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub update_check: bool,
    /// 0 off, 1 daily, 2 weekly, 3 monthly
    pub schedule: usize,
    pub cpu_percent: i32,
    pub gaming: bool,
    pub notifications: bool,
    /// The question about starting with Windows was answered.
    pub asked_background: bool,
    pub close_to_tray: bool,
    pub light: bool,
    pub glass: f32,
    pub animation: f32,
    pub reduced_motion: bool,
    pub low_gpu: bool,
    pub high_refresh: bool,
    pub collapsed: bool,
    pub exclusions: Vec<PathBuf>,
    pub ransomware: bool,
    pub protected: Vec<PathBuf>,
    pub last_scan: Option<LastScan>,
    pub total_files: u64,
    pub total_threats: u64,
    pub last_update_check: u64,
}
impl Default for Prefs {
    fn default() -> Self {
        Self {
            update_check: false, schedule: 0, cpu_percent: 50, gaming: false, notifications: true, asked_background: false, close_to_tray: true, light: false, glass: 0.7, animation: 0.7,
            reduced_motion: false, low_gpu: false, high_refresh: false, collapsed: false, exclusions: vec![], ransomware: false, protected: vec![],
            last_scan: None, total_files: 0, total_threats: 0, last_update_check: 0,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct LastScan { pub time: u64, pub name: String, pub files: u64, pub found: u64, pub seconds: f64, pub cancelled: bool }

impl Prefs {
    pub fn load() -> Self {
        data_dir().ok().and_then(|d| std::fs::read(d.join("ui.json")).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    pub fn save(&self) -> Result<()> {
        let p = data_dir()?.join("ui.json");
        std::fs::write(p.with_extension("tmp"), serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(p.with_extension("tmp"), p)?;
        Ok(())
    }
    pub fn threads(&self) -> usize {
        let n = std::thread::available_parallelism().map_or(2, |n| n.get());
        if self.gaming { 1 } else { (n * self.cpu_percent.clamp(5, 100) as usize / 100).max(1) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level { Good, Info, Warn, Bad }

/// A flagged download, waiting for the user's decision.
#[derive(Clone)]
pub struct Alert {
    pub report: FileReport,
    pub reason: String,
    /// The website, if the browser wrote it into the file.
    pub source: Option<String>,
    /// The quarantine id. None when the file was only reported.
    pub item: Option<String>,
}

pub enum Msg {
    Toast(Level, String, String),
    ScanDone,
    Lab(Result<Box<Lab>, String>),
    Changed,
    Alert(Box<Alert>),
    Protection(bool),
    Ransomware(bool),
    Update(Result<Option<borealis_updater::Update>, String>),
    UpdateReady(Result<borealis_updater::Verified, String>),
    Picked(Pick, Vec<PathBuf>),
    Info { rules: usize, hashes: usize },
}
#[derive(Clone, PartialEq)]
pub enum Pick { Exe, Exclusion, Protected, Watch, Report, Code, KeepFiles, KeepFolder }

pub type Tx = Sender<Msg>;

// ---------------------------------------------------------------- scanning

pub struct Scan {
    pub name: String,
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub errors: AtomicU64,
    pub partial: AtomicU64,
    pub total: AtomicU64,
    pub counted: AtomicBool,
    pub paused: AtomicBool,
    pub cancel: AtomicBool,
    pub done: AtomicBool,
    pub current: Mutex<String>,
    pub found: Mutex<Vec<FileReport>>,
    pub failure: Mutex<Option<String>>,
    clock: Mutex<(f64, Option<Instant>)>,
}

impl Scan {
    pub fn seconds(&self) -> f64 {
        let c = self.clock.lock().unwrap();
        c.0 + c.1.map_or(0.0, |t| t.elapsed().as_secs_f64())
    }
    pub fn pause(&self, on: bool) {
        self.paused.store(on, Relaxed);
        let mut c = self.clock.lock().unwrap();
        if on { if let Some(t) = c.1.take() { c.0 += t.elapsed().as_secs_f64() } } else if c.1.is_none() { c.1 = Some(Instant::now()) }
    }
    /// None until every file has been counted: Borealis does not guess a percentage.
    pub fn progress(&self) -> Option<f32> {
        if self.done.load(Relaxed) && !self.cancel.load(Relaxed) { return Some(1.0) }
        let t = self.total.load(Relaxed);
        (self.counted.load(Relaxed) && t > 0).then(|| ((self.files.load(Relaxed) + self.errors.load(Relaxed)) as f32 / t as f32).min(1.0))
    }
    fn wait(&self) -> bool {
        while self.paused.load(Relaxed) && !self.cancel.load(Relaxed) { std::thread::sleep(Duration::from_millis(60)) }
        !self.cancel.load(Relaxed)
    }
}

pub fn quick_targets(cfg: &Config) -> Result<Vec<PathBuf>> {
    let var = |n: &str, tail: &str| std::env::var_os(n).map(|p| PathBuf::from(p).join(tail));
    let startup = r"Microsoft\Windows\Start Menu\Programs\Startup";
    let mut v: Vec<PathBuf> = [var("TEMP", ""), var("APPDATA", startup), var("ProgramData", startup), var("USERPROFILE", "Desktop")].into_iter().flatten().collect();
    v.extend(cfg.downloads.watched());
    let s = sysinfo::System::new_all().map_err(|e| anyhow!("cannot list running programs: {e:?}"))?;
    v.extend(s.processes().values().filter_map(|p| p.exe().map(Path::to_path_buf)));
    v.sort();
    v.dedup();
    v.retain(|p| p.exists());
    Ok(v)
}

pub enum Targets { Quick, Paths(Vec<PathBuf>) }

pub fn start_scan(name: &str, targets: Targets, prefs: &Prefs, tx: Tx) -> Arc<Scan> {
    let s = Arc::new(Scan {
        name: name.into(), files: 0.into(), bytes: 0.into(), errors: 0.into(), partial: 0.into(), total: 0.into(), counted: false.into(), paused: false.into(),
        cancel: false.into(), done: false.into(), current: Mutex::default(), found: Mutex::default(), failure: Mutex::default(), clock: Mutex::new((0.0, Some(Instant::now()))),
    });
    let (job, threads, skip) = (s.clone(), prefs.threads(), prefs.exclusions.clone());
    std::thread::spawn(move || {
        if let Err(e) = run_scan(&job, targets, threads, skip) { *job.failure.lock().unwrap() = Some(format!("{e:#}")) }
        job.pause(true);
        job.paused.store(false, Relaxed);
        job.done.store(true, Relaxed);
        let _ = tx.send(Msg::ScanDone);
    });
    s
}

fn run_scan(s: &Arc<Scan>, targets: Targets, threads: usize, mut skip: Vec<PathBuf>) -> Result<()> {
    let cfg = Config::load()?;
    let engine = Engine::new(&cfg)?;
    skip.push(data_dir()?.join("quarantine"));
    let targets = match targets { Targets::Quick => quick_targets(&cfg)?, Targets::Paths(p) => p };
    if !targets.iter().any(|t| t.exists()) { bail!("This file or folder does not exist or cannot be opened.") }
    let walk = |t: &PathBuf| {
        let skip = skip.clone();
        walkdir::WalkDir::new(t).follow_links(false).into_iter().filter_entry(move |e| !skip.iter().any(|x| e.path().starts_with(x)))
    };
    let (tx, rx) = sync_channel::<PathBuf>(512);
    let rx = Mutex::new(rx);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for e in targets.iter().flat_map(walk) {
                if !s.wait() { return }
                if e.map_or(true, |e| e.file_type().is_file()) { s.total.fetch_add(1, Relaxed); }
            }
            s.counted.store(true, Relaxed);
        });
        for _ in 0..threads {
            scope.spawn(|| {
                low_priority();
                loop {
                    let Ok(p) = rx.lock().unwrap().recv() else { return };
                    // Keep draining after a cancel so the walker never blocks on a full queue.
                    if !s.wait() { continue }
                    *s.current.lock().unwrap() = p.to_string_lossy().into_owned();
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.scan_file(&p))) {
                        Ok(Ok(r)) => {
                            s.files.fetch_add(1, Relaxed);
                            s.bytes.fetch_add(r.size, Relaxed);
                            if r.status == Status::NotFullyInspected { s.partial.fetch_add(1, Relaxed); }
                            if r.is_threat() {
                                let _ = log_event("detected", &r, "found by scan");
                                s.found.lock().unwrap().push(r);
                            }
                        }
                        _ => { s.errors.fetch_add(1, Relaxed); }
                    }
                }
            });
        }
        for e in targets.iter().flat_map(walk) {
            if !s.wait() { break }
            match e {
                Ok(e) if e.file_type().is_file() => if tx.send(e.into_path()).is_err() { break },
                Ok(_) => {}
                Err(_) => { s.errors.fetch_add(1, Relaxed); }
            }
        }
        drop(tx);
    });
    s.found.lock().unwrap().sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    Ok(())
}

fn low_priority() {
    use windows::Win32::System::Threading::*;
    // SAFETY: only changes the scheduling priority of the calling thread.
    unsafe { let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL); }
}

// ---------------------------------------------------------------- live protection

/// Download protection. Drop or `stop` ends it. Runs while Borealis is open, also in the tray.
pub struct Guard(Arc<AtomicBool>);
impl Guard { pub fn stop(&self) { self.0.store(true, Relaxed) } }
impl Drop for Guard { fn drop(&mut self) { self.stop() } }

pub fn start_protection(tx: Tx) -> Guard {
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    std::thread::spawn(move || {
        // The watcher is confirmed alive only if it survives its start-up checks.
        let started = Arc::new(AtomicBool::new(false));
        let (t2, st, s2) = (tx.clone(), started.clone(), s.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            if !st.load(Relaxed) && !s2.load(Relaxed) { let _ = t2.send(Msg::Protection(true)); }
        });
        let r = borealis_monitor::run(&|| s.load(Relaxed), &mut |p, source, res| {
            match &res {
                Ok((r, Outcome::Blocked { reason, id })) => { let _ = tx.send(Msg::Alert(Box::new(Alert { report: r.clone(), reason: reason.clone(), source, item: Some(id.clone()) }))); }
                Ok((r, Outcome::Warned(reason))) => { let _ = tx.send(Msg::Alert(Box::new(Alert { report: r.clone(), reason: reason.clone(), source, item: None }))); }
                _ => {}
            }
            let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let m = match res {
                Ok((_, Outcome::Allowed)) => return,
                Ok((_, Outcome::Warned(why))) => Msg::Toast(Level::Warn, "Suspicious download".into(), format!("{name}: {why}")),
                Ok((_, Outcome::Blocked { reason, .. })) => Msg::Toast(Level::Bad, "Download quarantined".into(), format!("{name}: {reason}")),
                Ok((_, Outcome::BlockFailed { reason, error })) => Msg::Toast(Level::Bad, "Could not block a download".into(), format!("{name}: {reason}, but {error}")),
                Err(e) => Msg::Toast(Level::Warn, "A download could not be checked".into(), format!("{name}: {e:#}")),
            };
            let _ = tx.send(m);
            let _ = tx.send(Msg::Changed);
        });
        started.store(true, Relaxed);
        if !s.load(Relaxed) {
            let _ = tx.send(Msg::Protection(false));
            if let Err(e) = r { let _ = tx.send(Msg::Toast(Level::Bad, "Protection stopped".into(), format!("{e:#}"))); }
        }
    });
    Guard(stop)
}

const BURST_FILES: usize = 30;
const BURST_WINDOW: Duration = Duration::from_secs(10);

/// Already-compressed formats look random too, so they are not evidence of encryption.
fn normally_random(p: &Path) -> bool {
    p.extension().is_some_and(|e| ["zip", "7z", "rar", "gz", "xz", "jpg", "jpeg", "png", "webp", "heic", "mp4", "mkv", "mov", "webm", "mp3", "m4a", "ogg", "flac", "docx", "xlsx", "pptx", "pdf"]
        .contains(&e.to_string_lossy().to_lowercase().as_str()))
}

/// How many of the changed files now look encrypted.
pub fn looks_encrypted(files: &[PathBuf]) -> (usize, usize) {
    let mut seen = 0;
    let hits = files.iter().filter(|p| !normally_random(p)).filter(|p| {
        let mut b = Vec::new();
        let ok = std::fs::File::open(p).and_then(|f| f.take(65536).read_to_end(&mut b)).is_ok() && b.len() >= 2048;
        if ok { seen += 1 }
        ok && pe::entropy(&b) > 7.6_f64.min(8.0 - 200.0 / b.len() as f64)
    }).count();
    (hits, seen)
}

/// Alerts on many files turning into encrypted-looking data. It never kills or deletes anything.
pub fn start_ransomware(folders: Vec<PathBuf>, tx: Tx) -> Guard {
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    std::thread::spawn(move || {
        let run = || -> Result<()> {
            use notify::{EventKind, RecursiveMode, Watcher};
            if folders.is_empty() { bail!("add at least one folder first") }
            let (etx, erx) = std::sync::mpsc::channel();
            let mut w = notify::recommended_watcher(etx)?;
            for f in &folders { w.watch(f, RecursiveMode::Recursive).with_context(|| format!("cannot watch {}", f.display()))? }
            let _ = tx.send(Msg::Ransomware(true));
            let mut changed: HashMap<PathBuf, Instant> = HashMap::new();
            let (mut checked, mut quiet_until) = (Instant::now(), Instant::now());
            while !s.load(Relaxed) {
                if let Ok(Ok(e)) = erx.recv_timeout(Duration::from_millis(250)) && matches!(e.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    changed.extend(e.paths.into_iter().map(|p| (p, Instant::now())));
                }
                if checked.elapsed() < Duration::from_secs(1) { continue }
                checked = Instant::now();
                changed.retain(|_, t| t.elapsed() < BURST_WINDOW);
                if changed.len() < BURST_FILES || quiet_until > Instant::now() { continue }
                let sample: Vec<PathBuf> = changed.keys().take(60).cloned().collect();
                let (hits, seen) = looks_encrypted(&sample);
                if seen >= 8 && hits * 10 >= seen * 7 {
                    quiet_until = Instant::now() + Duration::from_secs(60);
                    let dir = sample[0].parent().unwrap_or(&sample[0]).to_string_lossy().into_owned();
                    let detail = format!("{} files changed within 10 seconds and {hits} of {seen} checked look encrypted", changed.len());
                    let _ = log_event("ransomware_alert", &empty_report(&dir, 70), &detail);
                    let _ = tx.send(Msg::Toast(Level::Bad, "Possible ransomware activity".into(), format!("{dir}: {detail}. If you did not start this, disconnect from the network and turn off the PC.")));
                    let _ = tx.send(Msg::Changed);
                }
            }
            Ok(())
        };
        let r = run();
        if !s.load(Relaxed) { let _ = tx.send(Msg::Ransomware(false)); }
        if let Err(e) = r { let _ = tx.send(Msg::Toast(Level::Bad, "Ransomware monitor stopped".into(), format!("{e:#}"))); }
    });
    Guard(stop)
}

fn empty_report(path: &str, score: u8) -> FileReport {
    FileReport { path: path.into(), size: 0, sha256: String::new(), blake3: String::new(), file_type: "folder".into(), score, status: Status::Suspicious, evidence: vec![], members: vec![] }
}

// ---------------------------------------------------------------- isolated file analysis

#[derive(Serialize, Deserialize)]
pub struct Lab {
    pub report: FileReport,
    pub pe: Option<pe::PeInfo>,
    pub signature: String,
    pub strings: Vec<String>,
    pub resources: Vec<pe::Resource>,
    /// native, .NET or Java.
    pub language: String,
    pub disasm: Vec<String>,
    pub pseudo: Vec<String>,
    /// The parts of `pseudo`: one per class, or one per function in native programs.
    pub files: Vec<CodeFile>,
    pub functions: usize,
    /// False when the program was too big to decompile completely.
    pub complete: bool,
    /// The lines of a script or text file.
    pub text: Vec<String>,
    /// What the Windows functions it uses allow: name, explanation, functions.
    pub abilities: Vec<(String, String, String)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CodeFile { pub name: String, pub from: usize, pub to: usize }

/// Splits decompiled code into the files a programmer would have.
pub fn code_files(language: &str, lines: &[String]) -> Vec<CodeFile> {
    let mut v: Vec<CodeFile> = vec![];
    if language == ".NET" {
        let (mut from, mut space, mut usings) = (0, String::new(), None);
        for (i, l) in lines.iter().enumerate() {
            let head = l.strip_prefix("namespace ").map(|n| n.trim_end_matches(';').replace('.', "/") + "/").or_else(|| (l == "// No namespace").then(String::new));
            if let Some(n) = head {
                if v.is_empty() && i > 0 && usings.is_none() { usings = Some(CodeFile { name: "Used namespaces.cs".into(), from: 0, to: i }); from = i }
                space = n;
            } else if l == "}" {
                let mut words = lines[from..i].iter().find(|l| !l.starts_with([' ', '/', '[']) && l.ends_with('{')).map(|l| l.split_whitespace()).into_iter().flatten();
                let name = words.find(|w| matches!(*w, "class" | "struct" | "interface" | "enum")).and_then(|_| words.next()).unwrap_or("Code");
                let name = name.split(['<', ':', '{']).next().unwrap_or("Code");
                v.push(CodeFile { name: format!("{space}{name}.cs"), from, to: i + 1 });
                from = i + 1;
                while lines.get(from).is_some_and(String::is_empty) { from += 1 }
            }
        }
        if from < lines.len() { v.push(CodeFile { name: "Other code.cs".into(), from, to: lines.len() }) }
        v.extend(usings);
        return v;
    }
    for (i, l) in lines.iter().enumerate() {
        let name = if language == "Java" { l.strip_prefix("// ===== ").and_then(|n| n.strip_suffix(" =====")).map(|n| n.replace('.', "/") + ".java") }
            else if l.starts_with("// Address 0x") { lines.get(i + 1).and_then(|n| n.split(['(', ' ']).nth(1)).map(String::from) } else { None };
        if let Some(name) = name {
            if let Some(f) = v.last_mut() { f.to = i }
            v.push(CodeFile { name, from: i, to: lines.len() });
        }
    }
    v
}

/// A name from inside a suspicious file, made safe to use on the disk.
fn safe_part(t: &str) -> String {
    let c: String = t.chars().take(80).map(|c| if c.is_alphanumeric() || "_-$+. ".contains(c) { c } else { '_' }).collect();
    let c = c.trim_matches([' ', '.']);
    let stem = c.split('.').next().unwrap_or("").trim().to_lowercase();
    let device = matches!(stem.as_str(), "" | "con" | "prn" | "aux" | "nul" | "conin$" | "conout$") || (stem.chars().count() == 4 && (stem.starts_with("com") || stem.starts_with("lpt")));
    if device { format!("_{c}") } else { c.into() }
}

/// Writes the code as text files into a new folder. Nothing is overwritten.
pub fn save_code(folder: &Path, program: &str, native: bool, files: &[CodeFile], lines: &[String]) -> Result<(PathBuf, usize)> {
    let base = format!("{} code", safe_part(program));
    let root = (1..1000).map(|n| folder.join(if n == 1 { base.clone() } else { format!("{base} {n}") })).find(|p| !p.exists()).context("too many folders with this name")?;
    std::fs::create_dir_all(&root)?;
    if native { std::fs::write(root.join("program.c"), lines.join("\r\n"))?; return Ok((root, 1)) }
    let mut used = std::collections::HashSet::new();
    for f in files {
        let (name, end) = f.name.rsplit_once('.').unwrap_or((&f.name, "txt"));
        let parts: Vec<String> = name.split('/').filter(|p| !p.is_empty()).map(safe_part).collect();
        let stem = parts.join("\\");
        let (mut to, mut n) = (stem.clone(), 1);
        // Windows sees A and a as the same name; scrambled programs use both.
        while !used.insert(to.to_lowercase()) { n += 1; to = format!("{stem}_{n}") }
        let to = root.join(format!("{to}.{end}"));
        if let Some(d) = to.parent() { std::fs::create_dir_all(d)? }
        std::fs::write(&to, lines[f.from..f.to].join("\r\n")).with_context(|| format!("could not write {}", to.display()))?;
    }
    Ok((root, files.len()))
}

/// One file to look at. `inside` leads through archives: position and name at each level.
#[derive(Serialize, Deserialize, Clone)]
pub struct Job { pub path: PathBuf, pub inside: Vec<(usize, String)>, pub password: Option<String> }

/// Runs in a separate, memory-limited process, so a hostile file cannot crash the app.
pub fn analyze(job: Job, tx: Tx) {
    std::thread::spawn(move || { let _ = tx.send(Msg::Lab(run_worker(job).map(Box::new).map_err(|e| format!("{e:#}")))); });
}

fn run_worker(job: Job) -> Result<Lab> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::{Command, Stdio};
    use windows::Win32::{Foundation::HANDLE, System::JobObjects::*};
    if !job.path.is_file() { bail!("{} is not a file", job.path.display()) }
    let mut child = Command::new(std::env::current_exe()?).arg("--analyze-worker").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    // SAFETY: `job` is owned here and closed once; `info` is a valid struct of the stated size.
    // The worker waits for its input, so the limits apply before it reads the suspicious file.
    let limited = unsafe {
        (|| -> Result<OwnedHandle> {
            let job = CreateJobObjectW(None, None)?;
            let owned = OwnedHandle::from_raw_handle(job.0);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = 1;
            info.ProcessMemoryLimit = 3 << 30;
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const info).cast(), size_of_val(&info) as u32)?;
            AssignProcessToJobObject(job, HANDLE(child.as_raw_handle()))?;
            Ok(owned)
        })()
    };
    let _limits = match limited { Ok(j) => j, Err(e) => { let _ = child.kill(); return Err(e.context("could not isolate the analysis")) } };
    child.stdin.take().unwrap().write_all(&serde_json::to_vec(&job)?)?;
    let mut out = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || { let mut b = vec![]; out.read_to_end(&mut b).map(|_| b) });
    let start = Instant::now();
    while child.try_wait()?.is_none() && !reader.is_finished() {
        if start.elapsed() > Duration::from_secs(120) { let _ = child.kill(); bail!("the analysis took longer than 2 minutes and was stopped") }
        std::thread::sleep(Duration::from_millis(20));
    }
    let bytes = reader.join().map_err(|_| anyhow!("the analysis output could not be read"))??;
    let res: Result<Lab, String> = serde_json::from_slice(&bytes).context("the file could not be analysed: the isolated process stopped")?;
    res.map_err(|e| anyhow!(e))
}

pub fn worker_main() {
    let mut input = vec![];
    let r = std::io::stdin().read_to_end(&mut input).map_err(anyhow::Error::from).and_then(|_| worker(serde_json::from_slice(&input)?));
    let _ = std::io::stdout().write_all(&serde_json::to_vec(&r.map_err(|e| format!("{e:#}"))).unwrap_or_default());
}

/// The bytes of one file inside an archive. They stay in memory and are never written to disk.
fn extract(engine: &Engine, data: &[u8], index: usize, name: &str) -> Result<Vec<u8>> {
    let archive = borealis_engine::container(data).context("this is not an archive any more")?;
    let (mut n, mut found) = (0, None);
    borealis_archives::walk(archive, engine.limits.clone(), engine.password.as_deref(), &mut |e| {
        if n == index && e.path == name { found = e.data.map(<[u8]>::to_vec) }
        n += 1;
    });
    found.with_context(|| format!("{name} could not be read from the archive. It may be encrypted or damaged, or the archive has changed"))
}

fn worker(job: Job) -> Result<Lab> {
    let mut engine = Engine::new(&Config::load()?)?;
    engine.password = job.password.clone();
    let (report, data) = if job.inside.is_empty() {
        let r = engine.scan_file(&job.path)?;
        let d = if r.size <= borealis_engine::MAX_CONTENT_SCAN { std::fs::read(&job.path)? } else { vec![] };
        (r, d)
    } else {
        if std::fs::metadata(&job.path)?.len() > borealis_engine::MAX_CONTENT_SCAN { bail!("the archive is too large") }
        let mut d = std::fs::read(&job.path)?;
        for (i, n) in &job.inside { d = extract(&engine, &d, *i, n)? }
        (engine.scan_bytes(&job.inside.last().unwrap().1, &d), d)
    };
    let safe = std::panic::AssertUnwindSafe(&data);
    let info = std::panic::catch_unwind(|| pe::parse(&safe).ok()).ok().flatten();
    let signature = if info.is_none() { "Not a program".into() } else if !job.inside.is_empty() { "Not checked: Windows can only check files on the disk".into() } else {
        match pe::verify_signature(&job.path) {
            pe::Signature::Valid => "Valid".into(), pe::Signature::Invalid => "Invalid".into(), pe::Signature::NotEmbedded => "None embedded (Windows' own files are often signed separately)".to_string(),
        }
    };
    let mut language = String::from("native");
    let mut abilities = info.as_ref().map(|i| decompile::abilities(&i.imports)).unwrap_or_default();
    let guard = std::panic::AssertUnwindSafe(&engine);
    let managed = if info.as_ref().is_some_and(|i| i.is_dotnet) {
        std::panic::catch_unwind(|| pe::clr(&safe).and_then(|c| dotnet::decompile(&c))).ok().flatten().map(|r| {
            abilities.extend(decompile::abilities(&r.native));
            abilities.splice(0..0, stack::abilities(dotnet::ABILITIES, &r.calls, &r.texts));
            language = ".NET".into();
            r.out
        })
    } else if info.is_none() || borealis_engine::container(&safe).is_some() {
        // Also Java programs packed into an EXE: the JAR sits behind the starter.
        std::panic::catch_unwind(|| {
            let mut d = java::Decompiler::default();
            if safe.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) { d.add(&safe); } else if let Some(a) = borealis_engine::container(&safe) {
                borealis_archives::walk(a, guard.limits.clone(), guard.password.as_deref(), &mut |e| if e.path.ends_with(".class") && let Some(b) = e.data { d.add(b); });
            }
            d
        }).ok().filter(|d| !d.out.pseudo.is_empty()).map(|d| {
            abilities.splice(0..0, stack::abilities(java::ABILITIES, &d.calls, &d.texts));
            language = "Java".into();
            d.out
        })
    } else { None };
    // .NET files hold no native code worth reading, only a small starter.
    let code = if let Some(m) = managed { m } else { info.as_ref().filter(|i| !i.is_dotnet).and_then(|_| std::panic::catch_unwind(|| pe::image(&safe).map(|i| decompile::decompile(&i))).ok().flatten()).unwrap_or_default() };
    let resources = std::panic::catch_unwind(|| pe::resources(&safe)).unwrap_or_default();
    let archive = info.is_none() && borealis_engine::container(&data).is_some();
    let text = if info.is_none() && !archive && language != "Java" { decompile::text_lines(&data).unwrap_or_default() } else { vec![] };
    let mut strings = if archive || !text.is_empty() { vec![] } else { pe::strings(&data, 6, 20_000) };
    strings.iter_mut().for_each(|s| *s = s.chars().take(400).collect());
    let files = code_files(&language, &code.pseudo);
    Ok(Lab { files, language, report, pe: info, signature, strings, resources, disasm: code.asm, pseudo: code.pseudo, functions: code.functions, complete: code.complete, text, abilities })
}
// ---------------------------------------------------------------- Windows start-up entry

const RUN_KEY: windows::core::PCWSTR = windows::core::w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
const RUN_NAME: windows::core::PCWSTR = windows::core::w!("Borealis Anti Virus");

pub fn starts_with_windows() -> bool {
    use windows::Win32::System::Registry::*;
    // SAFETY: only asks whether the value exists; no buffer is passed.
    unsafe { RegGetValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_NAME, RRF_RT_REG_SZ, None, None, None).is_ok() }
}

pub fn set_start_with_windows(on: bool) -> Result<()> {
    use windows::Win32::System::Registry::*;
    // SAFETY: the strings are NUL-terminated and the byte length matches the buffer.
    unsafe {
        if on {
            let v: Vec<u16> = format!("\"{}\" --tray\0", std::env::current_exe()?.display()).encode_utf16().collect();
            RegSetKeyValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_NAME, REG_SZ.0, Some(v.as_ptr().cast()), (v.len() * 2) as u32).ok()?;
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_NAME).ok()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_split_and_saved_safely() {
        let l = |t: &str| t.lines().map(String::from).collect::<Vec<_>>();
        let net = l("using System;\n\nnamespace A.B;\n\npublic class One : Two {\n    void X() {\n    }\n}\n\ninternal enum E {\n    a = 1,\n}\n\n// No namespace\n\nclass Z<T> {\n}");
        let v = code_files(".NET", &net);
        assert_eq!(v.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["A/B/One.cs", "A/B/E.cs", "Z.cs", "Used namespaces.cs"]);
        assert_eq!(net[v[1].from], "internal enum E {");
        let java = l("// ===== a.B =====\nclass B {\n}\n\n// ===== a.b =====\nclass b {\n}\n// ===== ../../nul =====\nx");
        let v = code_files("Java", &java);
        assert_eq!(v.len(), 3);
        let c = code_files("native", &l("// Address 0x401000\ni64 sub_401000() {\n}\n\n// Address 0x401100\ni32 start() {\n}"));
        assert_eq!((c[0].name.as_str(), c[1].name.as_str(), c[0].to), ("sub_401000", "start", 4));
        let d = std::env::temp_dir().join(format!("borealis-code-test-{}", std::process::id()));
        let (root, n) = save_code(&d, "x.jar", false, &v, &java).unwrap();
        assert_eq!(n, 3);
        assert!(root.join("a\\B.java").is_file() && root.join("a\\b_2.java").is_file());
        let mut all = vec![];
        let mut todo = vec![d.clone()];
        while let Some(p) = todo.pop() { for e in std::fs::read_dir(p).unwrap().flatten() { if e.path().is_dir() { todo.push(e.path()) } else { all.push(e.path()) } } }
        assert!(all.len() == 3 && all.iter().all(|p| p.starts_with(&root)), "{all:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tells_encrypted_from_text() {
        let d = std::env::temp_dir().join(format!("borealis-ui-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (a, b) = (d.join("a.txt"), d.join("b.locked"));
        std::fs::write(&a, "an ordinary letter to a friend. ".repeat(500)).unwrap();
        let mut x = 0x9e3779b97f4a7c15u64;
        let noise: Vec<u8> = (0..16384).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 }).collect();
        std::fs::write(&b, noise).unwrap();
        assert_eq!(looks_encrypted(&[a, b]), (1, 2));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
