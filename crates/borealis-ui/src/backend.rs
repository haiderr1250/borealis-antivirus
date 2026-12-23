//! Connects the window to the engine. Everything slow runs on worker threads.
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
            update_check: false, schedule: 0, cpu_percent: 50, gaming: false, notifications: true, close_to_tray: true, light: false, glass: 0.7, animation: 0.7,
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

pub enum Msg {
    Toast(Level, String, String),
    ScanDone,
    Lab(Result<Box<Lab>, String>),
    Changed,
    Protection(bool),
    Ransomware(bool),
    Update(Result<Option<borealis_updater::Update>, String>),
    UpdateReady(Result<borealis_updater::Verified, String>),
    Picked(Pick, Vec<PathBuf>),
    Net(Vec<Conn>),
    Info { rules: usize, hashes: usize },
}
#[derive(Clone, PartialEq)]
pub enum Pick { Scan, Lab, Archive, Exe, Exclusion, Protected, Watch, ExtractTo(String), Report }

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

pub fn drives() -> Result<Vec<PathBuf>> {
    Ok(sysinfo::Disks::new_with_refreshed_list().map_err(|e| anyhow!("cannot list drives: {e:?}"))?.iter().map(|d| d.mount_point().to_path_buf()).collect())
}

pub enum Targets { Quick, Full, Paths(Vec<PathBuf>) }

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
    let targets = match targets { Targets::Quick => quick_targets(&cfg)?, Targets::Full => drives()?, Targets::Paths(p) => p };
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
        let r = borealis_monitor::run(&|| s.load(Relaxed), &mut |p, res| {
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
    pub disasm: Vec<String>,
    pub pseudo: Vec<String>,
    /// Packed size of each archive member, by path.
    pub compressed: HashMap<String, u64>,
    #[serde(skip)]
    pub head: Vec<u8>,
    #[serde(skip)]
    pub password: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Job { path: PathBuf, password: Option<String> }

pub const HEX_LIMIT: u64 = 1 << 20;

/// Runs in a separate, memory-limited process, so a hostile file cannot crash the app.
pub fn analyze(path: &Path, password: Option<String>, tx: Tx) {
    let path = path.to_path_buf();
    std::thread::spawn(move || { let _ = tx.send(Msg::Lab(run_worker(path, password).map(Box::new).map_err(|e| format!("{e:#}")))); });
}

fn run_worker(path: PathBuf, password: Option<String>) -> Result<Lab> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::{Command, Stdio};
    use windows::Win32::{Foundation::HANDLE, System::JobObjects::*};
    if !path.is_file() { bail!("{} is not a file", path.display()) }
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
    let _job = match limited { Ok(j) => j, Err(e) => { let _ = child.kill(); return Err(e.context("could not isolate the analysis")) } };
    child.stdin.take().unwrap().write_all(&serde_json::to_vec(&Job { path: path.clone(), password: password.clone() })?)?;
    let mut out = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || { let mut b = vec![]; out.read_to_end(&mut b).map(|_| b) });
    let start = Instant::now();
    while child.try_wait()?.is_none() && !reader.is_finished() {
        if start.elapsed() > Duration::from_secs(120) { let _ = child.kill(); bail!("the analysis took longer than 2 minutes and was stopped") }
        std::thread::sleep(Duration::from_millis(20));
    }
    let bytes = reader.join().map_err(|_| anyhow!("the analysis output could not be read"))??;
    let res: Result<Lab, String> = serde_json::from_slice(&bytes).context("the file could not be analysed: the isolated process stopped")?;
    let mut lab = res.map_err(|e| anyhow!(e))?;
    std::fs::File::open(&path)?.take(HEX_LIMIT).read_to_end(&mut lab.head)?;
    lab.password = password;
    Ok(lab)
}

pub fn worker_main() {
    let mut input = vec![];
    let r = std::io::stdin().read_to_end(&mut input).map_err(anyhow::Error::from).and_then(|_| worker(serde_json::from_slice(&input)?));
    let _ = std::io::stdout().write_all(&serde_json::to_vec(&r.map_err(|e| format!("{e:#}"))).unwrap_or_default());
}

fn worker(job: Job) -> Result<Lab> {
    let mut engine = Engine::new(&Config::load()?)?;
    engine.password = job.password;
    let report = engine.scan_file(&job.path)?;
    let data = if report.size <= borealis_engine::MAX_CONTENT_SCAN { std::fs::read(&job.path)? } else { vec![] };
    let safe = std::panic::AssertUnwindSafe(&data);
    let info = std::panic::catch_unwind(|| pe::parse(&safe).ok()).ok().flatten();
    let signature = if info.is_none() { "Not an executable".into() } else {
        match pe::verify_signature(&job.path) {
            pe::Signature::Valid => "Valid".into(), pe::Signature::Invalid => "Invalid".into(), pe::Signature::NotEmbedded => "None embedded (Windows' own files are often signed separately)".to_string(),
        }
    };
    let (disasm, pseudo) = std::panic::catch_unwind(|| pe::entry_code(&safe, 24576).map(|(b, ip, c)| disassemble(b, ip, c))).ok().flatten().unwrap_or_default();
    let resources = std::panic::catch_unwind(|| pe::resources(&safe)).unwrap_or_default();
    let mut compressed = HashMap::new();
    if !report.members.is_empty() { borealis_archives::walk(&data, engine.limits.clone(), engine.password.as_deref(), &mut |e| { compressed.insert(e.path.to_string(), e.compressed); }); }
    let mut strings = pe::strings(&data, 6, 20_000);
    strings.iter_mut().for_each(|s| s.truncate(400));
    Ok(Lab { report, pe: info, signature, strings, resources, disasm, pseudo, compressed, head: vec![], password: None })
}

/// Disassembly from the entry point, plus a line-by-line pseudocode reading of it.
pub fn disassemble(bits: u32, ip: u64, code: &[u8]) -> (Vec<String>, Vec<String>) {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, Mnemonic as M};
    let mut f = IntelFormatter::new();
    f.options_mut().set_space_after_operand_separator(true);
    f.options_mut().set_hex_prefix("0x");
    f.options_mut().set_hex_suffix("");
    let (mut asm, mut c) = (vec![], vec![format!("void entry_{ip:x}() {{")]);
    for i in Decoder::with_ip(bits, code, ip, DecoderOptions::NONE).iter().take(4000) {
        if i.is_invalid() { break }
        let mut t = String::new();
        f.format(&i, &mut t);
        asm.push(format!("{:012X}  {t}", i.ip()));
        let mut op = |n: u32| { let mut o = String::new(); if n < i.op_count() { let _ = f.format_operand(&i, &mut o, n); } o };
        let (a, b) = (op(0), op(1));
        let line = match i.mnemonic() {
            M::Nop | M::Int3 | M::Endbr64 => continue,
            M::Mov | M::Movzx | M::Movsx | M::Movsxd | M::Movaps | M::Movups | M::Movdqa | M::Movdqu => format!("{a} = {b};"),
            M::Lea => format!("{a} = &{b};"),
            M::Xor if a == b => format!("{a} = 0;"),
            M::Add => format!("{a} += {b};"), M::Sub => format!("{a} -= {b};"), M::Xor => format!("{a} ^= {b};"),
            M::And => format!("{a} &= {b};"), M::Or => format!("{a} |= {b};"), M::Shl => format!("{a} <<= {b};"), M::Shr | M::Sar => format!("{a} >>= {b};"),
            M::Inc => format!("{a}++;"), M::Dec => format!("{a}--;"), M::Push => format!("push({a});"), M::Pop => format!("{a} = pop();"),
            M::Cmp => format!("compare({a}, {b});"), M::Test => format!("test({a}, {b});"),
            _ => match i.flow_control() {
                FlowControl::Call | FlowControl::IndirectCall => format!("call({a});"),
                FlowControl::ConditionalBranch => format!("if ({:?}) goto loc_{:x};", i.condition_code(), i.near_branch_target()),
                FlowControl::UnconditionalBranch => format!("goto loc_{:x};", i.near_branch_target()),
                FlowControl::IndirectBranch => format!("goto {a};"),
                FlowControl::Return => "return;".into(),
                _ => format!("asm(\"{t}\");"),
            },
        };
        c.push(format!("    {line}  // {:x}", i.ip()));
    }
    if asm.is_empty() { return Default::default() }
    c.push("}".into());
    (asm, c)
}

// ---------------------------------------------------------------- archives

/// Extracts one member that was scanned as clean. Only its file name is used, never its stored path.
pub fn extract(archive: &Path, member: &str, password: Option<&str>, folder: &Path) -> Result<PathBuf> {
    let data = std::fs::read(archive)?;
    let engine = Engine::new(&Config::load()?)?;
    let mut res = Err(anyhow!("that file could not be read from the archive"));
    borealis_archives::walk(&data, engine.limits.clone(), password, &mut |e| {
        if e.path != member || res.is_ok() { return }
        let Some(d) = e.data else { return };
        res = (|| {
            let r = engine.scan_bytes(e.path, d);
            if r.is_threat() { bail!("extraction refused: this file was flagged ({})", risk_label(r.score)) }
            let name: String = member.rsplit(['/', '\\', '>', '!']).next().unwrap_or("").trim().chars().map(|c| if c.is_control() || "<>:\"|?*".contains(c) { '_' } else { c }).collect();
            let name = name.trim_end_matches(['.', ' ']);
            if name.is_empty() { bail!("the file has no usable name") }
            let to = folder.join(name);
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&to).with_context(|| format!("cannot create {} (it may already exist)", to.display()))?;
            f.write_all(d)?;
            // Tell Windows the file came from elsewhere, so SmartScreen and Office stay careful.
            let mut zone = to.clone().into_os_string();
            zone.push(":Zone.Identifier");
            let _ = std::fs::write(zone, "[ZoneTransfer]\r\nZoneId=3\r\n");
            Ok(to)
        })();
    });
    res
}

// ---------------------------------------------------------------- network

pub struct Conn { pub process: String, pub pid: u32, pub local: String, pub remote: String, pub state: &'static str }

pub fn connections() -> Vec<Conn> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use windows::Win32::NetworkManagement::IpHelper::*;
    let table = |family: u32| -> Vec<u8> {
        let mut size = 0u32;
        // SAFETY: the first call only asks for the size; the second writes at most `size` bytes into `buf`.
        unsafe {
            GetExtendedTcpTable(None, &mut size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);
            let mut buf = vec![0u8; size as usize + 4096];
            size = buf.len() as u32;
            if GetExtendedTcpTable(Some(buf.as_mut_ptr().cast()), &mut size, false, family, TCP_TABLE_OWNER_PID_ALL, 0) == 0 { buf } else { vec![] }
        }
    };
    let names: HashMap<u32, String> = sysinfo::System::new_all().map(|s| s.processes().iter().map(|(p, x)| (p.as_u32(), x.name().to_string_lossy().into_owned())).collect()).unwrap_or_default();
    let state = |s: u32| ["?", "Closed", "Listening", "Connecting", "Connecting", "Connected", "Closing", "Closing", "Closing", "Closing", "Closing", "Closed", "Closed"].get(s as usize).copied().unwrap_or("?");
    let (mut out, port) = (vec![], |p: u32| u16::from_be(p as u16));
    for (family, row) in [(2u32, size_of::<MIB_TCPROW_OWNER_PID>()), (23, size_of::<MIB_TCP6ROW_OWNER_PID>())] {
        let b = table(family);
        if b.len() < 4 { continue }
        let n = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
        for r in b[4..].chunks_exact(row).take(n) {
            // SAFETY: each chunk is exactly one row of plain integers; read_unaligned needs no alignment.
            let (l, rm, st, pid) = unsafe {
                if family == 2 {
                    let r = r.as_ptr().cast::<MIB_TCPROW_OWNER_PID>().read_unaligned();
                    (SocketAddr::from((Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()), port(r.dwLocalPort))), SocketAddr::from((Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()), port(r.dwRemotePort))), r.dwState, r.dwOwningPid)
                } else {
                    let r = r.as_ptr().cast::<MIB_TCP6ROW_OWNER_PID>().read_unaligned();
                    (SocketAddr::from((Ipv6Addr::from(r.ucLocalAddr), port(r.dwLocalPort))), SocketAddr::from((Ipv6Addr::from(r.ucRemoteAddr), port(r.dwRemotePort))), r.dwState, r.dwOwningPid)
                }
            };
            out.push(Conn { process: names.get(&pid).cloned().unwrap_or_else(|| "Unknown".into()), pid, local: l.to_string(), remote: if st == 2 { "-".into() } else { rm.to_string() }, state: state(st) });
        }
    }
    out.sort_by(|a, b| (a.state != "Connected", a.process.to_lowercase()).cmp(&(b.state != "Connected", b.process.to_lowercase())));
    out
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
    fn disassembles_and_lifts() {
        let (a, c) = disassemble(64, 0x1000, &[0x48, 0x89, 0xc8, 0x31, 0xc0, 0xc3]);
        assert_eq!(a.len(), 3);
        assert!(c.iter().any(|l| l.contains("rax = rcx;")) && c.iter().any(|l| l.contains("eax = 0;")) && c.iter().any(|l| l.contains("return;")), "{c:?}");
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
