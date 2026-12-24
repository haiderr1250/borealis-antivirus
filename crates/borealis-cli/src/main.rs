use anyhow::{Result, anyhow, bail};
use borealis_core::*;
use borealis_engine::Engine;
use borealis_monitor::Outcome;
use clap::{Parser, Subcommand, ValueEnum};
use rayon::prelude::*;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

#[derive(Parser)]
#[command(name = "borealis-cli", version, about = "Borealis Anti Virus command line")]
struct Cli {
    /// Structured output for scripts
    #[arg(long, global = true)]
    json: bool,
    /// Leave out to open the menu
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan files. Exit code 2 means something was found
    Scan {
        #[arg(long, group = "target")]
        quick: bool,
        #[arg(long, group = "target")]
        full: bool,
        #[arg(long, group = "target")]
        path: Option<PathBuf>,
        /// Move confirmed threats to quarantine (suspicions are only reported)
        #[arg(long)]
        quarantine: bool,
    },
    /// Inspect one file in detail, without running it
    Analyze { file: PathBuf },
    /// Show and scan everything inside an archive
    Archive {
        file: PathBuf,
        #[arg(long)]
        password: Option<String>,
    },
    /// Manage quarantined files
    Quarantine {
        #[command(subcommand)]
        cmd: QCmd,
    },
    /// Configure download blocking
    Downloads {
        #[command(subcommand)]
        cmd: DCmd,
    },
    /// Run download protection in this window until you press Ctrl+C
    Protect,
    /// Recent detections and blocks
    History,
    Status,
    /// Look for a new version and install it after you agree
    Update {
        /// Only look, do not download
        #[arg(long, conflicts_with_all = ["download", "yes"])]
        check: bool,
        /// Download and verify, do not install
        #[arg(long, conflicts_with = "yes")]
        download: bool,
        /// Install without asking (Windows still asks for approval)
        #[arg(long)]
        yes: bool,
    },
    Version,
}

#[derive(Subcommand)]
enum QCmd {
    List,
    /// Scan a file and move it to quarantine
    Add { file: PathBuf },
    Restore {
        id: String,
        /// Also trust this exact file from now on
        #[arg(long)]
        trust: bool,
    },
    /// Delete permanently
    Delete {
        id: String,
        /// Confirm permanent deletion
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Op { Add, Remove }

#[derive(Clone, Copy, ValueEnum)]
enum Action { Warn, Quarantine }

#[derive(Subcommand)]
enum DCmd {
    Show,
    On,
    Off,
    /// What to do with a dangerous download
    Action { action: Action },
    /// Block at this risk score or higher (20-100)
    Score {
        #[arg(value_parser = clap::value_parser!(u8).range(20..=100))]
        score: u8,
    },
    /// Always block a file extension, e.g. `ext add scr`
    Ext { op: Op, value: String },
    /// Always block a source website, e.g. `domain add bad.example`
    Domain { op: Op, value: String },
    /// Choose watched folders (default: Downloads)
    Folder { op: Op, value: PathBuf },
}

fn toggle<T: PartialEq>(list: &mut Vec<T>, op: Op, v: T) {
    list.retain(|x| *x != v);
    if matches!(op, Op::Add) { list.push(v) }
}

fn print_json(v: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn print_report(r: &FileReport, pad: &str) {
    println!("{pad}{}  [{}/100 {}; {:?}]", r.path, r.score, risk_label(r.score), r.status);
    for e in &r.evidence {
        println!("{pad}    - {}: {} (weight {})", e.name, e.detail, e.weight);
    }
}

fn quick_targets() -> Result<Vec<PathBuf>> {
    let var = |n: &str, tail: &str| std::env::var_os(n).map(|p| PathBuf::from(p).join(tail));
    let startup = r"Microsoft\Windows\Start Menu\Programs\Startup";
    let mut v: Vec<PathBuf> = [var("TEMP", ""), var("APPDATA", startup), var("ProgramData", startup), var("USERPROFILE", "Desktop")]
        .into_iter().flatten().collect();
    v.extend(Config::load().map(|c| c.downloads.watched()).unwrap_or_default());
    let s = sysinfo::System::new_all().map_err(|e| anyhow!("cannot list running programs: {e:?}"))?;
    v.extend(s.processes().values().filter_map(|p| p.exe().map(Path::to_path_buf)));
    v.sort();
    v.dedup();
    v.retain(|p| p.exists());
    Ok(v)
}

fn scan(targets: Vec<PathBuf>, quarantine: bool, as_json: bool) -> Result<ExitCode> {
    let engine = Engine::new(&Config::load()?)?;
    let own = data_dir()?.join("quarantine");
    let start = Instant::now();
    let (files, bytes, errors, partial) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let walk = targets.iter().flat_map(|t| {
        let own = own.clone();
        walkdir::WalkDir::new(t).follow_links(false).into_iter().filter_entry(move |e| e.path() != own)
    });
    let mut found: Vec<FileReport> = walk.par_bridge().filter_map(|e| {
        let e = match e {
            Ok(e) => e,
            Err(_) => { errors.fetch_add(1, Relaxed); return None }
        };
        if !e.file_type().is_file() { return None }
        match engine.scan_file(e.path()) {
            Ok(r) => {
                files.fetch_add(1, Relaxed);
                bytes.fetch_add(r.size, Relaxed);
                if r.status == Status::NotFullyInspected { partial.fetch_add(1, Relaxed); }
                r.is_threat().then_some(r)
            }
            Err(_) => { errors.fetch_add(1, Relaxed); None }
        }
    }).collect();
    found.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    let mut actions = vec![];
    for r in &found {
        log_event("detected", r, "found by scan")?;
        if quarantine && r.status == Status::ConfirmedMatch {
            actions.push(match borealis_quarantine::add(r, "confirmed match found by scan") {
                Ok(i) => json!({"path": r.path, "quarantined": i.id}),
                Err(e) => json!({"path": r.path, "error": format!("{e:#}")}),
            });
        }
    }
    let secs = start.elapsed().as_secs_f64();
    let (files, bytes, errors, partial) = (files.into_inner(), bytes.into_inner(), errors.into_inner(), partial.into_inner());
    if as_json {
        print_json(&json!({"files_scanned": files, "bytes": bytes, "not_readable": errors, "not_fully_inspected": partial, "seconds": secs, "detections": found, "actions": actions}))?;
    } else {
        found.iter().for_each(|r| print_report(r, ""));
        actions.iter().for_each(|a| println!("{a}"));
        println!("\n{files} files, {:.1} MB in {secs:.1}s. {} flagged, {partial} not fully inspected, {errors} not readable.", bytes as f64 / 1e6, found.len());
    }
    Ok(if found.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) })
}

fn downloads(cmd: DCmd, as_json: bool) -> Result<()> {
    let mut c = Config::load()?;
    let d = &mut c.downloads;
    let change = !matches!(cmd, DCmd::Show);
    match cmd {
        DCmd::Show => {}
        DCmd::On => d.enabled = true,
        DCmd::Off => d.enabled = false,
        DCmd::Action { action } => d.action = match action { Action::Warn => GuardAction::Warn, Action::Quarantine => GuardAction::Quarantine },
        DCmd::Score { score } => d.block_score = score,
        DCmd::Ext { op, value } => {
            let v = value.trim().trim_start_matches('.').to_lowercase();
            if v.is_empty() || !v.chars().all(char::is_alphanumeric) { bail!("not a valid extension") }
            toggle(&mut d.blocked_extensions, op, v);
        }
        DCmd::Domain { op, value } => {
            let v = value.trim().trim_matches('.').to_lowercase();
            if !v.contains('.') || v.contains(['/', ':', ' ']) { bail!("enter only the domain, like bad.example") }
            toggle(&mut d.blocked_domains, op, v);
        }
        DCmd::Folder { op, value } => {
            let v = if matches!(op, Op::Add) {
                if !value.is_dir() { bail!("that folder does not exist") }
                std::path::absolute(value)?
            } else { value };
            toggle(&mut d.folders, op, v);
        }
    }
    if change { c.save()? }
    let d = &c.downloads;
    if as_json { return print_json(d) }
    println!("Download blocking: {}\nAction: {:?}\nBlock at score: {}\nBlocked extensions: {}\nBlocked websites: {}\nWatched folders: {:?}",
        if d.enabled { "on (active while `borealis-cli protect` runs)" } else { "off" }, d.action, d.block_score,
        d.blocked_extensions.join(", "), d.blocked_domains.join(", "), d.watched());
    Ok(())
}

fn update(check: bool, download: bool, yes: bool, as_json: bool) -> Result<()> {
    let current = env!("CARGO_PKG_VERSION");
    if !as_json { println!("Checking GitHub for a new version...") }
    let found = borealis_updater::check(current)?;
    if as_json && !download && !yes { return print_json(&json!({"current": current, "update": found})) }
    let Some(new) = found else {
        if as_json { return print_json(&json!({"current": current, "update": null})) }
        println!("You have the latest version ({current}).");
        return Ok(());
    };
    if !as_json { println!("Version {} is available ({:.1} MB). You have {current}.", new.version, new.size as f64 / 1e6) }
    if check { return Ok(()) }
    if !download && !yes {
        let answer = ask("Download and install it now? (y/n): ")?.unwrap_or_default().to_lowercase();
        if answer != "y" && answer != "yes" { println!("Nothing was changed."); return Ok(()) }
    }
    if !as_json { println!("Downloading...") }
    let setup = borealis_updater::download(&new)?;
    if download {
        if as_json { return print_json(&json!({"current": current, "update": new, "file": setup.path})) }
        println!("Signature and contents verified: {}", setup.path.display());
        return Ok(());
    }
    if !as_json { println!("Verified. Borealis will close and the installer will open. Your settings and quarantine are kept.") }
    #[cfg(windows)]
    {
        // Otherwise the installer would ask the user to close this window first.
        mark_closed();
        if let Err(e) = borealis_updater::launch(setup) { mark_running(); return Err(e) }
        std::process::exit(0)
    }
    #[cfg(not(windows))]
    bail!("updates can only be installed on Windows")
}

fn run(cli: Cli) -> Result<ExitCode> {
    let j = cli.json;
    let Some(cmd) = cli.cmd else { return menu() };
    match cmd {
        Cmd::Scan { quick, full, path, quarantine } => {
            let targets = match path {
                Some(p) if p.exists() => vec![p],
                Some(p) => bail!("{} does not exist", p.display()),
                None if full => sysinfo::Disks::new_with_refreshed_list().map_err(|e| anyhow!("cannot list drives: {e:?}"))?.iter().map(|d| d.mount_point().to_path_buf()).collect(),
                None if quick => quick_targets()?,
                None => bail!("choose --quick, --full or --path <folder>"),
            };
            return scan(targets, quarantine, j);
        }
        Cmd::Analyze { file } => {
            let r = Engine::new(&Config::load()?)?.scan_file(&file)?;
            let data = if r.size <= borealis_engine::MAX_CONTENT_SCAN { std::fs::read(&file)? } else { vec![] };
            let info = std::panic::catch_unwind(|| borealis_pe::parse(&data).ok()).ok().flatten();
            let sig = info.as_ref().map(|_| borealis_pe::verify_signature(&file));
            let strings = borealis_pe::strings(&data, 6, 200_000);
            let urls: Vec<_> = strings.iter().filter(|s| s.contains("http://") || s.contains("https://")).take(50).collect();
            if j {
                print_json(&json!({"report": r, "executable": info, "signature": sig, "urls": urls, "string_count": strings.len()}))?;
            } else {
                print_report(&r, "");
                println!("Type: {}\nSize: {}\nSHA-256: {}\nBLAKE3: {}", r.file_type, r.size, r.sha256, r.blake3);
                if let Some(p) = info {
                    println!("Signature: {sig:?}\nEntry point: 0x{:x}\nLibraries: {}\nImports: {}, exports: {}", p.entry_point, p.libraries.join(", "), p.imports.len(), p.exports.len());
                    for s in p.sections {
                        println!("  {:<9} {:>10} bytes  entropy {:.2}  {}{}", s.name, s.raw_size, s.entropy, if s.executable { "X" } else { "-" }, if s.writable { "W" } else { "-" });
                    }
                }
                urls.iter().for_each(|u| println!("URL: {}", u.chars().take(160).collect::<String>()));
            }
        }
        Cmd::Archive { file, password } => {
            let mut e = Engine::new(&Config::load()?)?;
            e.password = password;
            let r = e.scan_file(&file)?;
            if j { print_json(&r)? } else {
                print_report(&r, "");
                r.members.iter().for_each(|m| print_report(m, "  "));
            }
        }
        Cmd::Quarantine { cmd } => match cmd {
            QCmd::List => {
                let l = borealis_quarantine::list()?;
                if j { print_json(&l)? } else if l.is_empty() { println!("Quarantine is empty.") } else {
                    l.iter().for_each(|i| println!("{}  {}  ({})", i.id, i.original_path.display(), i.reason));
                }
            }
            QCmd::Add { file } => {
                let r = Engine::new(&Config::load()?)?.scan_file(&file)?;
                let i = borealis_quarantine::add(&r, "added by user")?;
                log_event("quarantined", &r, "added by user")?;
                if j { print_json(&i)? } else { println!("Quarantined as {}", i.id) }
            }
            QCmd::Restore { id, trust } => {
                let i = borealis_quarantine::get(&id)?;
                if trust {
                    // Before restoring, or live protection would take it straight back.
                    let mut c = Config::load()?;
                    toggle(&mut c.trusted_hashes, Op::Add, i.sha256.clone());
                    c.save()?;
                }
                borealis_quarantine::restore(&id)?;
                println!("Restored {}", i.original_path.display());
            }
            QCmd::Delete { id, yes } => {
                let i = borealis_quarantine::get(&id)?;
                if !yes { bail!("this permanently deletes {}; add --yes to confirm", i.original_path.display()) }
                borealis_quarantine::delete(&id)?;
                println!("Deleted.");
            }
        },
        Cmd::Downloads { cmd } => downloads(cmd, j)?,
        Cmd::Protect => {
            println!("Watching {:?}. Press Ctrl+C to stop.", Config::load()?.downloads.watched());
            borealis_monitor::run(&|| false, &mut |p, _, res| match res {
                Ok((r, o)) if j => println!("{}", json!({"path": r.path, "score": r.score, "status": r.status, "outcome": format!("{o:?}")})),
                Ok((r, Outcome::Allowed)) => println!("allowed   {} (score {}, {:?})", r.path, r.score, r.status),
                Ok((r, Outcome::Warned(why))) => println!("WARNING   {}: {why}", r.path),
                Ok((r, Outcome::Blocked { reason, id })) => println!("BLOCKED   {}: {reason}. Quarantine id {id}", r.path),
                Ok((r, Outcome::BlockFailed { reason, error })) => println!("NOT BLOCKED {}: {reason}, but {error}", r.path),
                Err(e) => println!("unchecked {}: {e:#}", p.display()),
            })?;
        }
        Cmd::History => {
            let h = history()?;
            if j { print_json(&h)? } else { h.iter().rev().take(50).for_each(|e| println!("{}  {}  {}  ({})", e.time, e.event, e.path, e.detail)) }
        }
        Cmd::Status => {
            let c = Config::load()?;
            let e = Engine::new(&c)?;
            let v = json!({"version": env!("CARGO_PKG_VERSION"), "rules": e.rule_count(), "known_hashes": e.hash_count(), "quarantined": borealis_quarantine::list()?.len(),
                "download_blocking_enabled": c.downloads.enabled, "background_service": "not implemented yet", "history_events": history()?.len()});
            print_json(&v)?;
        }
        Cmd::Update { check, download, yes } => update(check, download, yes, j)?,
        Cmd::Version => println!("Borealis Anti Virus {}", env!("CARGO_PKG_VERSION")),
    }
    Ok(ExitCode::SUCCESS)
}

fn ask(question: &str) -> Result<Option<String>> {
    use std::io::Write;
    print!("{question}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 { return Ok(None) }
    Ok(Some(line.trim().trim_matches('"').to_string()))
}

/// Shown when the app is opened from a shortcut, without a command.
fn menu() -> Result<ExitCode> {
    println!("BOREALIS ANTI VIRUS {}\nEarly version: keep Microsoft Defender on.", env!("CARGO_PKG_VERSION"));
    loop {
        println!("\n 1  Quick scan\n 2  Scan a file or folder\n 3  Start download protection (closing the window stops it)\n 4  Show download settings\n 5  Show quarantine\n 6  Restore a quarantined file\n 7  History\n 8  Status\n 9  Check for updates\n 0  Exit");
        let Some(choice) = ask("\nChoose a number: ")? else { return Ok(ExitCode::SUCCESS) };
        let cmd = match choice.as_str() {
            "1" => {
                println!("Scanning, please wait...");
                Cmd::Scan { quick: true, full: false, path: None, quarantine: false }
            }
            "2" => match ask("File or folder (you can drag it here): ")? {
                Some(p) if !p.is_empty() => Cmd::Scan { quick: false, full: false, path: Some(p.into()), quarantine: false },
                _ => continue,
            },
            "3" => Cmd::Protect,
            "4" => Cmd::Downloads { cmd: DCmd::Show },
            "5" => Cmd::Quarantine { cmd: QCmd::List },
            "6" => match ask("Quarantine id: ")? {
                Some(id) if !id.is_empty() => Cmd::Quarantine { cmd: QCmd::Restore { id, trust: false } },
                _ => continue,
            },
            "7" => Cmd::History,
            "8" => Cmd::Status,
            "9" => Cmd::Update { check: false, download: false, yes: false },
            "0" => return Ok(ExitCode::SUCCESS),
            _ => { println!("Please type a number from the list."); continue }
        };
        if let Err(e) = run(Cli { json: false, cmd: Some(cmd) }) { println!("error: {e:#}") }
    }
}

/// Lets setup and uninstall notice that Borealis is open and ask the user to close it.
#[cfg(windows)]
static RUNNING: std::sync::atomic::AtomicPtr<std::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

#[cfg(windows)]
fn mark_running() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(attributes: *const std::ffi::c_void, owner: i32, name: *const u16) -> *mut std::ffi::c_void;
    }
    let name: Vec<u16> = "Global\\BorealisAntiVirusRunning\0".encode_utf16().collect();
    // SAFETY: `name` is NUL-terminated and outlives the call; null attributes are allowed.
    // The handle is kept until `mark_closed`, or until Windows closes it when the process ends.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    RUNNING.store(handle, Relaxed);
}

#[cfg(windows)]
fn mark_closed() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    let handle = RUNNING.swap(std::ptr::null_mut(), Relaxed);
    // SAFETY: the handle came from CreateMutexW and `swap` makes sure it is closed only once.
    if !handle.is_null() { unsafe { CloseHandle(handle) }; }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    mark_running();
    run(Cli::parse()).unwrap_or_else(|e| {
        eprintln!("error: {e:#}");
        ExitCode::FAILURE
    })
}
