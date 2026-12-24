//! Download guard: watches folders, scans finished files, blocks what the user chose to block.
//!
//! Limitation: this runs in user mode, so a file is checked right after it is
//! written, not before. A file opened within that moment is not stopped.
use anyhow::{Context, Result, bail};
use borealis_core::*;
use borealis_engine::Engine;
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

const SETTLE: Duration = Duration::from_millis(700);
const GIVE_UP: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Allowed,
    Warned(String),
    Blocked { reason: String, id: String },
    BlockFailed { reason: String, error: String },
}

/// Browser scratch names. The finished file arrives as a rename and is checked then.
fn is_partial(p: &Path) -> bool {
    p.extension().is_some_and(|e| {
        ["crdownload", "part", "partial", "download", "opdownload", "tmp"].contains(&e.to_string_lossy().to_lowercase().as_str())
    })
}

/// Host the browser recorded in the Mark of the Web, if any.
pub fn source_host(p: &Path) -> Option<String> {
    let mut ads = p.as_os_str().to_owned();
    ads.push(":Zone.Identifier");
    parse_host(&String::from_utf8_lossy(&fs::read(PathBuf::from(ads)).ok()?))
}

fn parse_host(zone: &str) -> Option<String> {
    let url = zone.lines().find_map(|l| l.trim().strip_prefix("HostUrl="))?;
    let host = url.split_once("://")?.1.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?.split(':').next()?;
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Scans one finished download and applies the user's rules.
pub fn check(engine: &Engine, guard: &DownloadGuard, path: &Path) -> Result<(FileReport, Outcome)> {
    let report = engine.scan_file(path)?;
    let Some(reason) = guard.block_reason(&report, source_host(path).as_deref()) else {
        return Ok((report, Outcome::Allowed));
    };
    let outcome = match guard.action {
        GuardAction::Warn => Outcome::Warned(reason),
        GuardAction::Quarantine if Config::load()?.keeps(path) => Outcome::Warned(reason),
        GuardAction::Quarantine => match borealis_quarantine::add(&report, &reason) {
            Ok(i) => Outcome::Blocked { reason, id: i.id },
            Err(e) => Outcome::BlockFailed { reason, error: format!("{e:#}") },
        },
    };
    let (event, detail) = match &outcome {
        Outcome::Blocked { reason, .. } => ("download_blocked", reason.clone()),
        Outcome::BlockFailed { reason, error } => ("block_failed", format!("{reason}; {error}")),
        Outcome::Warned(r) => ("download_warning", r.clone()),
        Outcome::Allowed => unreachable!("handled above"),
    };
    log_event(event, &report, &detail)?;
    Ok((report, outcome))
}

struct Pending { size: u64, changed: Instant, first: Instant }

/// Runs until `stop` returns true. Config changes on disk are picked up live.
pub fn run(stop: &dyn Fn() -> bool, on_result: &mut dyn FnMut(&Path, Option<String>, Result<(FileReport, Outcome)>)) -> Result<()> {
    let mut cfg = Config::load()?;
    let mut engine = Engine::new(&cfg)?;
    let folders = cfg.downloads.watched();
    if folders.is_empty() {
        bail!("no download folder found; set one with `borealis downloads folder add <path>`");
    }
    let (tx, rx) = channel();
    let mut w = notify::recommended_watcher(tx)?;
    for f in &folders {
        w.watch(f, RecursiveMode::Recursive).with_context(|| format!("cannot watch {}", f.display()))?;
    }
    let mut pending: HashMap<PathBuf, Pending> = HashMap::new();
    let own = data_dir()?;
    let mut reloaded = Instant::now();
    while !stop() {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(ev)) if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_)) => {
                for p in ev.paths {
                    if is_partial(&p) || p.starts_with(&own) { continue }
                    let t = Instant::now();
                    pending.entry(p).and_modify(|x| x.changed = t).or_insert(Pending { size: u64::MAX, changed: t, first: t });
                }
            }
            Ok(Err(e)) => eprintln!("watch error, some changes may have been missed: {e}"),
            Err(RecvTimeoutError::Disconnected) => bail!("the folder watcher stopped"),
            _ => {}
        }
        let mut ready = vec![];
        pending.retain(|p, s| {
            if s.changed.elapsed() < SETTLE { return true }
            let Ok(m) = fs::symlink_metadata(p) else { return false };
            if !m.is_file() { return false }
            if m.len() != s.size {
                s.size = m.len();
                s.changed = Instant::now();
                return true;
            }
            // Still locked by the program writing it: try again shortly.
            if fs::File::open(p).is_err() && s.first.elapsed() < GIVE_UP {
                s.changed = Instant::now();
                return true;
            }
            ready.push(p.clone());
            false
        });
        // Also before every check: a file the user just allowed must not be taken again.
        if !ready.is_empty() || reloaded.elapsed() > Duration::from_secs(3) {
            reloaded = Instant::now();
            match Config::load() {
                Ok(new) => {
                    if new.trusted_hashes != cfg.trusted_hashes { engine = Engine::new(&new)? }
                    if new.downloads.watched() != folders { bail!("the watched folders changed; start protection again") }
                    cfg = new;
                }
                Err(e) => eprintln!("keeping previous settings: {e:#}"),
            }
        }
        for p in ready {
            // The website is stored with the file, so read it before the file is moved.
            if cfg.downloads.enabled { let host = source_host(&p); on_result(&p, host, check(&engine, &cfg.downloads, &p)) }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(parse_host("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://u@CDN.Example.com:443/a?b").as_deref(), Some("cdn.example.com"));
        assert_eq!(parse_host("ZoneId=3\r\nHostUrl=about:internet"), None);
    }

    #[test]
    fn partials() {
        assert!(is_partial(Path::new("a.exe.crdownload")));
        assert!(!is_partial(Path::new("a.exe")));
    }
}
