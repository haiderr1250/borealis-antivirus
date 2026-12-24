//! Shared types: evidence, explainable scoring, hashing, configuration, history.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// How strong a piece of evidence is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Exact match against a known signature.
    Confirmed,
    /// A suspicious trait. Never proof on its own.
    Heuristic,
    /// Something could not be inspected.
    Limitation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub name: String,
    pub detail: String,
    /// 0-100 contribution, before combining.
    pub weight: u8,
}

impl Evidence {
    pub fn heuristic(name: &str, detail: impl Into<String>, weight: u8) -> Self {
        Self { kind: EvidenceKind::Heuristic, name: name.into(), detail: detail.into(), weight: weight.min(100) }
    }
    pub fn confirmed(name: &str, detail: impl Into<String>) -> Self {
        Self { kind: EvidenceKind::Confirmed, name: name.into(), detail: detail.into(), weight: 100 }
    }
    pub fn limitation(name: &str, detail: impl Into<String>) -> Self {
        Self { kind: EvidenceKind::Limitation, name: name.into(), detail: detail.into(), weight: 0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    NoIndicators,
    Suspicious,
    ConfirmedMatch,
    /// Not (fully) inspected, and nothing was found in the part that was.
    NotFullyInspected,
    /// The user allow-listed this exact hash.
    TrustedByUser,
}

/// Combines evidence as 1 - product(1 - w). Heuristics alone are capped at 90.
pub fn score(evidence: &[Evidence]) -> u8 {
    if evidence.iter().any(|e| e.kind == EvidenceKind::Confirmed) {
        return 100;
    }
    let miss: f64 = evidence
        .iter()
        .filter(|e| e.kind == EvidenceKind::Heuristic)
        .map(|e| 1.0 - f64::from(e.weight.min(100)) / 100.0)
        .product();
    ((1.0 - miss) * 100.0).round().min(90.0) as u8
}

pub fn status(evidence: &[Evidence]) -> Status {
    if evidence.iter().any(|e| e.kind == EvidenceKind::Confirmed) {
        Status::ConfirmedMatch
    } else if score(evidence) >= 40 {
        Status::Suspicious
    } else if evidence.iter().any(|e| e.kind == EvidenceKind::Limitation) {
        Status::NotFullyInspected
    } else {
        Status::NoIndicators
    }
}

pub fn risk_label(score: u8) -> &'static str {
    match score {
        0..=19 => "No significant indicators",
        20..=39 => "Low risk",
        40..=59 => "Suspicious",
        60..=79 => "High risk",
        _ => "Critical risk",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub blake3: String,
    pub file_type: String,
    pub score: u8,
    pub status: Status,
    pub evidence: Vec<Evidence>,
    /// Files found inside, when this is an archive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<FileReport>,
}

impl FileReport {
    pub fn is_threat(&self) -> bool {
        matches!(self.status, Status::Suspicious | Status::ConfirmedMatch)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Returns (sha256, blake3).
pub fn hash_bytes(data: &[u8]) -> (String, String) {
    (hex(&Sha256::digest(data)), blake3::hash(data).to_hex().to_string())
}

/// Hashes a file of any size with constant memory.
pub fn hash_file(path: &Path) -> Result<(String, String)> {
    let mut f = File::open(path)?;
    let (mut s, mut b) = (Sha256::new(), blake3::Hasher::new());
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        s.update(&buf[..n]);
        b.update(&buf[..n]);
    }
    Ok((hex(&s.finalize()), b.finalize().to_hex().to_string()))
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Per-user data folder. `BOREALIS_DATA` overrides it (used by tests).
pub fn data_dir() -> Result<PathBuf> {
    let dir = match std::env::var_os("BOREALIS_DATA") {
        Some(d) => PathBuf::from(d),
        None => dirs::data_local_dir().context("no local app data folder")?.join("Borealis Anti Virus"),
    };
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardAction {
    /// Record and report only.
    Warn,
    /// Move the file into encrypted quarantine.
    Quarantine,
}

/// Download protection settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DownloadGuard {
    pub enabled: bool,
    /// Stored under a new name since 0.3.1, so the old automatic default is not carried over.
    #[serde(rename = "when_flagged")]
    pub action: GuardAction,
    /// Files scoring at least this are blocked. Confirmed matches always are.
    pub block_score: u8,
    /// Extensions blocked regardless of score (lower case, no dot).
    pub blocked_extensions: Vec<String>,
    /// Source domains blocked regardless of score (subdomains included).
    pub blocked_domains: Vec<String>,
    /// Watched folders. Empty means the Windows Downloads folder and the desktop.
    pub folders: Vec<PathBuf>,
}

impl Default for DownloadGuard {
    fn default() -> Self {
        Self {
            enabled: true,
            action: GuardAction::Warn,
            block_score: 80,
            blocked_extensions: vec![],
            blocked_domains: vec![],
            folders: vec![],
        }
    }
}

impl DownloadGuard {
    pub fn watched(&self) -> Vec<PathBuf> {
        if self.folders.is_empty() { dirs::download_dir().into_iter().chain(dirs::desktop_dir()).collect() } else { self.folders.clone() }
    }

    /// Why a file must be blocked, or None to let it through.
    pub fn block_reason(&self, report: &FileReport, source_host: Option<&str>) -> Option<String> {
        if !self.enabled || report.status == Status::TrustedByUser {
            return None;
        }
        if report.status == Status::ConfirmedMatch {
            return Some("matches a known threat signature".into());
        }
        if report.score >= self.block_score {
            return Some(format!("risk score {} reached your limit of {}", report.score, self.block_score));
        }
        let ext = Path::new(&report.path).extension().map(|e| e.to_string_lossy().to_lowercase());
        if let Some(e) = ext.filter(|e| self.blocked_extensions.contains(e)) {
            return Some(format!("you block .{e} downloads"));
        }
        let host = source_host?.trim_end_matches('.').to_lowercase();
        self.blocked_domains
            .iter()
            .find(|d| host == **d || host.ends_with(&format!(".{d}")))
            .map(|d| format!("you block downloads from {d}"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub downloads: DownloadGuard,
    /// SHA-256 hashes the user trusts.
    pub trusted_hashes: Vec<String>,
    /// File names of trusted hashes, only for showing them.
    pub trusted_names: std::collections::BTreeMap<String, String>,
    /// The DONT DELETE! list: files and folders Borealis must never move or delete.
    pub keep: Vec<PathBuf>,
}

impl Config {
    /// Never flag this exact file again.
    pub fn trust(&mut self, sha256: &str, path: &str) {
        if !self.trusted_hashes.iter().any(|h| h == sha256) { self.trusted_hashes.push(sha256.into()) }
        self.trusted_names.insert(sha256.into(), path.into());
    }
    /// Is this file on the DONT DELETE! list, or inside a folder that is?
    pub fn keeps(&self, path: &Path) -> bool {
        let norm = |p: &Path| {
            let p = fs::canonicalize(p).unwrap_or_else(|_| p.into());
            p.to_string_lossy().trim_start_matches(r"\\?\").trim_end_matches('\\').to_lowercase()
        };
        let p = norm(path);
        self.keep.iter().map(|k| norm(k)).any(|k| p == k || p.starts_with(&format!("{k}\\")))
    }
}

impl Config {
    fn file() -> Result<PathBuf> {
        Ok(data_dir()?.join("config.json"))
    }
    pub fn load() -> Result<Self> {
        let p = Self::file()?;
        if !p.exists() {
            return Ok(Self::default());
        }
        serde_json::from_slice(&fs::read(&p)?).with_context(|| format!("{} is damaged", p.display()))
    }
    /// Writes to a temporary file first so a crash cannot leave half a config.
    pub fn save(&self) -> Result<()> {
        let p = Self::file()?;
        let tmp = p.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(tmp, p)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub time: u64,
    pub event: String,
    pub path: String,
    pub sha256: String,
    pub score: u8,
    pub detail: String,
}

pub fn log_event(event: &str, report: &FileReport, detail: &str) -> Result<()> {
    let e = HistoryEntry {
        time: now(),
        event: event.into(),
        path: report.path.clone(),
        sha256: report.sha256.clone(),
        score: report.score,
        detail: detail.into(),
    };
    let mut line = serde_json::to_vec(&e)?;
    line.push(b'\n');
    OpenOptions::new().create(true).append(true).open(data_dir()?.join("history.jsonl"))?.write_all(&line)?;
    Ok(())
}

pub fn history() -> Result<Vec<HistoryEntry>> {
    let p = data_dir()?.join("history.jsonl");
    if !p.exists() {
        return Ok(vec![]);
    }
    Ok(fs::read_to_string(p)?.lines().filter_map(|l| serde_json::from_str(l).ok()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(path: &str, evidence: Vec<Evidence>) -> FileReport {
        FileReport {
            path: path.into(), size: 0, sha256: String::new(), blake3: String::new(), file_type: String::new(),
            score: score(&evidence), status: status(&evidence), evidence, members: vec![],
        }
    }

    #[test]
    fn scoring() {
        assert_eq!(score(&[]), 0);
        let h = |w| Evidence::heuristic("x", "", w);
        assert_eq!(score(&[h(50), h(50)]), 75);
        assert_eq!(score(&[h(99), h(99)]), 90, "heuristics never reach certainty");
        assert_eq!(score(&[Evidence::confirmed("x", "")]), 100);
        assert_eq!(status(&[Evidence::limitation("x", "")]), Status::NotFullyInspected);
    }

    #[test]
    fn known_hash() {
        assert_eq!(hash_bytes(b"abc").0, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn keep_list() {
        let c = Config { keep: vec![r"Q:\Games\Mods".into(), r"Q:\a.exe".into()], ..Default::default() };
        assert!(c.keeps(Path::new(r"q:\games\MODS\deep\x.jar")));
        assert!(c.keeps(Path::new(r"Q:\A.exe")));
        assert!(!c.keeps(Path::new(r"Q:\Games\Mods2\x.jar")));
        assert!(!c.keeps(Path::new(r"Q:\a.exe.bak")));
    }

    #[test]
    fn old_automatic_setting_is_dropped() {
        let c: Config = serde_json::from_str(r#"{"downloads":{"action":"quarantine","block_score":70}}"#).unwrap();
        assert_eq!((c.downloads.action, c.downloads.block_score), (GuardAction::Warn, 70));
    }

    #[test]
    fn download_rules() {
        let mut g = DownloadGuard::default();
        assert_eq!(g.action, GuardAction::Warn, "never moves files unless the user turned that on");
        assert!(g.block_reason(&report("a.txt", vec![]), None).is_none());
        assert!(g.block_reason(&report("a.txt", vec![Evidence::confirmed("x", "")]), None).is_some());
        g.blocked_extensions.push("scr".into());
        assert!(g.block_reason(&report("a.SCR", vec![]), None).is_some());
        g.blocked_domains.push("bad.example".into());
        assert!(g.block_reason(&report("a.txt", vec![]), Some("cdn.bad.example")).is_some());
        assert!(g.block_reason(&report("a.txt", vec![]), Some("notbad.example")).is_none());
        g.enabled = false;
        assert!(g.block_reason(&report("a.scr", vec![]), None).is_none());
    }
}
