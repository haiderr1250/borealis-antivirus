//! Signed updates from GitHub Releases.
//!
//! Nothing here runs by itself: the user has to ask for an update check.
//! Trust comes from the Ed25519 signature, not from GitHub or HTTPS alone.

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const RELEASES: &str = "https://github.com/haiderr1250/borealis-antivirus-releases/releases";
const PUBLIC_KEY: &str = include_str!("../update.pub");
/// Keeps an update signature from being valid for anything else signed with this key.
const CONTEXT: &str = "borealis-antivirus-update-v1\n";
const MAX_MANIFEST: u64 = 16 * 1024;
const MAX_SETUP: u64 = 300 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Update {
    pub version: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    payload: String,
    signature: String,
}

fn parse_version(v: &str) -> Result<[u32; 3]> {
    let parts: Vec<u32> = v.split('.').map(str::parse).collect::<Result<_, _>>().context("invalid version")?;
    let parsed: [u32; 3] = parts.try_into().ok().context("invalid version")?;
    // The text goes into a web address and a file name, so only the plain form is accepted.
    if format!("{}.{}.{}", parsed[0], parsed[1], parsed[2]) != v { bail!("invalid version") }
    Ok(parsed)
}

fn verify(text: &str, public_key: &str) -> Result<Update> {
    let key: [u8; 32] = hex::decode(public_key.trim())?.try_into().ok().context("invalid public key")?;
    let signed: Signed = serde_json::from_str(text).context("the update information is damaged")?;
    let signature = Signature::from_slice(&hex::decode(&signed.signature)?)?;
    VerifyingKey::from_bytes(&key)?
        .verify_strict(format!("{CONTEXT}{}", signed.payload).as_bytes(), &signature)
        .ok()
        .context("the update is not signed by Borealis, so it was refused")?;
    let update: Update = serde_json::from_str(&signed.payload)?;
    parse_version(&update.version)?;
    if update.size == 0 || update.size > MAX_SETUP { bail!("the update has an invalid size") }
    Ok(update)
}

/// Used by the release tool only.
pub fn sign(update: &Update, key: &[u8; 32]) -> Result<String> {
    parse_version(&update.version)?;
    let payload = serde_json::to_string(update)?;
    let signature = SigningKey::from_bytes(key).sign(format!("{CONTEXT}{payload}").as_bytes());
    Ok(serde_json::to_string_pretty(&Signed { payload, signature: hex::encode(signature.to_bytes()) })?)
}

fn folder() -> Result<PathBuf> {
    Ok(borealis_core::data_dir()?.join("updates"))
}

/// Removes earlier downloads so they do not use up storage.
pub fn clean() {
    if let Ok(dir) = folder() { let _ = fs::remove_dir_all(dir); }
}

fn fetch(url: &str, to: &Path, max: u64, seconds: u32) -> Result<()> {
    let root = std::env::var_os("SystemRoot").context("the Windows folder was not found")?;
    let out = Command::new(PathBuf::from(root).join(r"System32\curl.exe"))
        // -q must come first: it ignores any personal curl settings file.
        .args(["-q", "--fail", "--silent", "--show-error", "--location", "--max-redirs", "5"])
        .args(["--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "15"])
        .args(["--max-time", &seconds.to_string(), "--max-filesize", &max.to_string()])
        .arg("--output").arg(to).arg(url)
        .output().context("could not start the Windows download tool")?;
    if !out.status.success() {
        bail!("download failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Returns the newer version, or `None` when `current` is up to date.
pub fn check(current: &str) -> Result<Option<Update>> {
    clean();
    let dir = folder()?;
    fs::create_dir_all(&dir)?;
    let file = dir.join("update.json");
    let result = fetch(&format!("{RELEASES}/latest/download/update.json"), &file, MAX_MANIFEST, 30).and_then(|()| {
        let mut text = String::new();
        File::open(&file)?.take(MAX_MANIFEST).read_to_string(&mut text)?;
        verify(&text, PUBLIC_KEY)
    });
    clean();
    let update = result?;
    Ok((parse_version(&update.version)? > parse_version(current)?).then_some(update))
}

/// A checked installer. The open file stops other programs from changing or replacing it.
pub struct Verified {
    pub path: PathBuf,
    _lock: File,
}

fn open_locked(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 1); // FILE_SHARE_READ
    Ok(options.open(path)?)
}

fn verify_file(path: &Path, update: &Update) -> Result<Verified> {
    let mut file = open_locked(path)?;
    if file.metadata()?.len() != update.size { bail!("the download has the wrong size, so it was refused") }
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 { break }
        hash.update(&buffer[..n]);
    }
    if hex::encode(hash.finalize()) != update.sha256 { bail!("the download was changed or damaged, so it was refused") }
    Ok(Verified { path: path.to_path_buf(), _lock: file })
}

pub fn download(update: &Update) -> Result<Verified> {
    let dir = folder()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("borealis-setup-{}.exe", update.version));
    let result = fetch(&format!("{RELEASES}/download/v{}/setup.exe", update.version), &path, update.size, 1800)
        .and_then(|()| verify_file(&path, update));
    if result.is_err() { clean() }
    result
}

/// Opens the installer. Windows asks the user for approval first.
#[cfg(windows)]
pub fn launch(setup: Verified) -> Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(window: *mut c_void, verb: *const u16, file: *const u16, args: *const u16, dir: *const u16, show: i32) -> isize;
    }
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let path: Vec<u16> = setup.path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: both strings are NUL-terminated and outlive the call; the other pointers may be null.
    let code = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), path.as_ptr(), std::ptr::null(), std::ptr::null(), 1) };
    if code <= 32 { bail!("the installer was not started (Windows code {code}); nothing was changed") }
    // Stay locked until the installer has opened its own file.
    std::thread::sleep(std::time::Duration::from_secs(3));
    drop(setup);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    fn public(key: &[u8; 32]) -> String {
        hex::encode(SigningKey::from_bytes(key).verifying_key().to_bytes())
    }
    fn update(data: &[u8]) -> Update {
        Update { version: "1.2.3".into(), sha256: hex::encode(Sha256::digest(data)), size: data.len() as u64 }
    }

    #[test]
    fn accepts_a_genuine_update() {
        let u = update(b"setup");
        assert_eq!(verify(&sign(&u, &KEY).unwrap(), &public(&KEY)).unwrap(), u);
    }

    #[test]
    fn refuses_changed_or_foreign_updates() {
        let text = sign(&update(b"setup"), &KEY).unwrap();
        assert!(verify(&text.replace("1.2.3", "9.9.9"), &public(&KEY)).is_err());
        assert!(verify(&text, &public(&[8; 32])).is_err());
        assert!(verify("not json", &public(&KEY)).is_err());
    }

    #[test]
    fn compares_versions_as_numbers() {
        assert!(parse_version("0.10.0").unwrap() > parse_version("0.9.9").unwrap());
        for bad in ["1.2", "1.2.3.4", "../1.2.3", "+1.2.3", "01.2.3", ""] { assert!(parse_version(bad).is_err(), "{bad}") }
    }

    #[test]
    fn refuses_a_changed_installer_and_locks_a_good_one() {
        let path = std::env::temp_dir().join(format!("borealis-updater-test-{}.bin", std::process::id()));
        fs::write(&path, b"setup").unwrap();
        assert!(verify_file(&path, &update(b"setuP")).is_err());
        assert!(verify_file(&path, &update(b"longer setup")).is_err());
        let locked = verify_file(&path, &update(b"setup")).unwrap();
        #[cfg(windows)]
        assert!(fs::write(&path, b"evil!").is_err());
        drop(locked);
        fs::remove_file(&path).unwrap();
    }
}
