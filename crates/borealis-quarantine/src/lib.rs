//! Encrypted quarantine. Files are sealed with XChaCha20-Poly1305 under a random
//! key that Windows DPAPI protects for the current user.
use anyhow::{Context, Result, anyhow, bail};
use borealis_core::{Config, FileReport, data_dir, hash_bytes, hash_file, hex, now};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MAX_SIZE: u64 = 1 << 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub original_path: PathBuf,
    pub reason: String,
    pub time: u64,
    pub sha256: String,
    pub size: u64,
    pub score: u8,
}

fn dir() -> Result<PathBuf> {
    let d = data_dir()?.join("quarantine");
    fs::create_dir_all(&d)?;
    Ok(d)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow!("no secure random numbers: {e}"))?;
    Ok(b)
}

fn dpapi(input: &[u8], protect: bool) -> Result<Vec<u8>> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::*;
    let inp = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_ptr().cast_mut() };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: `inp` points at `input`, which outlives the calls and is only read.
    // On success Windows allocates `out`, which is copied and freed exactly once.
    unsafe {
        let ok = if protect {
            CryptProtectData(&inp, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&inp, std::ptr::null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            bail!("Windows key protection failed: {}", std::io::Error::last_os_error());
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(v)
    }
}

fn cipher() -> Result<XChaCha20Poly1305> {
    let p = dir()?.join("key.bin");
    if !p.exists() {
        let sealed = dpapi(&random::<32>()?, true)?;
        // create_new: if another process won the race, use its key instead.
        match OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(mut f) => { f.write_all(&sealed)?; f.sync_all()? }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    let key: [u8; 32] = dpapi(&fs::read(&p)?, false)?.try_into().map_err(|_| anyhow!("damaged quarantine key"))?;
    Ok(XChaCha20Poly1305::new(&key.into()))
}

fn check_id(id: &str) -> Result<()> {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid quarantine id");
    }
    Ok(())
}

fn is_protected(path: &Path) -> bool {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let norm = |p: &Path| p.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase();
    norm(path).starts_with(&format!("{}\\", norm(&root)))
}

/// Encrypts the file, verifies the encrypted copy, and only then removes the original.
pub fn add(report: &FileReport, reason: &str) -> Result<Item> {
    let path = Path::new(&report.path);
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        bail!("refusing to quarantine a link");
    }
    let path = fs::canonicalize(path)?;
    if is_protected(&path) {
        bail!("this file is inside the Windows folder; Borealis will not remove it automatically");
    }
    // Settings that cannot be read stop here too: better to move nothing than the wrong file.
    if Config::load()?.keeps(&path) {
        bail!("this file is on your DONT DELETE! list");
    }
    if fs::metadata(&path)?.len() > MAX_SIZE {
        bail!("file is too large to quarantine (limit 1 GB)");
    }
    let data = fs::read(&path)?;
    if hash_bytes(&data).0 != report.sha256 {
        bail!("the file changed after it was scanned; scan it again");
    }
    let c = cipher()?;
    let nonce = random::<24>()?;
    let sealed = c.encrypt(&nonce.into(), data.as_slice()).map_err(|_| anyhow!("encryption failed"))?;
    let item = Item {
        id: hex(&random::<8>()?),
        original_path: PathBuf::from(path.to_string_lossy().trim_start_matches(r"\\?\")),
        reason: reason.into(),
        time: now(),
        sha256: report.sha256.clone(),
        size: data.len() as u64,
        score: report.score,
    };
    let d = dir()?;
    let mut f = fs::File::create(d.join(format!("{}.bqf", item.id)))?;
    f.write_all(&nonce)?;
    f.write_all(&sealed)?;
    f.sync_all()?;
    drop(f);
    fs::write(d.join(format!("{}.json", item.id)), serde_json::to_vec_pretty(&item)?)?;
    let removed = open(&item).and_then(|_| {
        if hash_file(&path)?.0 != item.sha256 {
            bail!("the file changed while it was being quarantined");
        }
        fs::remove_file(&path).context("could not remove the original file")
    });
    if let Err(e) = removed {
        let _ = delete(&item.id);
        return Err(e);
    }
    Ok(item)
}

fn open(item: &Item) -> Result<Vec<u8>> {
    let raw = fs::read(dir()?.join(format!("{}.bqf", item.id)))?;
    let (nonce, sealed) = raw.split_first_chunk::<24>().context("damaged quarantine file")?;
    let data = cipher()?.decrypt(&(*nonce).into(), sealed).map_err(|_| anyhow!("quarantine file is damaged or was altered"))?;
    if hash_bytes(&data).0 != item.sha256 {
        bail!("quarantine file does not match its record");
    }
    Ok(data)
}

pub fn get(id: &str) -> Result<Item> {
    check_id(id)?;
    let b = fs::read(dir()?.join(format!("{id}.json"))).with_context(|| format!("no quarantined item {id}"))?;
    let item: Item = serde_json::from_slice(&b)?;
    if item.id != id {
        bail!("quarantine record does not match its id");
    }
    Ok(item)
}

pub fn list() -> Result<Vec<Item>> {
    let mut v: Vec<Item> = fs::read_dir(dir()?)?
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| get(&e.path().file_stem()?.to_string_lossy()).ok())
        .collect();
    v.sort_by_key(|i| i.time);
    Ok(v)
}

/// Puts the file back. Never overwrites an existing file.
pub fn restore(id: &str) -> Result<Item> {
    let item = get(id)?;
    let data = open(&item)?;
    if let Some(p) = item.original_path.parent() {
        fs::create_dir_all(p)?;
    }
    let mut f = OpenOptions::new().write(true).create_new(true).open(&item.original_path)
        .with_context(|| format!("cannot write {}", item.original_path.display()))?;
    f.write_all(&data)?;
    f.sync_all()?;
    delete(id)?;
    Ok(item)
}

pub fn delete(id: &str) -> Result<()> {
    check_id(id)?;
    let d = dir()?;
    fs::remove_file(d.join(format!("{id}.bqf"))).with_context(|| format!("no quarantined item {id}"))?;
    fs::remove_file(d.join(format!("{id}.json")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use borealis_core::Status;

    #[test]
    fn round_trip_and_safety() {
        let tmp = std::env::temp_dir().join(format!("borealis-q-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        // SAFETY: this is the only test in this binary, so no other thread reads the environment.
        unsafe { std::env::set_var("BOREALIS_DATA", tmp.join("data")) };
        let f = tmp.join("sample.bin");
        fs::write(&f, b"harmless sample content").unwrap();
        let rep = |sha: String| FileReport {
            path: f.to_string_lossy().into(), size: 0, sha256: sha, blake3: String::new(), file_type: String::new(),
            score: 90, status: Status::Suspicious, evidence: vec![], members: vec![],
        };
        assert!(add(&rep("0".repeat(64)), "t").is_err() && f.exists(), "changed file is left alone");
        let r = rep(hash_file(&f).unwrap().0);
        Config { keep: vec![tmp.clone()], ..Default::default() }.save().unwrap();
        assert!(add(&r, "t").is_err() && f.exists(), "the DONT DELETE! list wins");
        Config::default().save().unwrap();
        let item = add(&r, "test").unwrap();
        assert!(!f.exists());
        let sealed = dir().unwrap().join(format!("{}.bqf", item.id));
        assert!(!fs::read(&sealed).unwrap().windows(8).any(|w| w == b"harmless"));
        fs::write(&f, b"other").unwrap();
        assert!(restore(&item.id).is_err(), "never overwrites");
        fs::remove_file(&f).unwrap();
        restore(&item.id).unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"harmless sample content");
        let item = add(&r, "test").unwrap();
        let sealed = dir().unwrap().join(format!("{}.bqf", item.id));
        let mut b = fs::read(&sealed).unwrap();
        *b.last_mut().unwrap() ^= 1;
        fs::write(&sealed, b).unwrap();
        assert!(restore(&item.id).is_err(), "tampering is detected");
        assert!(delete("../../evil").is_err());
        assert!(is_protected(Path::new(r"\\?\C:\Windows\System32\a.dll")));
        fs::remove_dir_all(&tmp).unwrap();
    }
}
