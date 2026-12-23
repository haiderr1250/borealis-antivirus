//! Static Windows executable analysis. Files are parsed, never run.
use anyhow::Result;
use goblin::pe::PE;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeInfo {
    pub architecture: String,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub entry_point: u64,
    pub timestamp: u32,
    pub sections: Vec<Section>,
    pub libraries: Vec<String>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

/// Shannon entropy in bits per byte (0-8).
pub fn entropy(d: &[u8]) -> f64 {
    if d.is_empty() {
        return 0.0;
    }
    let mut c = [0u64; 256];
    d.iter().for_each(|b| c[*b as usize] += 1);
    let n = d.len() as f64;
    c.iter().filter(|x| **x > 0).map(|x| { let p = *x as f64 / n; -p * p.log2() }).sum()
}

pub fn parse(data: &[u8]) -> Result<PeInfo> {
    let pe = PE::parse(data)?;
    let sections = pe.sections.iter().map(|s| {
        let start = (s.pointer_to_raw_data as usize).min(data.len());
        let end = start.saturating_add(s.size_of_raw_data as usize).min(data.len());
        Section {
            name: s.name().unwrap_or("?").trim_end_matches('\0').to_string(),
            virtual_size: s.virtual_size,
            raw_size: s.size_of_raw_data,
            entropy: entropy(&data[start..end]),
            executable: s.characteristics & 0x2000_0000 != 0,
            writable: s.characteristics & 0x8000_0000 != 0,
        }
    }).collect();
    let mut libraries: Vec<String> = pe.libraries.iter().map(|s| s.to_string()).collect();
    libraries.sort();
    libraries.dedup();
    Ok(PeInfo {
        architecture: match pe.header.coff_header.machine {
            0x8664 => "x64".into(), 0x14c => "x86".into(), 0xaa64 => "ARM64".into(), m => format!("unknown (0x{m:x})"),
        },
        is_dll: pe.is_lib,
        is_dotnet: libraries.iter().any(|l| l.eq_ignore_ascii_case("mscoree.dll")),
        entry_point: pe.entry as u64,
        timestamp: pe.header.coff_header.time_date_stamp,
        sections,
        libraries,
        imports: pe.imports.iter().map(|i| i.name.to_string()).collect(),
        exports: pe.exports.iter().filter_map(|e| e.name.map(str::to_string)).collect(),
    })
}

/// Printable ASCII and UTF-16LE strings of at least `min` characters.
pub fn strings(d: &[u8], min: usize, max_count: usize) -> Vec<String> {
    let mut out = vec![];
    for (step, offset) in [(1usize, 0usize), (2, 0), (2, 1)] {
        let mut cur = String::new();
        let mut i = offset;
        while i + step <= d.len() && out.len() < max_count {
            let ok = (0x20..0x7f).contains(&d[i]) && (step == 1 || d[i + 1] == 0);
            if ok {
                cur.push(d[i] as char);
            } else {
                if cur.len() >= min { out.push(std::mem::take(&mut cur)) }
                cur.clear();
            }
            i += step;
        }
        if cur.len() >= min && out.len() < max_count { out.push(cur) }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Signature {
    Valid,
    /// No embedded signature. Many Windows files are signed through catalogs instead.
    NotEmbedded,
    /// A signature exists, but Windows does not accept it.
    Invalid,
}

/// Asks Windows to verify the embedded Authenticode signature. No network access.
pub fn verify_signature(path: &Path) -> Signature {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::WinTrust::*;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: both structs are plain C data for which all-zero is valid. `wide`,
    // `file` and `data` outlive both calls, and the state handle opened by
    // VERIFY is released by CLOSE.
    let code = unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = wide.as_ptr();
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let r = WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast());
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast());
        r
    };
    match code as u32 {
        0 => Signature::Valid,
        // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN
        0x800B_0100 | 0x800B_0003 | 0x800B_0001 => Signature::NotEmbedded,
        _ => Signature::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_range() {
        assert_eq!(entropy(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn parses_own_test_binary() {
        let exe = std::env::current_exe().unwrap();
        let p = parse(&std::fs::read(&exe).unwrap()).unwrap();
        assert!(!p.sections.is_empty() && !p.imports.is_empty());
        assert_eq!(verify_signature(&exe), Signature::NotEmbedded);
    }

    #[test]
    fn finds_strings() {
        let s = strings(b"\x01hello world\x01h\0e\0l\0l\0o\0!\0\x01", 5, 10);
        assert!(s.contains(&"hello world".to_string()) && s.contains(&"hello!".to_string()));
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(parse(b"MZ garbage").is_err());
    }
}
