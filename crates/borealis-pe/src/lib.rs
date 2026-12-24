//! Static Windows executable analysis. Files are parsed, never run.
use anyhow::Result;
use goblin::pe::PE;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        is_dotnet: clr_header(&pe).is_some(),
        entry_point: pe.entry as u64,
        timestamp: pe.header.coff_header.time_date_stamp,
        sections,
        libraries,
        imports: pe.imports.iter().map(|i| i.name.to_string()).collect(),
        exports: pe.exports.iter().filter_map(|e| e.name.map(str::to_string)).collect(),
    })
}

/// Data after the last section, where self-extracting programs keep their archive.
pub fn overlay(data: &[u8]) -> Option<&[u8]> {
    let pe = PE::parse(data).ok()?;
    let end = pe.sections.iter().map(|s| (s.pointer_to_raw_data as usize).saturating_add(s.size_of_raw_data as usize)).max()?;
    data.get(end..).filter(|d| !d.is_empty())
}

fn clr_header(pe: &PE) -> Option<u32> { pe.header.optional_header?.data_directories.get_clr_runtime_header().map(|d| d.virtual_address).filter(|a| *a != 0) }

/// The .NET part of a program.
pub struct Clr<'a> { sections: Vec<(u32, &'a [u8])>, pub metadata: &'a [u8], pub entry: u32 }
impl<'a> Clr<'a> {
    /// Everything from this address to the end of its section.
    pub fn at(&self, rva: u32) -> Option<&'a [u8]> { self.sections.iter().find_map(|s| s.1.get(rva.checked_sub(s.0)? as usize..).filter(|d| !d.is_empty())) }
}

pub fn clr(data: &[u8]) -> Option<Clr<'_>> {
    let pe = PE::parse(data).ok()?;
    let sections = pe.sections.iter().map(|s| {
        let from = (s.pointer_to_raw_data as usize).min(data.len());
        (s.virtual_address, &data[from..from.saturating_add(s.size_of_raw_data as usize).min(data.len())])
    }).collect();
    let mut c = Clr { sections, metadata: &[], entry: 0 };
    let h = c.at(clr_header(&pe)?)?;
    let word = |o: usize| Some(u32::from_le_bytes(h.get(o..o + 4)?.try_into().ok()?));
    let m = c.at(word(8)?)?;
    c.metadata = &m[..m.len().min(word(12)? as usize)];
    // With flag 16 the entry point is native code.
    if word(16)? & 16 == 0 { c.entry = word(20)? }
    Some(c)
}

/// One section as it would appear in memory.
pub struct Mapped<'a> { pub address: u64, pub data: &'a [u8], pub executable: bool }

/// What a disassembler needs. All addresses are absolute.
pub struct Image<'a> {
    pub bits: u32,
    pub base: u64,
    pub entry: u64,
    pub sections: Vec<Mapped<'a>>,
    /// Import table slot -> function name.
    pub imports: std::collections::HashMap<u64, String>,
    pub exports: Vec<(u64, String)>,
    /// Function starts from the x64 exception table.
    pub functions: Vec<u64>,
}

impl<'a> Image<'a> {
    pub fn at(&self, address: u64) -> Option<(&'a [u8], bool)> {
        self.sections.iter().find_map(|s| {
            let off = address.checked_sub(s.address)?;
            Some((s.data.get(usize::try_from(off).ok()?..).filter(|d| !d.is_empty())?, s.executable))
        })
    }
}

/// None when the file has no x86 or x64 code.
pub fn image(data: &[u8]) -> Option<Image<'_>> {
    let pe = PE::parse(data).ok()?;
    let bits = match pe.header.coff_header.machine { 0x8664 => 64, 0x14c => 32, _ => return None };
    let base = pe.image_base as u64;
    let sections: Vec<Mapped> = pe.sections.iter().map(|s| {
        let from = (s.pointer_to_raw_data as usize).min(data.len());
        let to = from.saturating_add(s.size_of_raw_data.min(s.virtual_size.max(1)) as usize).min(data.len());
        Mapped { address: base.wrapping_add(s.virtual_address.into()), data: &data[from..to], executable: s.characteristics & 0x2000_0000 != 0 }
    }).collect();
    let functions = pe.exception_data.as_ref().filter(|_| bits == 64).map(|e| e.functions().flatten().take(200_000).map(|f| base.wrapping_add(f.begin_address.into())).collect()).unwrap_or_default();
    Some(Image {
        bits, base, sections, functions,
        entry: if pe.entry == 0 { 0 } else { base.wrapping_add(pe.entry as u64) },
        imports: pe.imports.iter().map(|i| (base.wrapping_add(i.offset as u64), if i.name.starts_with("ORDINAL") { format!("{}_{}", i.dll.split('.').next().unwrap_or("dll"), i.name.replace(' ', "_")) } else { i.name.to_string() })).collect(),
        exports: pe.exports.iter().filter(|e| e.reexport.is_none()).filter_map(|e| Some((base.wrapping_add(e.rva as u64), e.name?.to_string()))).collect(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resource { pub kind: String, pub id: String, pub language: u32, pub size: u32 }

/// Embedded resources, read with strict limits on depth and count.
pub fn resources(data: &[u8]) -> Vec<Resource> {
    fn u32_at(d: &[u8], o: usize) -> Option<u32> { Some(u32::from_le_bytes(d.get(o..o.checked_add(4)?)?.try_into().ok()?)) }
    fn u16_at(d: &[u8], o: usize) -> Option<u16> { Some(u16::from_le_bytes(d.get(o..o.checked_add(2)?)?.try_into().ok()?)) }
    fn label(r: &[u8], v: u32) -> String {
        if v & 0x8000_0000 == 0 { return v.to_string() }
        let o = (v & 0x7fff_ffff) as usize;
        let n = u16_at(r, o).unwrap_or(0).min(128) as usize;
        let units: Vec<u16> = (0..n).filter_map(|i| u16_at(r, o + 2 + i * 2)).collect();
        String::from_utf16_lossy(&units)
    }
    fn walk(r: &[u8], at: usize, path: &mut Vec<u32>, out: &mut Vec<Resource>) {
        let (Some(a), Some(b)) = (u16_at(r, at.saturating_add(12)), u16_at(r, at.saturating_add(14))) else { return };
        for i in 0..(a as usize + b as usize).min(4096) {
            if out.len() >= 4096 { return }
            let e = at + 16 + i * 8;
            let (Some(id), Some(next)) = (u32_at(r, e), u32_at(r, e + 4)) else { return };
            path.push(id);
            let offset = (next & 0x7fff_ffff) as usize;
            if next & 0x8000_0000 != 0 {
                if path.len() < 3 { walk(r, offset, path, out) }
            } else if let Some(size) = u32_at(r, offset.saturating_add(4)) {
                let kind = match path[0] {
                    1 => "Cursor".into(), 2 => "Bitmap".into(), 3 => "Icon".into(), 4 => "Menu".into(), 5 => "Dialog".into(), 6 => "String table".into(),
                    9 => "Accelerators".into(), 10 => "Raw data".into(), 11 => "Message table".into(), 14 => "Icon group".into(), 16 => "Version".into(), 24 => "Manifest".into(),
                    k => label(r, k),
                };
                out.push(Resource { kind, id: path.get(1).map(|v| label(r, *v)).unwrap_or_default(), language: path.get(2).copied().unwrap_or(0), size });
            }
            path.pop();
        }
    }
    let mut out = vec![];
    if let Ok(pe) = PE::parse(data) && let Some(s) = pe.sections.iter().find(|s| s.name().unwrap_or("").trim_end_matches('\0') == ".rsrc") {
        let from = (s.pointer_to_raw_data as usize).min(data.len());
        let to = from.saturating_add(s.size_of_raw_data as usize).min(data.len());
        walk(&data[from..to], 0, &mut vec![], &mut out);
    }
    out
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
