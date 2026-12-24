//! In-memory archive walker. Nothing is ever written to disk or executed, and
//! declared sizes are never trusted: limits apply to bytes actually produced.
mod more;
use std::io::{Cursor, Read};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_depth: u32,
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    /// Expansion ratio treated as a bomb once an entry exceeds 10 MB.
    pub max_ratio: u64,
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_entries: 20_000,
            max_entry_bytes: 128 << 20,
            max_total_bytes: 1 << 30,
            max_ratio: 200,
            timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind { Zip, Tar, Gzip, Bzip2, Rar, SevenZip, Xz, Cab }

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Zip => "ZIP", Kind::Tar => "TAR", Kind::Gzip => "GZIP", Kind::Bzip2 => "BZIP2",
            Kind::Rar => "RAR", Kind::SevenZip => "7Z", Kind::Xz => "XZ", Kind::Cab => "CAB",
        }
    }
}

pub fn detect(d: &[u8]) -> Option<Kind> {
    if d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06") { Some(Kind::Zip) }
    else if d.starts_with(&[0x1f, 0x8b, 8]) { Some(Kind::Gzip) }
    else if d.starts_with(b"BZh") && d.get(4..10) == Some(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59]) { Some(Kind::Bzip2) }
    else if d.starts_with(b"Rar!\x1a\x07") { Some(Kind::Rar) }
    else if d.starts_with(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]) { Some(Kind::SevenZip) }
    else if d.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) { Some(Kind::Xz) }
    else if d.starts_with(b"MSCF\0\0\0\0") { Some(Kind::Cab) }
    else if d.get(257..262) == Some(b"ustar") { Some(Kind::Tar) }
    else { None }
}

/// The archive appended to a self-extracting program. `tail` is what follows its last section.
pub fn embedded(tail: &[u8]) -> Option<&[u8]> {
    // The installer settings in front of a 7-Zip archive are small.
    (0..tail.len().min(64 << 10)).map(|i| &tail[i..]).find(|d| matches!(detect(d), Some(Kind::Zip | Kind::Rar | Kind::SevenZip | Kind::Cab)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    Encrypted,
    Unsupported(&'static str),
    Malformed(String),
    LimitReached(&'static str),
    PossibleBomb,
    PathTraversal,
    Link,
}

/// One file inside an archive. `data` is None when it could not be read.
pub struct Entry<'a> {
    pub path: &'a str,
    pub size: u64,
    pub compressed: u64,
    pub data: Option<&'a [u8]>,
    pub issues: Vec<Issue>,
}

pub struct Walker<'v> {
    limits: Limits,
    password: Option<Vec<u8>>,
    deadline: Instant,
    total: u64,
    entries: usize,
    visit: &'v mut dyn FnMut(Entry),
}

/// Walks `data` recursively and returns problems with the outer archive itself.
pub fn walk(data: &[u8], limits: Limits, password: Option<&str>, visit: &mut dyn FnMut(Entry)) -> Vec<Issue> {
    let deadline = Instant::now() + limits.timeout;
    let mut w = Walker { limits, password: password.map(|p| p.as_bytes().to_vec()), deadline, total: 0, entries: 0, visit };
    w.archive(data, "", 1)
}

fn unsafe_path(p: &str) -> bool {
    let n = p.replace('\\', "/");
    n.starts_with('/') || n.as_bytes().get(1) == Some(&b':') || n.split('/').any(|c| c == "..")
}

impl Walker<'_> {
    fn read(&mut self, r: &mut dyn Read, compressed: u64) -> Result<Vec<u8>, Issue> {
        let (mut out, mut buf) = (Vec::new(), [0u8; 64 * 1024]);
        loop {
            if Instant::now() > self.deadline {
                return Err(Issue::LimitReached("time limit"));
            }
            let n = r.read(&mut buf).map_err(|e| Issue::Malformed(e.to_string()))?;
            if n == 0 {
                return Ok(out);
            }
            self.total += n as u64;
            let len = (out.len() + n) as u64;
            if len > 10 << 20 && len / compressed.max(1) > self.limits.max_ratio {
                return Err(Issue::PossibleBomb);
            }
            if len > self.limits.max_entry_bytes {
                return Err(Issue::LimitReached("file size limit"));
            }
            if self.total > self.limits.max_total_bytes {
                return Err(Issue::LimitReached("total size limit"));
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    /// Checked before each entry; Some means stop walking.
    fn stop(&mut self) -> Option<Issue> {
        self.entries += 1;
        if self.entries > self.limits.max_entries {
            Some(Issue::LimitReached("file count limit"))
        } else if Instant::now() > self.deadline {
            Some(Issue::LimitReached("time limit"))
        } else if self.total > self.limits.max_total_bytes {
            Some(Issue::LimitReached("total size limit"))
        } else {
            None
        }
    }

    fn emit(&mut self, path: &str, compressed: u64, declared: u64, got: Result<Vec<u8>, Issue>, mut issues: Vec<Issue>, depth: u32) {
        match got {
            Ok(d) => {
                let nested = detect(&d).is_some();
                if nested && depth >= self.limits.max_depth {
                    issues.push(Issue::LimitReached("nesting limit"));
                }
                if nested && depth < self.limits.max_depth {
                    issues.extend(self.archive(&d, path, depth + 1));
                }
                (self.visit)(Entry { path, size: d.len() as u64, compressed, data: Some(&d), issues });
            }
            Err(i) => {
                issues.push(i);
                (self.visit)(Entry { path, size: declared, compressed, data: None, issues });
            }
        }
    }

    fn archive(&mut self, data: &[u8], parent: &str, depth: u32) -> Vec<Issue> {
        let join = |n: &str| if parent.is_empty() { n.to_string() } else { format!("{parent} > {n}") };
        match detect(data) {
            Some(Kind::Zip) => self.zip(data, &join, depth),
            Some(Kind::Tar) => self.tar(data, &join, depth),
            Some(Kind::Gzip) => {
                let got = self.read(&mut flate2::read::MultiGzDecoder::new(data), data.len() as u64);
                self.emit(&join("(gzip content)"), data.len() as u64, 0, got, vec![], depth);
                vec![]
            }
            Some(Kind::Bzip2) => {
                let got = self.read(&mut bzip2::read::MultiBzDecoder::new(data), data.len() as u64);
                self.emit(&join("(bzip2 content)"), data.len() as u64, 0, got, vec![], depth);
                vec![]
            }
            Some(Kind::Xz) => {
                let got = self.read(&mut lzma_rust2::XzReader::new_mem_limit(data, true, 512 << 10), data.len() as u64);
                self.emit(&join("(xz content)"), data.len() as u64, 0, got, vec![], depth);
                vec![]
            }
            Some(Kind::Rar) => self.rar(data, &join, depth),
            Some(Kind::SevenZip) => self.seven(data, &join, depth),
            Some(Kind::Cab) => self.cab(data, &join, depth),
            None => vec![],
        }
    }

    fn zip(&mut self, data: &[u8], join: &dyn Fn(&str) -> String, depth: u32) -> Vec<Issue> {
        let mut z = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(z) => z,
            Err(e) => return vec![Issue::Malformed(e.to_string())],
        };
        for i in 0..z.len() {
            if let Some(s) = self.stop() {
                return vec![s];
            }
            let (name, size, comp, encrypted, link) = match z.by_index_raw(i) {
                Ok(f) if f.is_dir() => continue,
                Ok(f) => (f.name().map(|n| n.into_owned()).unwrap_or_else(|_| format!("(unreadable name {i})")), f.size(), f.compressed_size(), f.encrypted(), f.is_symlink()),
                Err(e) => {
                    self.emit(&join(&format!("(entry {i})")), 0, 0, Err(Issue::Malformed(e.to_string())), vec![], depth);
                    continue;
                }
            };
            let mut issues = vec![];
            if unsafe_path(&name) { issues.push(Issue::PathTraversal) }
            if link { issues.push(Issue::Link) }
            let pw = self.password.clone();
            let got = if encrypted {
                match pw {
                    None => Err(Issue::Encrypted),
                    Some(p) => match z.by_index_decrypt(i, &p) {
                        Ok(mut f) => self.read(&mut f, comp),
                        Err(_) => Err(Issue::Encrypted),
                    },
                }
            } else {
                match z.by_index(i) {
                    Ok(mut f) => self.read(&mut f, comp),
                    Err(e) => Err(Issue::Malformed(e.to_string())),
                }
            };
            self.emit(&join(&name), comp, size, got, issues, depth);
        }
        vec![]
    }

    fn tar(&mut self, data: &[u8], join: &dyn Fn(&str) -> String, depth: u32) -> Vec<Issue> {
        let mut t = tar::Archive::new(data);
        let entries = match t.entries() {
            Ok(e) => e,
            Err(e) => return vec![Issue::Malformed(e.to_string())],
        };
        for e in entries {
            if let Some(s) = self.stop() {
                return vec![s];
            }
            let mut e = match e {
                Ok(e) => e,
                Err(e) => return vec![Issue::Malformed(e.to_string())],
            };
            let ty = e.header().entry_type();
            if ty.is_dir() {
                continue;
            }
            let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            let size = e.size();
            let mut issues = vec![];
            if unsafe_path(&name) { issues.push(Issue::PathTraversal) }
            if ty.is_symlink() || ty.is_hard_link() { issues.push(Issue::Link) }
            let got = self.read(&mut e, size);
            self.emit(&join(&name), size, size, got, issues, depth);
        }
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(vec![]));
        for (n, d) in files {
            w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn run(d: &[u8], l: Limits) -> (Vec<(String, Vec<Issue>)>, Vec<Issue>) {
        let mut v = vec![];
        let i = walk(d, l, None, &mut |e| v.push((e.path.to_string(), e.issues)));
        (v, i)
    }

    #[test]
    fn nested() {
        let z = zip_of(&[("in.zip", &zip_of(&[("a.txt", b"hi")]))]);
        let names: Vec<_> = run(&z, Limits::default()).0.into_iter().map(|x| x.0).collect();
        assert_eq!(names, ["in.zip > a.txt", "in.zip"]);
    }

    #[test]
    fn bomb_is_stopped() {
        let z = zip_of(&[("zeros", &vec![0u8; 40 << 20])]);
        assert!(run(&z, Limits::default()).0[0].1.contains(&Issue::PossibleBomb));
    }

    #[test]
    fn depth_and_count_limits() {
        let mut z = zip_of(&[("a", b"x")]);
        for _ in 0..10 { z = zip_of(&[("n.zip", &z)]) }
        assert!(run(&z, Limits::default()).0.iter().any(|e| e.1.contains(&Issue::LimitReached("nesting limit"))));
        let many = zip_of(&[("a", b""), ("b", b""), ("c", b"")]);
        let l = Limits { max_entries: 2, ..Limits::default() };
        assert_eq!(run(&many, l).1, [Issue::LimitReached("file count limit")]);
    }

    #[test]
    fn traversal_names() {
        for p in ["../a", "a\\..\\b", "/etc/x", "C:\\x"] { assert!(unsafe_path(p), "{p}") }
        assert!(!unsafe_path("a/b..c/d"));
    }

    #[test]
    fn damaged_input_never_panics() {
        let z = zip_of(&[("a.txt", b"hello hello hello"), ("b", b"data")]);
        for i in 0..z.len() {
            run(&z[..i], Limits::default());
            let mut m = z.clone();
            m[i] ^= 0xff;
            run(&m, Limits::default());
        }
    }
}
