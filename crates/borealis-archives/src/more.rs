//! RAR, 7Z and CAB, read with the same limits as every other format.
use super::*;
use rars::ErrorKind as E;
use sevenz_rust2::EntryDecision as Next;
use std::collections::HashMap;

/// Largest working memory one RAR or 7Z member may ask for.
const DICTIONARY: u64 = 512 << 20;

fn rar_issue(e: rars::Error) -> Issue {
    match e.kind() {
        E::PasswordRequired | E::BadPassword => Issue::Encrypted,
        E::ResourceLimit => Issue::LimitReached("size or memory limit"),
        E::UnsupportedFeature => Issue::Unsupported("This kind of RAR"),
        _ => Issue::Malformed(e.to_string()),
    }
}

fn seven_issue(e: &sevenz_rust2::Error, password: bool) -> Issue {
    use sevenz_rust2::Error as S;
    match e {
        S::PasswordRequired | S::MaybeBadPassword(_) => Issue::Encrypted,
        S::MaxMemLimited { .. } => Issue::LimitReached("memory limit"),
        S::UnsupportedCompressionMethod(_) => Issue::Unsupported("This kind of 7Z"),
        // A wrong password shows up as damaged data.
        _ if password => Issue::Encrypted,
        _ => Issue::Malformed(e.to_string()),
    }
}

impl Walker<'_> {
    pub(super) fn rar(&mut self, data: &[u8], join: &dyn Fn(&str) -> String, depth: u32) -> Vec<Issue> {
        let password = self.password.clone();
        let l = &self.limits;
        let options = rars::ArchiveReadOptions::with_optional_password(password.as_deref())
            .with_max_member_output_bytes(l.max_entry_bytes)
            .with_max_total_output_bytes(l.max_total_bytes.saturating_sub(self.total))
            .with_max_rar50_dictionary_bytes(DICTIONARY)
            .with_max_header_count(l.max_entries as u64 * 4)
            .with_threads(1);
        let archive = match rars::ArchiveReader::read_with_options(data, options.clone()) {
            Ok(a) => a,
            Err(e) => return vec![rar_issue(e)],
        };
        let members: Vec<rars::ArchiveMember> = archive.members().collect();
        let split = |m: &rars::ArchiveMember| m.meta.is_split_before || m.meta.is_split_after;
        let locked = |m: &rars::ArchiveMember| m.meta.is_encrypted && password.is_none();
        let wanted: Vec<usize> = members.iter().enumerate().filter(|(_, m)| m.meta.has_payload() && !split(m) && !locked(m)).map(|(i, _)| i).collect();
        let mut results = match archive.read_members_iter(&wanted, options) {
            Ok(r) => r,
            Err(e) => return vec![rar_issue(e)],
        };
        // Results arrive in archive order, one for each wanted member, until a fatal error.
        let (mut ahead, mut last) = (None, None);
        for (i, m) in members.iter().enumerate().filter(|(_, m)| !m.meta.is_directory) {
            if let Some(s) = self.stop() {
                return vec![s];
            }
            let name = m.meta.name_lossy();
            let (size, packed) = (m.meta.unpacked_size, m.meta.packed_size);
            let mut issues = vec![];
            if unsafe_path(&name) { issues.push(Issue::PathTraversal) }
            if m.meta.is_redirection { issues.push(Issue::Link) }
            let got = if split(m) {
                Err(Issue::Unsupported("Split archive"))
            } else if locked(m) {
                Err(Issue::Encrypted)
            } else if !m.meta.has_payload() {
                Ok(vec![])
            } else {
                match ahead.take().or_else(|| results.next()) {
                    Some(Ok((k, d))) if k == i => self.account(d, packed),
                    Some(Ok(later)) => { ahead = Some(Ok(later)); Err(Issue::Malformed("this file could not be read".into())) }
                    Some(Err(e)) => { let e = rar_issue(e); last = Some(e.clone()); Err(e) }
                    None => Err(last.clone().unwrap_or(Issue::Malformed("reading stopped at an earlier file".into()))),
                }
            };
            self.emit(&join(&name), packed, size, got, issues, depth);
        }
        vec![]
    }

    /// Applies the limits to data another library already unpacked.
    fn account(&mut self, d: Vec<u8>, compressed: u64) -> Result<Vec<u8>, Issue> {
        let n = d.len() as u64;
        self.total += n;
        if n > 10 << 20 && n / compressed.max(1) > self.limits.max_ratio { return Err(Issue::PossibleBomb) }
        if self.total > self.limits.max_total_bytes { return Err(Issue::LimitReached("total size limit")) }
        Ok(d)
    }

    pub(super) fn seven(&mut self, data: &[u8], join: &dyn Fn(&str) -> String, depth: u32) -> Vec<Issue> {
        use sevenz_rust2::Password;
        let password = self.password.as_ref().map(|p| String::from_utf8_lossy(p).into_owned());
        let secret = password.as_deref().map_or_else(Password::empty, Password::from);
        let mut z = match sevenz_rust2::ArchiveReader::new_with_memory_limit(Cursor::new(data), secret, (DICTIONARY >> 10) as usize) {
            Ok(z) => z,
            Err(e) => return vec![seven_issue(&e, false)],
        };
        z.set_thread_count(1);
        let all: Vec<(String, u64)> = z.archive().files.iter().filter(|f| !f.is_directory() && !f.is_anti_item()).map(|f| (f.name().to_string(), f.size())).collect();
        let locked = password.is_some() && (0..z.archive().files.len()).any(|i| z.archive().is_file_encrypted(i));
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut stopped = None;
        let result = z.for_each_entries_with_decision(|f, r| {
            if f.is_directory() || f.is_anti_item() {
                return Ok(Next::Continue);
            }
            if let Some(s) = self.stop() {
                stopped = Some(s);
                return Ok(Next::Stop);
            }
            let name = f.name().to_string();
            let mut issues = vec![];
            if unsafe_path(&name) { issues.push(Issue::PathTraversal) }
            let attr = f.windows_attributes();
            if attr & 0x400 != 0 || (attr & 0x8000 != 0 && (attr >> 28) == 0xA) { issues.push(Issue::Link) }
            // One block can hold many files, so the whole archive is the fair size to compare with.
            let got = self.read(r, data.len() as u64).map_err(|e| if locked && matches!(e, Issue::Malformed(_)) { Issue::Encrypted } else { e });
            let failed = got.is_err();
            *seen.entry(name.clone()).or_default() += 1;
            self.emit(&join(&name), f.compressed_size, f.size(), got, issues, depth);
            Ok(if failed { Next::SkipBlock } else { Next::Continue })
        });
        if let Some(s) = stopped {
            return vec![s];
        }
        let why = match &result {
            Err(e) => seven_issue(e, password.is_some()),
            Ok(()) => Issue::Malformed("skipped after an unreadable file in the same block".into()),
        };
        // Still list the files that could not be reached.
        for (name, size) in all {
            if let Some(n) = seen.get_mut(&name) && *n > 0 { *n -= 1; continue }
            if let Some(s) = self.stop() {
                return vec![s];
            }
            let issues = if unsafe_path(&name) { vec![Issue::PathTraversal] } else { vec![] };
            self.emit(&join(&name), 0, size, Err(why.clone()), issues, depth);
        }
        vec![]
    }

    pub(super) fn cab(&mut self, data: &[u8], join: &dyn Fn(&str) -> String, depth: u32) -> Vec<Issue> {
        let mut c = match cab::Cabinet::new(Cursor::new(data)) {
            Ok(c) => c,
            Err(e) => return vec![Issue::Malformed(e.to_string())],
        };
        let files: Vec<(String, u64)> = c.folder_entries().flat_map(|f| f.file_entries()).map(|f| (f.name().to_string(), u64::from(f.uncompressed_size()))).collect();
        for (name, size) in files {
            if let Some(s) = self.stop() {
                return vec![s];
            }
            let issues = if unsafe_path(&name) { vec![Issue::PathTraversal] } else { vec![] };
            let got = match c.read_file(&name) {
                Ok(mut r) => self.read(&mut r, data.len() as u64),
                Err(e) => Err(Issue::Malformed(e.to_string())),
            };
            self.emit(&join(&name), 0, size, got, issues, depth);
        }
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn walk_all(d: &[u8], pw: Option<&str>) -> (Vec<(String, Option<Vec<u8>>, Vec<Issue>)>, Vec<Issue>) {
        let mut v = vec![];
        let i = walk(d, Limits::default(), pw, &mut |e| v.push((e.path.replace('\\', "/"), e.data.map(<[u8]>::to_vec), e.issues)));
        (v, i)
    }

    /// Makes real archives with the tools on this PC. Skips a tool that is not installed.
    struct Lab { dir: PathBuf, big: Vec<u8> }
    impl Lab {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("borealis-arc-{name}-{}", std::process::id()));
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
            let big = exe[..exe.len().min(700_000)].to_vec();
            std::fs::write(dir.join("a.txt"), "hello from a").unwrap();
            std::fs::write(dir.join("sub/big.dll"), &big).unwrap();
            std::fs::write(dir.join("empty.txt"), "").unwrap();
            Self { dir, big }
        }
        fn make(&self, tool: &str, args: &[&str]) -> Option<Vec<u8>> {
            if !Path::new(tool).exists() { println!("skipped: {tool} is not installed"); return None }
            let out = Command::new(tool).current_dir(&self.dir).args(args).args(["a.txt", "sub\\big.dll", "empty.txt"]).output().unwrap();
            let f = args.iter().find(|a| a.starts_with("out")).unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stdout));
            Some(std::fs::read(self.dir.join(f)).unwrap())
        }
        fn complete(&self, d: &[u8], pw: Option<&str>, what: &[&str]) {
            let (v, i) = walk_all(d, pw);
            assert!(i.is_empty(), "{what:?}: {i:?}");
            let get = |n: &str| v.iter().find(|e| e.0 == n).unwrap_or_else(|| panic!("{what:?}: no {n}")).1.clone();
            assert_eq!(v.len(), 3, "{what:?}");
            assert_eq!(get("a.txt").unwrap(), b"hello from a", "{what:?}");
            assert!(get("sub/big.dll").unwrap() == self.big, "{what:?}");
            assert_eq!(get("empty.txt").unwrap(), b"", "{what:?}");
        }
    }
    impl Drop for Lab { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.dir); } }

    const RAR: &str = r"C:\Program Files\WinRAR\Rar.exe";
    const SEVEN: &str = r"C:\Program Files\7-Zip\7z.exe";

    fn damage(d: &[u8]) {
        for k in 0..60 {
            let at = d.len() * k / 60;
            walk_all(&d[..at], None);
            let mut m = d.to_vec();
            m[at] ^= 0x5a;
            walk_all(&m, None);
        }
    }

    #[test]
    fn real_rar_archives() {
        let l = Lab::new("rar");
        for (n, a) in [vec!["a", "out1.rar"], vec!["a", "-m5", "-s", "out2.rar"], vec!["a", "-m0", "out3.rar"]].iter().enumerate() {
            let Some(d) = l.make(RAR, a) else { return };
            l.complete(&d, None, a);
            if n == 0 { damage(&d) }
        }
        let d = l.make(RAR, &["a", "-psecret", "out4.rar"]).unwrap();
        l.complete(&d, Some("secret"), &["encrypted rar"]);
        for pw in [None, Some("wrong")] {
            let (v, _) = walk_all(&d, pw);
            assert!(v.iter().any(|e| e.0 == "sub/big.dll" && e.1.is_none() && e.2.contains(&Issue::Encrypted)), "{pw:?}: {:?}", v.iter().map(|e| (&e.0, &e.2)).collect::<Vec<_>>());
        }
        let d = l.make(RAR, &["a", "-hpsecret", "out5.rar"]).unwrap();
        l.complete(&d, Some("secret"), &["encrypted names rar"]);
        assert_eq!(walk_all(&d, None).1, [Issue::Encrypted]);
    }

    #[test]
    fn real_7z_archives() {
        let l = Lab::new("7z");
        for (n, a) in [vec!["a", "out1.7z"], vec!["a", "-ms=off", "-mx=9", "out2.7z"], vec!["a", "-m0=BZip2", "out3.7z"], vec!["a", "-m0=PPMd", "out4.7z"], vec!["a", "-m0=Deflate", "out5.7z"], vec!["a", "-mx=0", "out6.7z"]].iter().enumerate() {
            let Some(d) = l.make(SEVEN, a) else { return };
            l.complete(&d, None, a);
            if n == 0 { damage(&d) }
        }
        let d = l.make(SEVEN, &["a", "-psecret", "out7.7z"]).unwrap();
        l.complete(&d, Some("secret"), &["encrypted 7z"]);
        for pw in [None, Some("wrong")] {
            let (v, _) = walk_all(&d, pw);
            assert!(v.iter().any(|e| e.0 == "sub/big.dll" && e.1.is_none() && e.2.contains(&Issue::Encrypted)), "{pw:?}: {:?}", v.iter().map(|e| (&e.0, &e.2)).collect::<Vec<_>>());
        }
        let d = l.make(SEVEN, &["a", "-psecret", "-mhe=on", "out8.7z"]).unwrap();
        l.complete(&d, Some("secret"), &["encrypted names 7z"]);
        assert_eq!(walk_all(&d, None).1, [Issue::Encrypted]);
        let d = l.make(SEVEN, &["a", "-ttar", "out9.tar"]).unwrap();
        l.complete(&d, None, &["tar"]);
        let o = Command::new(SEVEN).current_dir(&l.dir).args(["a", "out9.tar.xz", "out9.tar"]).output().unwrap();
        assert!(o.status.success());
        let (v, i) = walk_all(&std::fs::read(l.dir.join("out9.tar.xz")).unwrap(), None);
        assert!(i.is_empty() && v.iter().any(|e| e.0 == "(xz content) > sub/big.dll" && e.1.as_ref() == Some(&l.big)));
    }

    #[test]
    fn real_cab_archives() {
        let l = Lab::new("cab");
        let run = |mode: &str| {
            let o = Command::new("makecab").current_dir(&l.dir).args(["/D", &format!("CompressionType={mode}"), "sub\\big.dll", "out.cab"]).output().unwrap();
            assert!(o.status.success());
            let d = std::fs::read(l.dir.join("out.cab")).unwrap();
            let (v, i) = walk_all(&d, None);
            assert!(i.is_empty() && v.len() == 1 && v[0].0 == "big.dll" && v[0].1.as_ref() == Some(&l.big), "{mode}: {i:?} {:?}", v.iter().map(|e| &e.2).collect::<Vec<_>>());
            d
        };
        run("LZX");
        damage(&run("MSZIP"));
    }

    #[test]
    fn bombs_are_stopped() {
        let l = Lab::new("bomb");
        std::fs::write(l.dir.join("sub/big.dll"), vec![0u8; 40 << 20]).unwrap();
        for (tool, out) in [(RAR, "outb.rar"), (SEVEN, "outb.7z")] {
            let Some(d) = l.make(tool, &["a", out]) else { continue };
            assert!(walk_all(&d, None).0.iter().any(|e| e.1.is_none() && e.2.contains(&Issue::PossibleBomb)), "{out}");
        }
    }
}