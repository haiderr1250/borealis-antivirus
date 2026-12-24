//! Tests of the .NET and Java decompilers with real compilers' output and with damaged files.
use crate::decompile::Output;
use crate::{dotnet, java};
use borealis_pe as pe;
use std::path::{Path, PathBuf};

const FRAMEWORK: &str = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319";
const SAMPLE: &str = r#"
using System; using System.Collections.Generic; using System.Net; using System.Runtime.InteropServices;
namespace Demo.App {
  public enum Mode { Slow, Fast = 5 }
  public class Program {
    [DllImport("user32.dll")] static extern int GetAsyncKeyState(int key);
    static readonly string Address = "https://example.com/x";
    public string Title { get; set; }
    static int Add(int left, int right) { int sum = left; while (sum < right) { sum += 2; if (sum == 7) return -1; } return sum; }
    static bool Known(object o) { return o is string; }
    static string Load(string url) {
      try { using (var c = new WebClient()) { return c.DownloadString(url + "?a=" + Address); } }
      catch (WebException e) { Console.WriteLine(e.Message); return null; }
    }
    static string Pick(int n) { switch (n) { case 0: return "zero"; case 1: return "one"; case 2: return "two"; case 3: return "three"; default: return "many"; } }
    static void Main(string[] args) {
      int[] numbers = { 4, 5 };
      var names = new List<string>(); foreach (var a in args) names.Add(a.ToUpper());
      if (names.Count > 0 && args[0] == "go") Console.WriteLine(Load(args[0]));
      Console.WriteLine(Add(numbers[0], 9) + Pick(2) + Known(args) + GetAsyncKeyState(65));
    }
  }
}"#;

fn compile() -> Option<Vec<u8>> {
    let dir = tempfile_dir();
    let (src, exe) = (dir.join("sample.cs"), dir.join("sample.exe"));
    std::fs::write(&src, SAMPLE).ok()?;
    let ok = std::process::Command::new(Path::new(FRAMEWORK).join("csc.exe")).arg("/nologo").arg("/optimize+").arg(format!("/out:{}", exe.display())).arg(&src).output().ok()?.status.success();
    let d = ok.then(|| std::fs::read(&exe).ok()).flatten();
    let _ = std::fs::remove_dir_all(dir);
    d
}
fn tempfile_dir() -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!("borealis-net-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn balanced(o: &Output) {
    let mut depth = 0i64;
    for l in &o.pseudo {
        assert!(!l.contains(['\n', '\u{1}']), "{l}");
        let t = l.trim();
        if t.starts_with('}') { depth -= 1 }
        if t.ends_with('{') { depth += 1 }
        assert!(depth >= 0, "{l}");
    }
}

#[test]
fn csharp_is_readable() {
    let Some(d) = compile() else { return eprintln!("skipped: no C# compiler") };
    assert!(pe::parse(&d).unwrap().is_dotnet);
    let r = dotnet::decompile(&pe::clr(&d).unwrap()).unwrap();
    let t = r.out.pseudo.join("\n");
    for want in ["namespace Demo.App;", "enum Mode", "Fast = 5", "int Add(int left, int right)", "while (", "return -1;", "EntryPoint = \"GetAsyncKeyState\"", "catch (WebException", ".DownloadString(url + \"?a=\" + Program.Address)", "case 1:", "\"three\"", "o is string", "new int[2];", "[1] = 5;", ".Add(", "The program starts here", "args[0] == \"go\""] {
        assert!(t.contains(want), "missing {want}\n{t}");
    }
    assert!(r.calls.contains("WebClient.DownloadString") && r.native == ["GetAsyncKeyState"] && r.out.complete);
    assert!(r.out.asm.iter().any(|l| l.contains("callvirt") && l.contains("WebClient.DownloadString")));
}

fn noise(d: &[u8], run: &dyn Fn(&[u8])) {
    let mut x = 0x9e37_79b9u32;
    let mut next = || { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as usize };
    for round in 0..250 {
        let mut c = d.to_vec();
        for _ in 0..1 + round % 40 { let i = next() % c.len(); c[i] = next() as u8 }
        if round % 5 == 0 { c.truncate(next() % c.len()) }
        run(&c);
    }
}

#[test]
fn damaged_dotnet_files_are_survived() {
    let Some(d) = compile() else { return };
    noise(&d, &|c| if let Some(c) = pe::clr(c) { dotnet::decompile(&c); });
}

/// `class Demo { static int add(int, int) { return a + b } static void run() { System.exit(add(2, 40)) } }`
fn class_file() -> Vec<u8> {
    let mut d: Vec<u8> = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 18];
    let text = |d: &mut Vec<u8>, t: &str| { d.push(1); d.extend((t.len() as u16).to_be_bytes()); d.extend(t.as_bytes()) };
    text(&mut d, "a/Demo"); d.extend([7, 0, 1]); // 1, 2
    text(&mut d, "java/lang/Object"); d.extend([7, 0, 3]); // 3, 4
    text(&mut d, "Code"); text(&mut d, "add"); text(&mut d, "(II)I"); text(&mut d, "run"); text(&mut d, "()V"); // 5 to 9
    text(&mut d, "java/lang/System"); d.extend([7, 0, 10]); // 10, 11
    text(&mut d, "exit"); text(&mut d, "(I)V"); d.extend([12, 0, 12, 0, 13]); d.extend([10, 0, 11, 0, 14]); // 12 to 15
    d.extend([12, 0, 6, 0, 7]); d.extend([10, 0, 2, 0, 16]); // 16, 17
    d.extend([0, 0x21, 0, 2, 0, 4, 0, 0, 0, 0, 0, 2]);
    let method = |d: &mut Vec<u8>, name: u8, desc: u8, code: &[u8]| {
        d.extend([0, 9, 0, name, 0, desc, 0, 1, 0, 5]);
        d.extend((12 + code.len() as u32).to_be_bytes());
        d.extend([0, 4, 0, 4]);
        d.extend((code.len() as u32).to_be_bytes());
        d.extend(code);
        d.extend([0, 0, 0, 0]);
    };
    method(&mut d, 6, 7, &[0x1a, 0x1b, 0x60, 0xac]);
    method(&mut d, 8, 9, &[0x05, 0x10, 40, 0xb8, 0, 17, 0xb8, 0, 15, 0xb1]);
    d.extend([0, 0]);
    d
}

#[test]
fn java_class_is_readable() {
    let mut j = java::Decompiler::default();
    assert!(j.add(&class_file()));
    let t = j.out.pseudo.join("\n");
    for want in ["class Demo", "static int add(int arg1, int arg2)", "return arg1 + arg2;", "add(2, 40)", "System.exit("] { assert!(t.contains(want), "missing {want}\n{t}") }
    assert!(j.calls.contains("System.exit"));
    balanced(&j.out);
    noise(&class_file(), &|c| { java::Decompiler::default().add(c); });
}

/// Looks at any file: set BOREALIS_SAMPLE and run with --ignored --nocapture.
#[test]
#[ignore]
fn dump() {
    for f in std::env::var("BOREALIS_SAMPLE").unwrap().split('|') {
        let (d, start) = (std::fs::read(f).unwrap(), std::time::Instant::now());
        let (o, calls) = if let Some(c) = pe::clr(&d) { let r = dotnet::decompile(&c).unwrap(); (r.out, r.calls.len()) } else {
            let mut j = java::Decompiler::default();
            borealis_archives::walk(&d, Default::default(), None, &mut |e| if e.path.ends_with(".class") && let Some(b) = e.data { j.add(b); });
            (j.out, j.calls.len())
        };
        let gotos = o.pseudo.iter().filter(|l| l.contains("goto ")).count();
        println!("{f}: {} functions, {} lines, {gotos} goto, complete {}, {calls} calls, {:?}", o.functions, o.pseudo.len(), o.complete, start.elapsed());
        std::fs::write(format!("{}.txt", std::env::var("BOREALIS_OUT").unwrap() + Path::new(f).file_name().unwrap().to_str().unwrap()), o.pseudo.join("\n")).unwrap();
        balanced(&o);
    }
}
