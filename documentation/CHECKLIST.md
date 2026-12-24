# Development checklist

## Working and tested
- Native window (Dear ImGui, DirectX 11, no console) with 10 pages, dark and light theme, tray icon.
  `scripts\selftest.ps1` drives the real window: navigation, scan, pause, resume, cancel, quarantine,
  restore, live protection, file analysis, settings, resizing, tray and closing all passed.
- Starts with a damaged settings file
- SHA-256 and BLAKE3 hashing, hash signatures and YARA-X rules (built-in, plus user rules in the data folder)
- Explainable 0-100 score; confirmed, suspicious and not-inspected are kept apart
- ZIP, RAR (RAR5), 7Z, CAB, TAR, GZIP, BZIP2, XZ inspection, nested, also when attached to a program, with bomb, depth, count, size and time limits
- Scanner page: file list with a result and reason for each file, opening files from inside ZIP, RAR and 7Z,
  passwords for RAR and 7Z, script text, HTML report
- PE parsing: sections, entropy, imports, exports, strings, embedded Authenticode check, disassembly
- Decompiler for native 32 and 64-bit programs: functions, if/while, calls by name. Checked on Windows' own programs
- Decompiler for .NET (as C#) and Java (.class and .jar). Checked on test programs, Microsoft's own .NET libraries and a few jars
- Code browser with search and "Save all code", also for Java programs packed in an `.exe`
- Download alerts with choices (always allow, delete, keep blocked) and a list of allowed files. Checked with harmless test files, not live malware
- 309 malware family rules from ReversingLabs (MIT). No false hit in 1437 Windows files. Not tested on live malware
- DONT DELETE! list wins over automatic quarantine; flagged files are only moved after a choice by default
- Encrypted quarantine with tamper detection; restore never overwrites
- Download blocking: score, extension, website, folder and action are configurable
- App updates from GitHub Releases, verified with an Ed25519 signature
- Third-party licence notices, collected for every release
- setup.exe: install, shortcuts, start and uninstall, with a sandboxed build only

## Written, not fully tested
- The real admin install in Program Files, the wizard pages, the uninstall entry in Windows and
  "Scan with Borealis Anti Virus" in the right-click menu
- Scan schedules, start with Windows, game mode, notifications and high-DPI or mixed-DPI screens
- Ransomware early warning: it only warns, it cannot stop a program or undo changes
- Decompiled code is approximate and only meant as a reading aid. Very large programs are cut off, and the page says so
- Old RAR4 archives
- Graphics device recovery after a driver reset
- CLI: `scan --quick/--full`, `analyze`, `archive`, password-protected ZIP, `quarantine add/delete`,
  `history` and `status` have not had an end-to-end test

## Not implemented
- Windows service or driver. Protection works only while the app is open or in the tray
- ISO and MSI contents, archives split into several parts
- ELF and Mach-O files
- Registry and process memory monitoring, USB scanning
- Threat intelligence feeds and threat database updates
- Isolation for normal scans: only the Scanner page's work runs in its own process, without a sandbox
- Scan cache
- Fuzzing campaign, detection-rate and comparative testing, dependency audit

## Known limits
- User-mode only: a download is checked just after it is written, not before.
- The hash list contains only the EICAR test file. The rules know 309 malware families, many
  of them ransomware. Certificate rules from ReversingLabs are not used. Most malware is not covered, so
  malware coverage is very small. Keep Microsoft Defender on.
- Windows files signed through catalogs show as "no embedded signature".
- Kernel protection needs a driver signed through Microsoft. Installer signing needs a paid certificate.
