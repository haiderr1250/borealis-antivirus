# Development checklist

## Working and tested
- Native window (Dear ImGui, DirectX 11, no console) with 10 pages, dark and light theme, tray icon.
  `scripts\selftest.ps1` drives the real window: navigation, scan, pause, resume, cancel, quarantine,
  restore, live protection, file analysis, settings, resizing, tray and closing all passed.
- Starts with a damaged settings file
- SHA-256 and BLAKE3 hashing, hash signatures and YARA-X rules (built-in, plus user rules in the data folder)
- Explainable 0-100 score; confirmed, suspicious and not-inspected are kept apart
- ZIP, TAR, GZIP, BZIP2 inspection, nested, with bomb, depth, count, size and time limits
- PE parsing: sections, entropy, imports, exports, strings, embedded Authenticode check, disassembly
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
- Pseudocode is approximate and only meant as a reading aid
- Graphics device recovery after a driver reset
- CLI: `scan --quick/--full`, `analyze`, `archive`, password-protected ZIP, `quarantine add/delete`,
  `history` and `status` have not had an end-to-end test

## Not implemented
- Windows service or driver. Protection works only while the app is open or in the tray
- RAR, 7Z, XZ, CAB, ISO contents (RAR, 7Z, XZ, CAB are reported as not inspected; ISO is not recognised)
- ELF, Mach-O, MSI and .NET internals
- Registry and process memory monitoring, USB scanning
- Threat intelligence feeds and threat database updates
- Isolation for normal scans: only the Executable Analyzer's work runs in its own process, without a sandbox
- Scan cache
- Fuzzing campaign, detection-rate and comparative testing, dependency audit

## Known limits
- User-mode only: a download is checked just after it is written, not before.
- The hash list contains only the EICAR test file and there are 7 built-in rules, so real
  malware coverage is very small. Keep Microsoft Defender on.
- Windows files signed through catalogs show as "no embedded signature".
- Kernel protection needs a driver signed through Microsoft. Installer signing needs a paid certificate.
