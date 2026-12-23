# Development checklist

## Working and tested
- Cargo workspace, SHA-256 and BLAKE3 hashing
- Hash signatures and YARA-X rules (built-in, plus user rules in the data folder)
- Explainable 0-100 score; confirmed, suspicious and not-inspected are kept apart
- ZIP, TAR, GZIP, BZIP2 inspection, nested, with bomb, depth, count, size and time limits
- PE parsing: sections, entropy, imports, exports, strings, embedded Authenticode check
- Encrypted quarantine with tamper detection; restore never overwrites
- Download blocking: score, extension, website, folder and action are configurable

- App updates from GitHub Releases, started by the user and verified with an Ed25519 signature
- Third-party licence notices, collected for every release
- Text menu, opened by the shortcuts
- setup.exe: desktop shortcut choice, update in place, refuses while the app is open, uninstall
  removes all data. Tested with a sandboxed build only; the real admin install in Program Files,
  its Windows uninstall entry and the wizard pages have not been tested yet.

## Written, only partly tested
- CLI: `scan --path`, `downloads`, `protect`, `quarantine list/restore` were run for real.
  `scan --quick/--full`, `analyze`, `archive`, password-protected ZIP, `quarantine add/delete`,
  `history` and `status` compile but have not had an end-to-end test.

## Not implemented
- Graphical interface (all 17 pages); shortcuts open a text menu for now
- Automatic update checks: the user has to choose Check for updates
- Windows service. Download blocking works only while `borealis protect` runs
- RAR, 7Z, XZ, CAB, ISO contents (RAR, 7Z, XZ, CAB are reported as not inspected; ISO is not recognised)
- Disassembly, decompilation, ELF, Mach-O, MSI, .NET internals
- Ransomware, process, registry, memory and network monitoring
- Threat intelligence feeds and threat database updates
- Isolated worker processes: parsing currently runs inside the scanner process
- Scan cache, schedules, pause/resume, USB and Explorer menu
- Fuzzing campaign, detection-rate and comparative testing, dependency audit

## Known limits
- User-mode only: a download is checked just after it is written, not before.
- The hash list contains only the EICAR test file and there are 7 built-in rules, so real
  malware coverage is very small. Keep Microsoft Defender on.
- Windows files signed through catalogs show as "no embedded signature".
- Kernel protection needs a driver signed through Microsoft. Installer signing needs a paid certificate.

## Measured
- `C:\Windows\System32\drivers`: 722 files, 235 MB, 0.31 s, 0 flagged, 1 unreadable
  (32 logical processors; the disk cache state was not controlled).
- `borealis protect` used 17 MB of RAM during the live test.
