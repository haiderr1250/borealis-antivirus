# Borealis Anti Virus

A free, open-source virus scanner and file analysis program for Windows 10 and 11, written in Rust.
The window is drawn with Dear ImGui and DirectX 11: no browser, no console.

**This is an early version. It does not replace Microsoft Defender, so keep Defender on.**
`documentation/CHECKLIST.md` lists what works, what was tested and what is missing.

## What it does
- Smart, full and custom scans with pause, resume, cancel and schedules
- Checks new downloads while the app is open or in the tray
- Encrypted quarantine with restore
- File analysis: sections, imports, strings, hex, disassembly and approximate pseudocode
- Looks inside ZIP, TAR, GZIP and BZIP2 archives
- Shows running programs' network connections and warns about ransomware-like file changes
- Dark and light theme

Files are never uploaded. The app only goes online to check GitHub for updates, when you ask it to.

## Install
Run `setup.exe` from the [releases page](https://github.com/haiderr1250/borealis-antivirus-releases/releases).
It has no paid code-signing certificate, so Windows SmartScreen may show a warning.

## Build it yourself
Needs Rust, the Visual Studio C++ build tools and, for the installer, Inno Setup 6.

    cargo test --workspace
    cargo build --release

The app is `target\release\Borealis.exe`, the command line version is `target\release\borealis-cli.exe`.

To make `dist\setup.exe`:

    powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 0.3.0

Running a newer setup updates the installed app and keeps settings and quarantine.
Never change `AppId` in `installer\borealis.iss`.

## Test the window
This opens the real app with its own test data, clicks through it and writes pictures and a report
to `target\selftest`:

    cargo build --release -p borealis-ui --features selftest
    powershell -ExecutionPolicy Bypass -File scripts\selftest.ps1

## Command line
    borealis-cli scan --path "C:\some\folder"
    borealis-cli analyze file.exe
    borealis-cli archive file.zip
    borealis-cli downloads show
    borealis-cli downloads action warn        (or: quarantine)
    borealis-cli protect                      (Ctrl+C stops it)
    borealis-cli quarantine list
    borealis-cli quarantine restore <id> --trust

A scan only reports. Add `--quarantine` to move confirmed matches.
Settings, history and quarantine are in `%LOCALAPPDATA%\Borealis Anti Virus`.

## Publish an update (maintainer)
    powershell -ExecutionPolicy Bypass -File scripts\publish.ps1 -Version 0.4.0 -Notes "What changed"

This builds, signs, uploads the source and publishes the release. The signing key is
`%USERPROFILE%\.borealis-signing\update.key`. Back it up offline and never share it: without it,
installed apps cannot accept new updates. If you fork the project, use your own key and repository.

## Uninstall
Uninstalling deletes the app and the `Borealis Anti Virus` data folder of every user on the PC,
including quarantined files. Restore anything you want to keep first.

## Licence
MIT, see `LICENSE`. Libraries used have their own licences, listed in `THIRD-PARTY-NOTICES.txt`
in every release.
