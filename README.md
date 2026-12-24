# Borealis Anti Virus

A free, open-source virus scanner and file analysis program for Windows 10 and 11, written in Rust.
The window is drawn with Dear ImGui and DirectX 11: no browser, no console.

**This is an early version. It does not replace Microsoft Defender, so keep Defender on.**
`documentation/CHECKLIST.md` lists what works, what was tested and what is missing.

## What it does
- Smart Scan of the usual hiding places, plus dropped files and folders, with pause, resume, cancel and schedules
- Runs in the tray and checks new files in Downloads and on the Desktop. It asks before moving a file (automatic quarantine is optional) and an
  alert asks what to do: always allow it, delete it or keep it blocked
- **DONT DELETE!** list: files and folders Borealis never moves or deletes
- Encrypted quarantine with restore
- Scanner: open an archive or a program to see every file inside, which ones are threats and why,
  what a program is able to do, and its decompiled code (native programs, .NET and Java). Files inside an archive open with a click
- Code browser: one entry per class (.NET, Java, also Java inside an `.exe`) or per function (native programs), with search and saving
- Reads ZIP, RAR, 7Z, CAB, TAR, GZIP, BZIP2 and XZ, archives inside archives, and password-protected
  ZIP, RAR and 7Z when you enter the password
- Warns about ransomware-like file changes
- Dark and light theme

"No threats found" is not proof that a file is safe. The decompiled code is approximate and is not the
original source. Files with hidden (obfuscated) code stay hard to read.

Malware is recognised with 309 open rules from [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules)
(MIT licence) and a few of our own. That covers only a small part of all malware.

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
Uninstalling deletes the app, its settings and its history for every user on the PC.
Quarantined files stay in the data folder. Install Borealis again with the same Windows account to restore them.

## Licence
MIT, see `LICENSE`. Libraries used have their own licences, listed in `THIRD-PARTY-NOTICES.txt`
in every release.
