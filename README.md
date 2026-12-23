# Borealis Anti Virus

Early development build. It does **not** replace Microsoft Defender; keep Defender on.
See `documentation/CHECKLIST.md` for what works and what does not.

## Build
    cargo test --workspace
    cargo build --release

## Download blocking
    dist\borealis.exe downloads show
    dist\borealis.exe downloads score 60
    dist\borealis.exe downloads ext add scr
    dist\borealis.exe downloads domain add bad.example
    dist\borealis.exe downloads action warn        (or: quarantine)
    dist\borealis.exe protect                      (Ctrl+C stops it)

## Scanning
    dist\borealis.exe scan --path "C:\some\folder"
    dist\borealis.exe analyze file.exe
    dist\borealis.exe archive file.zip

A scan only reports. Add `--quarantine` to move confirmed matches.

## Undo a block
    dist\borealis.exe quarantine list
    dist\borealis.exe quarantine restore <id> --trust

Settings, history and quarantine are in `%LOCALAPPDATA%\Borealis Anti Virus`.
Files are never uploaded. The app only goes online when the user checks for updates (GitHub).

## Make or update setup.exe
    powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 0.2.0

This tests, builds and writes `dist\setup.exe`. Running a newer setup updates the installed app and
keeps settings and quarantine. Never change `AppId` in `installer\borealis.iss`.

## Publish an update
    powershell -ExecutionPolicy Bypass -File scripts\publish.ps1 -Version 0.3.0 -Notes "What changed"

This builds, signs, saves the source to the private repository and publishes the release. Users then
choose Check for updates, or run `borealis update`.

The signing key is `%USERPROFILE%\.borealis-signing\update.key`. Back it up offline and never share it.
Without it, installed apps cannot accept new updates.

## Uninstall
Uninstalling deletes the app and the `Borealis Anti Virus` data folder of every user on the PC,
including quarantined files. Restore anything you want to keep first.
