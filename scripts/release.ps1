# Makes dist\setup.exe. Give a higher version to publish an update:
#   powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 0.3.0
param([string]$Version)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$tomls = "$root\crates\borealis-ui\Cargo.toml", "$root\crates\borealis-cli\Cargo.toml"
$old = $tomls | ForEach-Object { [IO.File]::ReadAllText($_) }
$line = [regex]'(?m)^version = "([^"]+)"'
$current = $line.Match($old[0]).Groups[1].Value

$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 is needed: https://jrsoftware.org/isinfo.php' }

if (-not $Version) { $Version = $current }
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw 'Use a version like 0.3.0' }
if ([version]$Version -lt [version]$current) { throw "The version must not be lower than $current" }

function Step($name, [scriptblock]$run) {
    Write-Host "== $name"
    & $run
    if ($LASTEXITCODE -ne 0) { throw "$name failed" }
}

Push-Location $root
try {
    0..1 | ForEach-Object { [IO.File]::WriteAllText($tomls[$_], $line.Replace($old[$_], "version = `"$Version`"", 1)) }
    Step 'Tests' { cargo test --workspace --quiet }
    # Keep this PC's folder names out of the public program.
    $env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=~"
    try { Step 'Build' { cargo build --release --quiet } } finally { $env:CARGO_ENCODED_RUSTFLAGS = $null }
    New-Item -ItemType Directory -Force dist | Out-Null
    foreach ($exe in 'Borealis.exe', 'borealis-cli.exe') {
        $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes("$root\target\release\$exe"))
        if ($text.IndexOf($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw "$exe still contains private folder names" }
        # Removed first, so the name gets the right upper and lower case.
        if (Test-Path "dist\$exe") { Remove-Item "dist\$exe" -Force }
        [IO.File]::Copy("$root\target\release\$exe", "$root\dist\$exe")
    }
    if (-not (Test-Path assets\borealis.ico)) { & "$PSScriptRoot\make-icon.ps1" }
    Step 'Licence notices' { & "$PSScriptRoot\licenses.ps1" }
    Step 'Installer' { & $iscc /Qp "/DAppVer=$Version" installer\borealis.iss }
    Write-Host "Done: $root\dist\setup.exe (version $Version)"
} catch {
    0..1 | ForEach-Object { [IO.File]::WriteAllText($tomls[$_], $old[$_]) }
    throw
} finally { Pop-Location }
