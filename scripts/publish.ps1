# Builds, signs and publishes an update that installed apps can find:
#   powershell -ExecutionPolicy Bypass -File scripts\publish.ps1 -Version 0.3.0 -Notes "What changed"
param([Parameter(Mandatory)][string]$Version, [string]$Notes = "Borealis Anti Virus $Version")
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$repo = 'haiderr1250/borealis-antivirus-releases'
$key = "$env:USERPROFILE\.borealis-signing\update.key"
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')

function Step($name, [scriptblock]$run) {
    Write-Host "== $name"
    & $run
    if ($LASTEXITCODE -ne 0) { throw "$name failed" }
}

if (-not (Test-Path $key)) { throw "The signing key is missing: $key. Restore your backup." }
Push-Location $root
try {
    Step 'GitHub sign-in' { gh api user --silent }
    $tags = @(gh release list --repo $repo --limit 100 --json tagName --jq '.[].tagName')
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the existing releases' }
    if ($tags -contains "v$Version") { throw "Version $Version is already published. Use a higher one." }

    & "$PSScriptRoot\release.ps1" -Version $Version

    # Installed apps only accept updates signed with the key they were built with.
    $public = (cargo run --quiet -p borealis-updater --example sign -- pubkey $key | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $public -ne [IO.File]::ReadAllText("$root\crates\borealis-updater\update.pub").Trim()) {
        throw 'The signing key does not match the key inside the app'
    }
    Step 'Sign' { cargo run --quiet -p borealis-updater --example sign -- release $key $Version dist\setup.exe dist\update.json }

    Step 'Save source' { git add -A }
    git diff --cached --quiet
    if ($LASTEXITCODE -ne 0) { Step 'Commit' { git commit --quiet -m "Release $Version" } }
    $visibility = gh repo view haiderr1250/borealis-antivirus --json visibility --jq .visibility
    if ($visibility -ne 'PUBLIC') { throw 'The source repository should be public, but it is not. Nothing was uploaded.' }
    Step 'Upload source' { git push --quiet origin HEAD }

    # A draft first, so apps never see a half-uploaded release.
    $notesFile = "$root\dist\notes.txt"
    [IO.File]::WriteAllText($notesFile, $Notes)
    Step 'Upload release' { gh release create "v$Version" dist\setup.exe dist\update.json dist\THIRD-PARTY-NOTICES.txt --repo $repo --draft --title "Borealis Anti Virus $Version" --notes-file $notesFile }
    Step 'Publish' { gh release edit "v$Version" --repo $repo --draft=false --latest }
    Write-Host "Published: https://github.com/$repo/releases/tag/v$Version"
} finally { Pop-Location }
