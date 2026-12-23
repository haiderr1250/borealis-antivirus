# Developer check: opens the real window, clicks through it and saves pictures and a report in target\selftest.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$out = "$root\target\selftest"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory "$out\data" -Force | Out-Null

# A harmless file, listed as "known bad" only inside this test's own data folder.
$sha = [Security.Cryptography.SHA256]::Create()
$hash = -join ($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes('harmless Borealis self-test file')) | ForEach-Object { $_.ToString('x2') })
[IO.File]::WriteAllText("$out\data\hashes.txt", "$hash Borealis.SelfTest`n")
New-Item -ItemType Directory "$out\zip" | Out-Null
'hello' | Set-Content "$out\zip\readme.txt"
Copy-Item "$env:WINDIR\System32\where.exe" "$out\zip\where.exe"
Compress-Archive "$out\zip\*" "$out\sample.zip"

$env:BOREALIS_DATA = "$out\data"
try {
    $p = Start-Process "$root\target\release\Borealis.exe" -ArgumentList '--selftest', "`"$out`"" -PassThru
    if (-not $p.WaitForExit(420000)) { $p.Kill(); Write-Host 'The test did not finish in time' }
} finally { $env:BOREALIS_DATA = $null }
if (Test-Path "$out\report.txt") { Get-Content "$out\report.txt" }
if (Test-Path "$out\crash.txt") { Write-Host 'CRASH:'; Get-Content "$out\crash.txt" }
