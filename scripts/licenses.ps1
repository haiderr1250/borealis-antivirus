# Writes dist\THIRD-PARTY-NOTICES.txt from the exact libraries used in the build.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$target = 'x86_64-pc-windows-msvc'
Push-Location $root
try {
    $used = cargo tree -p borealis-ui -p borealis-cli -e normal --target $target --prefix none -f '{p}' |
        ForEach-Object { ($_ -split ' ')[0, 1] -join ' ' } | Where-Object { $_ -notmatch '^borealis-' -and $_.Trim() } | Sort-Object -Unique
    if ($LASTEXITCODE -ne 0) { throw 'cargo tree failed' }
    # Not ConvertFrom-Json: Windows PowerShell can reject metadata this large.
    Add-Type -AssemblyName System.Web.Extensions
    $json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $json.MaxJsonLength = [int]::MaxValue; $json.RecursionLimit = 1000
    $meta = $json.DeserializeObject((cargo metadata --format-version 1 --locked --filter-platform $target | Out-String))
    $byName = @{}
    foreach ($p in $meta['packages']) { $byName["$($p['name']) v$($p['version'])"] = $p }

    $texts = [ordered]@{}   # licence text -> libraries, so equal texts appear once
    $list = New-Object Text.StringBuilder
    $missing = @()
    foreach ($id in $used) {
        $p = $byName[$id]
        if (-not $p) { throw "No package details for $id" }
        $license = $p['license']
        if (-not $license -and -not $p['license_file']) { throw "$id has no licence" }
        if ($license -match 'GPL' -and $license -notmatch ' OR ') { throw "$id uses $license, which needs a review" }
        [void]$list.AppendLine("$id  [$license]")
        [void]$list.AppendLine("    Source: https://crates.io/crates/$($p['name'])/$($p['version'])")
        if ($p['authors'].Count) { [void]$list.AppendLine("    Authors: $($p['authors'] -join ', ')") }
        $files = @(Get-ChildItem (Split-Path $p['manifest_path']) -File | Where-Object { $_.Name -match '^(LICEN[SC]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE)' })
        if (-not $files) { $missing += "$id [$license]" }
        foreach ($f in $files) {
            $t = [IO.File]::ReadAllText($f.FullName).Replace("`r`n", "`n").Trim()
            if (-not $texts.Contains($t)) { $texts[$t] = New-Object Collections.Generic.List[string] }
            if (-not $texts[$t].Contains($id)) { $texts[$t].Add($id) }
        }
    }
    $doc = "$(rustc --print sysroot)\share\doc"
    $out = New-Object Text.StringBuilder
    [void]$out.AppendLine("Borealis Anti Virus uses the open-source software below. Thank you to its authors.`n")
    [void]$out.AppendLine("The complete source code of every library, including those under MPL-2.0, is available")
    [void]$out.AppendLine("unmodified at the Source address next to its name.`n")
    [void]$out.AppendLine($list.ToString())
    if ($missing) {
        [void]$out.AppendLine("These packages contain no separate licence file; the licence they declare applies:")
        $missing | ForEach-Object { [void]$out.AppendLine("    $_") }
    }
    foreach ($t in $texts.Keys) {
        [void]$out.AppendLine("`n" + ('=' * 78) + "`n" + ($texts[$t] -join ', ') + "`n" + ('-' * 78) + "`n$t")
    }
    # The malware rules inside the program.
    [void]$out.AppendLine("`n" + ('=' * 78) + "`nReversingLabs YARA rules (https://github.com/reversinglabs/reversinglabs-yara-rules)`n" + ('-' * 78) + "`n" + [IO.File]::ReadAllText("$root\rules\reversinglabs-LICENSE.txt").Trim())
    # The Rust standard library is also part of the program.
    $std = "$doc\rust\COPYRIGHT-library.html"
    if (-not (Test-Path $std)) { throw 'The Rust standard library notices are missing' }
    $html = [IO.File]::ReadAllText($std) -replace '(?is)<(style|script).*?</\1>', '' -replace '<[^>]+>', ''
    $html = [Net.WebUtility]::HtmlDecode($html) -replace '(\r?\n\s*){3,}', "`n`n"
    [void]$out.AppendLine("`n" + ('=' * 78) + "`nRust standard library`n" + ('-' * 78) + "`n" + $html.Trim())
    # Standard texts for libraries that only name their licence.
    foreach ($f in Get-ChildItem "$doc\rust\licenses" -File) {
        if ($f.Name -match '^(MIT|Apache-2\.0|BSD-3-Clause|BSD-2-Clause|Zlib|CC0-1\.0|MPL-2\.0|Unicode-3\.0|BSL-1\.0|LLVM-exception)\.txt$') {
            [void]$out.AppendLine("`n" + ('=' * 78) + "`nStandard text: $($f.BaseName)`n" + ('-' * 78) + "`n" + [IO.File]::ReadAllText($f.FullName).Trim())
        }
    }
    New-Item -ItemType Directory -Force dist | Out-Null
    [IO.File]::WriteAllText("$root\dist\THIRD-PARTY-NOTICES.txt", $out.ToString().Replace("`r`n", "`n").Replace("`n", "`r`n"))
    Write-Host "Notices: $($used.Count) libraries, $($texts.Count) licence texts, $($missing.Count) without their own file"
    $missing | ForEach-Object { Write-Host "  no file: $_" }
    $global:LASTEXITCODE = 0
} finally { Pop-Location }
