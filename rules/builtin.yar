// Borealis built-in rules. Original work, written for this project.
// meta.weight (0-100) feeds the risk score. meta.confirmed = true means an exact, known item.

rule EICAR_Test_File {
    meta:
        description = "The harmless industry-standard antivirus test file"
        confirmed = true
    strings:
        $a = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$"
    condition:
        filesize < 200 and $a
}

rule Script_Download_And_Run {
    meta:
        description = "Script downloads content and runs it straight from memory"
        weight = 55
    strings:
        $get1 = "DownloadString" ascii wide nocase
        $get2 = "DownloadData" ascii wide nocase
        $get3 = "Invoke-WebRequest" ascii wide nocase
        $get4 = "Invoke-RestMethod" ascii wide nocase
        $run1 = /\biex\b/ ascii wide nocase
        $run2 = "Invoke-Expression" ascii wide nocase
        $run3 = "Reflection.Assembly" ascii wide nocase
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D and any of ($get*) and any of ($run*)
}

rule Script_Hidden_Encoded_PowerShell {
    meta:
        description = "Starts PowerShell with an encoded command, which hides what it does"
        weight = 50
    strings:
        $ps = "powershell" ascii wide nocase
        $enc = /\s-e(nc|ncodedcommand)?\s+["']?[A-Za-z0-9+\/=]{60,}/ ascii wide nocase
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and $ps and $enc
}

rule Script_Weakens_Defender {
    meta:
        description = "Script tries to switch off or exclude files from Microsoft Defender"
        weight = 60
    strings:
        $a = /Set-MpPreference[^\n]{0,200}-Disable\w+\s+(\$true|1)/ ascii wide nocase
        $b = /Add-MpPreference[^\n]{0,200}-Exclusion(Path|Process|Extension)/ ascii wide nocase
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and any of them
}

rule Ransomware_Recovery_Removal {
    meta:
        description = "Contains commands that delete Windows backups, typical of ransomware"
        weight = 60
    strings:
        $a = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $b = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase
        $c = /bcdedit(\.exe)?\s+\/set\s+\S+\s+recoveryenabled\s+no/ ascii wide nocase
        $d = /wbadmin(\.exe)?\s+delete\s+catalog/ ascii wide nocase
    condition:
        filesize < 50MB and any of them
}

rule Stealer_Browser_And_Token_Theft {
    meta:
        description = "Refers to several browser password stores and chat or wallet data together"
        weight = 55
    strings:
        $b1 = "\\Google\\Chrome\\User Data" ascii wide nocase
        $b2 = "\\Microsoft\\Edge\\User Data" ascii wide nocase
        $b3 = "\\BraveSoftware\\Brave-Browser" ascii wide nocase
        $s1 = "Login Data" ascii wide
        $s2 = "encrypted_key" ascii wide
        $t1 = "\\discord\\Local Storage\\leveldb" ascii wide nocase
        $t2 = "\\Exodus\\exodus.wallet" ascii wide nocase
        $t3 = "launcher_accounts.json" ascii wide nocase
        $x1 = "discord.com/api/webhooks/" ascii wide nocase
        $x2 = "api.telegram.org/bot" ascii wide nocase
    condition:
        filesize < 100MB and 1 of ($b*) and 1 of ($s*) and 1 of ($t*) and 1 of ($x*)
}

rule Miner_Pool_Configuration {
    meta:
        description = "Contains cryptocurrency mining pool settings"
        weight = 45
    strings:
        $a = "stratum+tcp://" ascii wide nocase
        $b = "stratum+ssl://" ascii wide nocase
        $c = "--donate-level" ascii wide nocase
        $d = "randomx" ascii wide nocase
    condition:
        filesize < 100MB and 2 of them
}
