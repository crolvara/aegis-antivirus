// Aegis Antivirus - default detection rules.
// Note: the EICAR rule matches on two partial fragments (never the full canonical
// string) so this rules file itself does not trip other AV engines.

rule EICAR_Test_File
{
    meta:
        description = "EICAR standard antivirus test file"
        severity = "test"
    strings:
        $head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}"
        $name = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $head and $name and filesize < 1KB
}

rule Aegis_Test_File
{
    meta:
        description = "Aegis's own harmless detection-test marker"
        severity = "test"
    strings:
        $marker = "AEGIS-AV-DETECTION-TEST-FILE-DO-NOT-PANIC"
    condition:
        $marker and filesize < 4KB
}

rule Suspicious_PowerShell_Downloader
{
    meta:
        description = "Script downloads and executes a payload via PowerShell"
        severity = "high"
    strings:
        $a1 = "DownloadString" nocase
        $a2 = "DownloadFile" nocase
        $a3 = "Invoke-WebRequest" nocase
        $b1 = "IEX" nocase
        $b2 = "Invoke-Expression" nocase
        $b3 = "Start-Process" nocase
        $c1 = "-EncodedCommand" nocase
        $c2 = "-enc " nocase
        $c3 = "FromBase64String" nocase
        $d1 = "-WindowStyle Hidden" nocase
        $d2 = "-ExecutionPolicy Bypass" nocase
    condition:
        filesize < 5MB and
        ((1 of ($a*) and 1 of ($b*)) or (1 of ($c*) and 1 of ($d*)))
}

rule Suspicious_Script_Dropper_VBS_JS
{
    meta:
        description = "Script creates and runs an executable payload"
        severity = "high"
    strings:
        $w1 = "WScript.Shell" nocase
        $w2 = "Shell.Application" nocase
        $x1 = "ADODB.Stream" nocase
        $x2 = "MSXML2.XMLHTTP" nocase
        $x3 = "WinHttp.WinHttpRequest" nocase
        $r1 = ".Run" nocase
        $r2 = "ShellExecute" nocase
    condition:
        filesize < 5MB and 1 of ($w*) and 1 of ($x*) and 1 of ($r*)
}

rule Ransom_Note_Common_Phrases
{
    meta:
        description = "Text matching common ransom-note wording"
        severity = "high"
    strings:
        $p1 = "your files have been encrypted" nocase
        $p2 = "all your files are encrypted" nocase
        $p3 = "to decrypt your files" nocase
        $p4 = "pay the ransom" nocase
        $p5 = "bitcoin wallet" nocase
        $p6 = "decryption key" nocase
    condition:
        filesize < 1MB and 2 of them
}

rule Office_Macro_AutoExec_Shell
{
    meta:
        description = "Office document macro with auto-execution and shell access"
        severity = "medium"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $sh1 = "Shell(" nocase
        $sh2 = "WScript.Shell" nocase
        $sh3 = "CreateObject" nocase
    condition:
        filesize < 20MB and 1 of ($auto*) and 1 of ($sh*)
}
