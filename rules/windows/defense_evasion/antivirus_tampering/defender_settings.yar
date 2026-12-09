rule Windows_Defender_tamper_script_review : windows hunt {
    meta:
        description = "Possible Defender configuration tampering; administrative scripts may match"
        reference = "https://attack.mitre.org/techniques/T1562/001/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1562.001"
    strings:
        $cmd = "Set-MpPreference" ascii wide nocase
        $a = "DisableRealtimeMonitoring" ascii wide nocase
        $b = "DisableBehaviorMonitoring" ascii wide nocase
        $c = "DisableIOAVProtection" ascii wide nocase
        $d = "ExclusionPath" ascii wide nocase
    condition:
        filesize < 2MB and $cmd and 2 of ($a,$b,$c,$d)
}
