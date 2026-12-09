rule Windows_Suspicious_driver_control_PE : windows hunt {
    meta:
        description = "Kernel-driver control and process termination imports; dual-use triage"
        reference = "https://attack.mitre.org/techniques/T1562/001/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1562.001"
    strings:
        $a = "DeviceIoControl" ascii
        $b = "CreateServiceW" ascii
        $c = "StartServiceW" ascii
        $d = "TerminateProcess" ascii
        $e = "SeDebugPrivilege" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize < 50MB and all of ($a,$b,$c) and 1 of ($d,$e)
}
