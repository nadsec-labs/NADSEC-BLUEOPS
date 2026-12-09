rule Android_Vo1d_startup_script_markers : android hunt {
    meta:
        description = "Co-occurring Vo1d paths in startup configuration; verify against OEM baseline"
        reference = "https://news.drweb.com/show/?i=14900"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1624"
    strings:
        $a = "/system/xbin/vo1d" ascii
        $b = "/system/xbin/wd" ascii
    condition:
        filesize < 1MB and all of them
}
