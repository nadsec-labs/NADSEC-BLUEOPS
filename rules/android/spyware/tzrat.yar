import "hash"

rule android_TZRat_sha1 : android ioc {
    meta:
        description = "Published TZRat file fingerprints; exact samples only"
        reference = "https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens/"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha1(0, filesize) == "782daa66b0b57cb4d475d0409c1cdb35735e3c03" or
            hash.sha1(0, filesize) == "043c2eda6f91dcdac7e1cd3ce38232e80b416194"
        )
}

rule Android_TZRat_DEX_markers : android hunt {
    meta:
        description = "TZRat-related markers in extracted DEX, not a whole APK"
        reference = "https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1417"
    strings:
        $a = "tz-admin" ascii
        $b = "tz_config" ascii
        $c = "tz_keylog.db" ascii
        $d = "tianzeadmin" ascii
    condition:
        uint32(0) == 0x0a786564 and filesize < 50MB and 3 of them
}
