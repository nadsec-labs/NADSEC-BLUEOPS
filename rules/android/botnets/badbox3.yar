rule Android_BADBOX3_infrastructure_in_binary : android hunt {
    meta:
        description = "Multiple reported BADBOX3 infrastructure markers in DEX or ELF"
        reference = "https://www.humansecurity.com/learn/blog/satori-threat-intelligence-disruption-badbox-3-0-hides-the-largest-ad-fraud-operation-ever-disclosed-inside-infected-tv-boxes/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1437"
    strings:
        $a = "api.drgdj.top" ascii
        $b = "file.drgdj.top" ascii
        $c = "api.pixelpioneerss.com" ascii
        $d = "bur.thedynamicleap.com" ascii
    condition:
        (uint32(0) == 0x0a786564 or uint32(0) == 0x464c457f) and filesize < 50MB and 2 of them
}
