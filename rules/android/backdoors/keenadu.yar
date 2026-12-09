import "hash"

rule android_Keenadu_md5 : android ioc {
    meta:
        description = "Published Keenadu file fingerprints; exact samples only"
        reference = "https://securelist.com/keenadu-android-backdoor/118913/"
        date = "2026-12-09"
        classification = "malware"
        confidence = "medium"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.md5(0, filesize) == "bccd56a6b6c9496ff1acd40628edd25e" or
            hash.md5(0, filesize) == "c4c0e65a5c56038034555ec4a09d3a37" or
            hash.md5(0, filesize) == "cb9f86c02f756fb9afdb2fe1ad0184ee" or
            hash.md5(0, filesize) == "f59ad0c8e47228b603efc0ff790d4a0c" or
            hash.md5(0, filesize) == "f9b740dd08df6c66009b27c618f1e086" or
            hash.md5(0, filesize) == "02c4c7209b82bbed19b962fb61ad2de3" or
            hash.md5(0, filesize) == "185220652fbbc266d4fdf3e668c26e59" or
            hash.md5(0, filesize) == "36db58957342024f9bc1cdecf2f163d6" or
            hash.md5(0, filesize) == "4964743c742bb899527017b8d06d4eaa" or
            hash.md5(0, filesize) == "58f282540ab1bd5ccfb632ef0d273654" or
            hash.md5(0, filesize) == "59aee75ece46962c4eb09de78edaa3fa" or
            hash.md5(0, filesize) == "8d493346cb84fbbfdb5187ae046ab8d3" or
            hash.md5(0, filesize) == "9d16a10031cddd222d26fcb5aa88a009" or
            hash.md5(0, filesize) == "a191b683a9307276f0fc68a2a9253da1" or
            hash.md5(0, filesize) == "65f290dd99f9113592fba90ea10cb9b3" or
            hash.md5(0, filesize) == "68990fbc668b3d2cfbefed874bb24711" or
            hash.md5(0, filesize) == "6d93fb8897bf94b62a56aca31961756a" or
            hash.md5(0, filesize) == "d840a70f2610b78493c41b1a344b6893" or
            hash.md5(0, filesize) == "382764921919868d810a5cf0391ea193" or
            hash.md5(0, filesize) == "d07eb2db2621c425bda0f046b736e372" or
            hash.md5(0, filesize) == "f53c6ee141df2083e0200a514ba19e32"
        )
}

rule Android_Keenadu_loader_markers : android hunt {
    meta:
        description = "Candidate Keenadu loader in extracted DEX"
        reference = "https://securelist.com/keenadu-android-backdoor/118913/"
        date = "2026-12-09"
        confidence = "medium"
        status = "experimental"
        attack = "T1407"
    strings:
        $a = "com.hs.client.TEUtils" ascii
        $b = "com.hs.helper.NativeMain" ascii
        $c = "libhshelper.so" ascii
        $d = "startMars" ascii
    condition:
        uint32(0) == 0x0a786564 and filesize < 50MB and 2 of them
}
