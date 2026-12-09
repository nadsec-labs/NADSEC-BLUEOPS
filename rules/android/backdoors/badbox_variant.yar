import "hash"

rule android_BADBOX_variant_md5 : android ioc {
    meta:
        description = "Published BADBOX_variant file fingerprints; exact samples only"
        reference = "https://securelist.com/keenadu-android-backdoor/118913/"
        date = "2026-12-09"
        classification = "malware"
        confidence = "medium"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.md5(0, filesize) == "3d185f30b00270e7e30fc4e29a68237f"
        )
}
