import "hash"

rule windows_Lunex_BYOVD_driver_sha256 : windows ioc {
    meta:
        description = "Published Lunex_BYOVD_driver file fingerprints; exact samples only"
        reference = "https://www.ontinue.com/resource/lunex-unmasked-a-new-information-stealer-deployed-through-byovd"
        date = "2026-12-09"
        classification = "dual_use"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "6e8b49cf70bf854e8c59c7d27cefa89406caf8978461190dabb86dafcd8554e1"
        )
}
