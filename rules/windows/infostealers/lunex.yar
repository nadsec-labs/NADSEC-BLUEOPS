import "hash"

rule windows_Lunex_sha256 : windows ioc {
    meta:
        description = "Published Lunex file fingerprints; exact samples only"
        reference = "https://www.ontinue.com/resource/lunex-unmasked-a-new-information-stealer-deployed-through-byovd"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "38e90affe37342ee36917cdc535fe9bf04589afa8430eb8d1ba1016adcfc1878" or
            hash.sha256(0, filesize) == "bf14cd6c3328ebd08e940478b5d1da04e9e5aa576d045d41950bf4f1e2456dd8" or
            hash.sha256(0, filesize) == "06f434695f93d7fd11eeff71358ff69fed79d310a66d993bbcc4ff979c117c90"
        )
}
