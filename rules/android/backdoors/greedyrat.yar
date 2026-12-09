import "hash"

rule android_GreedyRat_md5 : android ioc {
    meta:
        description = "Published GreedyRat file fingerprints; exact samples only"
        reference = "https://blog.xlab.qianxin.com/greedyrat-turns-android-tv-boxes-into-a-money-printing-cloud-phone-farm-proxyjacking-empire/"
        date = "2026-12-09"
        classification = "malware"
        confidence = "medium"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.md5(0, filesize) == "1db2b8ba7460b55ebea8920d2814b7bf"
        )
}

rule android_GreedyRat_sha256 : android ioc {
    meta:
        description = "Published GreedyRat file fingerprints; exact samples only"
        reference = "https://blog.xlab.qianxin.com/greedyrat-turns-android-tv-boxes-into-a-money-printing-cloud-phone-farm-proxyjacking-empire/"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "9a33dac2952da554cbc5231152fe2408aff3b9176bfd1fad92414764602cc4db"
        )
}
