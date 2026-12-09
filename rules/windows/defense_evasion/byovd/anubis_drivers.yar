import "hash"

rule windows_Anubis_vulnerable_drivers_sha256 : windows ioc {
    meta:
        description = "Published Anubis_vulnerable_drivers file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "dual_use"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "5abe477517f51d81061d2e69a9adebdcda80d36667d0afabe103fda4802d33db" or
            hash.sha256(0, filesize) == "72d0b5615b996cbb01b1ca139e627079094f734da48a0435ffd8480a25d0a258" or
            hash.sha256(0, filesize) == "e727d0753d2cd0b2f6eeba4cea53aa10b3ff3ed2afeb78f545fcf6d840f85c3e" or
            hash.sha256(0, filesize) == "9058388d05d984ca691a23ee70fcdbd3266c5cdc68ebc5aed95c67f1c502bc75" or
            hash.sha256(0, filesize) == "2fdfdd13a0c548bb68c9d5aa8599a9265d4659da3e237fe7a42ac6ac06b9a06a"
        )
}
