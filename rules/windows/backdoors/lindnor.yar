import "hash"

rule windows_Lindnor_sha256 : windows ioc {
    meta:
        description = "Published Lindnor file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "fc200686175559f4544a5de826905f09a68476d889690a3be40ac32356790cb8" or
            hash.sha256(0, filesize) == "5d2dd9caf2ae4a5083dbec16e688040456cdbc31eaeecbab78188e322ed0415b" or
            hash.sha256(0, filesize) == "ad9575a9ef2dcc9d2fd2a24376c418549d4b3db5564c22b20081d33cf7629e43"
        )
}
