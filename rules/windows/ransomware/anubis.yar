import "hash"

rule windows_Anubis_sha256 : windows ioc {
    meta:
        description = "Published Anubis file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "malware"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "e69b882218fa2a19fd351741874bfcd10a6ae91076e6a8483795e0e357f8d026"
        )
}
