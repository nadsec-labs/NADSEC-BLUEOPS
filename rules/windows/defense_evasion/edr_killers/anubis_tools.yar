import "hash"

rule windows_Anubis_EDR_tools_sha256 : windows ioc {
    meta:
        description = "Published Anubis_EDR_tools file fingerprints; exact samples only"
        reference = "https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware"
        date = "2026-12-09"
        classification = "campaign_tool"
        confidence = "high"
        status = "experimental"
    condition:
        filesize > 0 and filesize <= 100MB and (
            hash.sha256(0, filesize) == "6543ee9f89d80b2bcf08e98fb8e9e73a4b144a93c7b2a3f28e35de8f7e7a8a80" or
            hash.sha256(0, filesize) == "83eff3e51b69968a4ddd503b0b1dccfa8829d638f2dc00cc69640a29aea814f1" or
            hash.sha256(0, filesize) == "f8d4142a94269b4258f370ef2292d22a49cd6dee8266a7122f4531e9cc5d9a2f" or
            hash.sha256(0, filesize) == "aa779d811e00a30dfb56b994bdd63424cbf97617af737a218b6aff9f7c3a50f5" or
            hash.sha256(0, filesize) == "854c3e76beb200243ccf6af260e9a2089c2fc545f8f1b34d34c6fe86f2d056c3"
        )
}
