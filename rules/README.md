# YARA detection catalog

17 experimental rules in 14 thematic rule files. Choose a threat category first, then the family or behavior. Rule identifiers, conditions and original source references are unchanged from the initial collection.

| Theme | Rule file | Detection | Method | SOC triage |
|---|---|---|---|---|
| windows / backdoors | [lindnor.yar](windows/backdoors/lindnor.yar) | Known Lindnor backdoor files (1) | SHA-256 | Compare file hash, provenance and execution history. |
| windows / ransomware | [anubis.yar](windows/ransomware/anubis.yar) | Known Anubis ransomware file (1) | SHA-256 | Correlate with process execution and encryption activity. |
| windows / infostealers | [lunex.yar](windows/infostealers/lunex.yar) | Known Lunex infostealer files (1) | SHA-256 | Check process lineage and possible credential exposure. |
| windows / defense_evasion / edr_killers | [anubis_tools.yar](windows/defense_evasion/edr_killers/anubis_tools.yar) | EDR-related tools reported in Anubis activity (1) | SHA-256 | Confirm tool identity, signer and evidence of security impairment. |
| windows / defense_evasion / antivirus_tampering | [defender_settings.yar](windows/defense_evasion/antivirus_tampering/defender_settings.yar) | Suspicious Defender settings in scripts (1) | Heuristic | Review approved administrative scripts; a match is not execution evidence. |
| windows / defense_evasion / byovd | [anubis_drivers.yar](windows/defense_evasion/byovd/anubis_drivers.yar) | Drivers reported in Anubis activity (1) | SHA-256; dual-use | Verify signer, driver load and associated process. |
| windows / defense_evasion / byovd | [lunex_driver.yar](windows/defense_evasion/byovd/lunex_driver.yar) | Driver reported with Lunex (1) | SHA-256; dual-use | Check driver inventory and load events; do not infer compromise from presence. |
| windows / defense_evasion / byovd | [driver_control_heuristic.yar](windows/defense_evasion/byovd/driver_control_heuristic.yar) | Candidate driver-control utility (1) | Heuristic; dual-use | Review legitimate drivers, services and administrative software. |
| android / spyware | [tzrat.yar](android/spyware/tzrat.yar) | TZRat spyware (2) | SHA-1 + DEX heuristic | Scan APK and extracted DEX; correlate with authorized accessibility and debugging observations. |
| android / backdoors | [keenadu.yar](android/backdoors/keenadu.yar) | Keenadu backdoor and loader (2) | MD5 + DEX heuristic | Compare system applications and libraries against known-good firmware. |
| android / backdoors | [greedyrat.yar](android/backdoors/greedyrat.yar) | GreedyRat backdoor (2) | MD5 / SHA-256 | Check known files and correlate separately with reported network indicators. |
| android / backdoors | [badbox_variant.yar](android/backdoors/badbox_variant.yar) | Reported BADBOX variant (1) | MD5 | Confirm identity and system-file provenance; not a broad family signature. |
| android / botnets | [badbox3.yar](android/botnets/badbox3.yar) | BADBOX 3.0 infrastructure markers (1) | DEX / ELF heuristic | Review embedded domains and independent network evidence; infrastructure may change. |
| android / backdoors | [vo1d.yar](android/backdoors/vo1d.yar) | Vo1d startup persistence markers (1) | Text heuristic | Compare startup files and known-good OEM firmware; verify file access coverage. |

## Rule identifiers

- [`windows/backdoors/lindnor.yar`](windows/backdoors/lindnor.yar): `windows_Lindnor_sha256`
- [`windows/ransomware/anubis.yar`](windows/ransomware/anubis.yar): `windows_Anubis_sha256`
- [`windows/infostealers/lunex.yar`](windows/infostealers/lunex.yar): `windows_Lunex_sha256`
- [`windows/defense_evasion/edr_killers/anubis_tools.yar`](windows/defense_evasion/edr_killers/anubis_tools.yar): `windows_Anubis_EDR_tools_sha256`
- [`windows/defense_evasion/antivirus_tampering/defender_settings.yar`](windows/defense_evasion/antivirus_tampering/defender_settings.yar): `Windows_Defender_tamper_script_review`
- [`windows/defense_evasion/byovd/anubis_drivers.yar`](windows/defense_evasion/byovd/anubis_drivers.yar): `windows_Anubis_vulnerable_drivers_sha256`
- [`windows/defense_evasion/byovd/lunex_driver.yar`](windows/defense_evasion/byovd/lunex_driver.yar): `windows_Lunex_BYOVD_driver_sha256`
- [`windows/defense_evasion/byovd/driver_control_heuristic.yar`](windows/defense_evasion/byovd/driver_control_heuristic.yar): `Windows_Suspicious_driver_control_PE`
- [`android/spyware/tzrat.yar`](android/spyware/tzrat.yar): `android_TZRat_sha1`, `Android_TZRat_DEX_markers`
- [`android/backdoors/keenadu.yar`](android/backdoors/keenadu.yar): `android_Keenadu_md5`, `Android_Keenadu_loader_markers`
- [`android/backdoors/greedyrat.yar`](android/backdoors/greedyrat.yar): `android_GreedyRat_md5`, `android_GreedyRat_sha256`
- [`android/backdoors/badbox_variant.yar`](android/backdoors/badbox_variant.yar): `android_BADBOX_variant_md5`
- [`android/botnets/badbox3.yar`](android/botnets/badbox3.yar): `Android_BADBOX3_infrastructure_in_binary`
- [`android/backdoors/vo1d.yar`](android/backdoors/vo1d.yar): `Android_Vo1d_startup_script_markers`

## Interpretation

- Exact hashes identify specific published artifacts, not every variant of a malware family. MD5 and SHA-1 are legacy indicators; corroborate with SHA-256 where possible.
- String rules are hunting candidates, not validated detections. APK contents may need extraction; the local scanner inspects selected archive members.
- Dual-use driver and administrative utility matches require context. Presence does not establish exploitation, EDR tampering or compromise.
- These files are not version-based vulnerability checks or native MTD policies. The MTD CSV correlator uses the separate public IOC database.
- No production validation is claimed. Compile and test with your target YARA engine before deployment.

## Scan a specific theme

```sh
yara rules/windows/defense_evasion/antivirus_tampering/defender_settings.yar authorized-script.ps1
yara rules/android/backdoors/keenadu.yar authorized-extracted.dex
```

The Python triage tool recursively discovers all `.yar` files below this directory. The supplied regression tests use the same recursive discovery.
