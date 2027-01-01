<div align="center">

<img src="assets/logo.svg" alt="NadSec BlueOps" width="132">

# NADSEC BLUEOPS

**Defensive Security Engineering**

Detect · Investigate · Respond

![License](https://img.shields.io/badge/license-Apache--2.0-38bdf8?style=flat-square)
![Status](https://img.shields.io/badge/status-experimental-64748b?style=flat-square)
![YARA](https://img.shields.io/badge/YARA-17_rules-172c46?style=flat-square)
![IOC](https://img.shields.io/badge/IOC-66_indicators-172c46?style=flat-square)

[Detection catalog](#detection-catalog) · [Usage](#usage) · [Mobile investigation](#mtd-integration) · [Validation](#validation)

</div>

A small defensive collection for SOC triage, Android firmware investigations and local mobile-threat telemetry correlation. Initial collection dated 2026-12-09. Experimental: no malware samples, credentials, private telemetry or operational data are included.

**Case study · [XRed / Synaptics on removable storage](case-studies/xred-synaptics/) (FR)** — PE resources, infection timeline and detection limits.

## What the repository provides

- **[Detection catalog](rules/README.md):** 17 experimental YARA rules. Exact fingerprints identify published artifacts; hunting rules flag strings or behavior for analyst review.
- **[Indicator database](ioc/indicators.json):** 66 indicators drawn from public reports. These are attributed references for triage, not original intelligence or evidence of current activity.
- **[Triage code](scripts/triage.py) and [tests](tests/):** local scanning and correlation with synthetic regression fixtures. No production detection or false-positive rate is claimed.

## Detection catalog

Start with the [YARA rule index](rules/README.md). Each file is named for the threat family or behavior it targets.

| Platform | Threat category | Rules | Families / use case |
|---|---|---:|---|
| Windows | [Backdoors](rules/windows/backdoors/) | 1 | Lindnor |
| Windows | [Ransomware](rules/windows/ransomware/) | 1 | Anubis |
| Windows | [Infostealers](rules/windows/infostealers/) | 1 | Lunex |
| Windows | [EDR killers](rules/windows/defense_evasion/edr_killers/) | 1 | Anubis-related tools |
| Windows | [Antivirus tampering](rules/windows/defense_evasion/antivirus_tampering/) | 1 | Defender settings |
| Windows | [BYOVD / driver abuse](rules/windows/defense_evasion/byovd/) | 3 | Reported vulnerable drivers and driver-control heuristic |
| Android | [Spyware](rules/android/spyware/) | 2 | TZRat |
| Android | [Backdoors](rules/android/backdoors/) | 6 | Keenadu, GreedyRat, BADBOX variant, Vo1d |
| Android | [Botnets](rules/android/botnets/) | 1 | BADBOX 3.0 |

11 fingerprint rules and 6 string-based hunting rules. The collection is not a comprehensive coverage claim. A vulnerable driver or a heuristic match alone does not establish compromise.

## Project layout

- [rules/](rules/README.md): 14 thematic YARA files and their analyst index.
- [ioc/indicators.json](ioc/indicators.json): 66 public indicators and source references.
- [scripts/triage.py](scripts/triage.py): local file and APK scans, read-only authorized ADB collection, and MTD CSV correlation.
- [tests/](tests/): synthetic regression tests.

## Coverage limits

Exact fingerprints cover known files only. MD5/SHA-1 are legacy IOC identifiers, not trusted integrity proofs. Network infrastructure may be shared, retired or sinkholed; especially GreedyRat. No active connection to indicators is made. Do not equate matches with compromise.

## Usage

Python 3.10+ and Android SDK platform-tools for ADB. Install YARA for file scans and tests:

```sh
mkdir reports
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/triage.py --out reports/file.json file authorized-sample.apk --apk
adb devices
python scripts/triage.py --out reports/adb.json adb --serial YOUR_AUTHORIZED_SERIAL --package com.example.app
python scripts/triage.py --out reports/mtd.json csv authorized-export.csv --column domain=URL --column sha256=SHA256
```

Reports must be kept outside Git. Existing report files are never overwritten. Exit 1 = match, 2 = error/incomplete checks, 0 = no match with no reported errors (still limited scope). ADB does not root, install, change settings, collect messages, account data or device IDs, or enable debugging. It hashes selected system libraries, known paths and explicitly selected APKs. Missing/protected files are not proof of absence. A compromised OS may misrepresent results. An unlocked bootloader, debug setting or accessibility service alone is not malware. APK file scan inspects bounded DEX/native members locally, not arbitrary nested archives; it does not execute content.

## MTD integration

Export authorized telemetry to CSV, keep it local and map exact columns using --column TYPE=HEADER. Supported fields: domain (hostname or URL), sha256, sha1, md5, path. Repeat --column for multiple fields. Use --delimiter ";" when needed. CSV matching returns source row numbers and public indicators, never original rows. Correlate with approved application inventory, signing certificates, device integrity, accessibility/ADB settings, and MTD event history. This does not deploy YARA into an MTD product or assume any particular vendor API. Do not enable ADB on managed devices outside an approved investigation.

## SOC handling

1. Confirm source, timestamp, file scope and confidence.
2. For hash hits, preserve evidence and compare stronger hashes where available. For dual-use drivers, correlate driver loading, process lineage and security events.
3. For heuristic hits, validate with disassembly, telemetry and known-good baselines.
4. Escalate through the authorized incident response process; no automatic blocking from candidate rules.
5. For CVEs, use version/inventory checks separately from exploit-artifact detection.

## Validation

On 2026-12-10, the five synthetic tests passed on Linux with Python 3.12.16 and `yara-python` 4.5.4. The suite compiled all 17 rules across 14 files and exercised indicator matching, CSV correlation and APK member scanning. [Source revision tested](https://github.com/nadsec-labs/NADSEC-BLUEOPS/commit/fa3ac7f64c8ab4925d86716b8d5685c03d9a0dd5). No device or live malware sample was used.

The [synthetic regression suite](tests/) covers DEX-like strings, benign negatives, domain boundaries, hash formatting, local CSV and ZIP member scanning. It does not measure real-world precision or device coverage.

Before piloting a rule:

1. Record the rule revision and YARA engine/version. Confirm compilation and required modules on the target scanner.
2. Run an authorized, representative benign corpus, including signed drivers and admin scripts for Windows rules, and stock APKs or OEM artifacts for Android rules. Report corpus size, matched files per rule, and which hits an analyst confirmed as benign. Preserve unresolved hits separately.
3. For APK and device checks, record device/OS, files accessible and collection errors. Do not report a clean result if collection was incomplete.
4. Save the outcome by rule and keep unqualified candidates out of blocking policies.

No representative benign-corpus result or production threshold is published here.

## References

- [tzrat](https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens/)
- [greedyrat](https://blog.xlab.qianxin.com/greedyrat-turns-android-tv-boxes-into-a-money-printing-cloud-phone-farm-proxyjacking-empire/)
- [lindnor](https://www.security.com/threat-intelligence/lindnor-new-backdoor-anubis-ransomware)
- [lunex](https://www.ontinue.com/resource/lunex-unmasked-a-new-information-stealer-deployed-through-byovd)
- [keenadu](https://securelist.com/keenadu-android-backdoor/118913/)
- [badbox](https://www.humansecurity.com/learn/blog/satori-threat-intelligence-disruption-badbox-3-0-hides-the-largest-ad-fraud-operation-ever-disclosed-inside-infected-tv-boxes/)
- [vo1d](https://news.drweb.com/show/?i=14900)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [YARA documentation](https://yara.readthedocs.io/)
- [Mobile Verification Toolkit](https://github.com/mvt-project/mvt)

## License

Original project contributions are licensed under [Apache-2.0](LICENSE). Public threat intelligence references remain attributed to their respective publishers; no license is asserted over third-party materials. See [THIRD_PARTY.md](THIRD_PARTY.md).
