# XRed / Synaptics on an external drive

**Static analysis · Windows PE32 · Delphi**

The drive inventory flagged **1,665 of 1,977 executables (84.2%)** as infected. It also identified two standalone worm copies and three suspicious Excel workbooks. These counts come from the original investigation. The drive and binaries are excluded from this repository.

## What the executable resources reveal

Why would unrelated applications on a drive resemble the same pointing device driver? The resource table offers a clue. In all three infected files tested during the original investigation, the analyst extracted an executable from `EXERESX`. This suggests that the worm preserved the host program inside the infected file. Extraction alone cannot establish that the recovered program is intact or safe.

| RCDATA resource | Size in bytes | Interpretation |
|---|---:|---|
| `EXERESX` | Variable | Embedded host executable in infected files |
| `EXEVSNX` | 3 | Internal version string `106` |
| `KBHKS` | 15,360 | Keyboard hook DLL |
| `XLSM` | 18,387 | Macro-enabled workbook template |

[Original annotated resource inventory in French](resources.png)

## Sample identification

| Field | Value |
|---|---|
| SHA256 | `dace069bb8db1c84c6daaacd967466d93834822303c8c2af4c8890452db2660c` |
| SHA1 | `96d8d2159db2e5e568aace011abb58a1660e6edc` |
| MD5 | `5ab1c9de42de59b29da7e1b29fb30183` |
| Imphash | `332f7ce65ead0adfb3d35147033aabe9` |
| Format | PE32 GUI, Delphi, reportedly unpacked, 771,584 bytes |
| PE timestamp | `0x2A425E19` (1992), unreliable for dating this incident |
| Claimed product | Synaptics Pointing Device Driver 1.0.0.4 |
| Internal version | 106 |

## Two clusters of file timestamps

| 25 May 2026, as recorded | Executables |
|---|---:|
| 20:03–20:06 | 1,351 |
| 22:41–22:43 | 314 |

Three files dated the following day carried the `._cache_` prefix. Their names are consistent with local extraction. Timestamps alone cannot identify the source computer or establish that the programs ran.

## From disassembly to investigation

The original analysis used annotated Capstone disassembly. Each lead below needs independent host or network evidence.

| Static finding | What to check |
|---|---|
| Version markers and embedded executable | Look for a new `._cache_` executable beside the suspected host. Check parent and child process records. |
| `Synaptics.exe` and a Run key | Check the signer, executable path and registry write time before attributing a driver-like name to malware. |
| Drive arrival handler | Review other removable drives connected during the incident. The configuration disables creation of `autorun.inf` by default. |
| XLSM template and `~$cache1` | Compare workbooks with the template and inspect adjacent hidden files and Office policy changes. One workbook reportedly matched the blank template. |
| `KBHks.dll` and keyboard hooks | Correlate DLL loads with the loading process. The presence of hook code alone cannot establish keystroke collection. |
| `GetCMDAccess`, `GetScreenImage` and SMTP settings | Check for shell activity, screen capture and outbound mail. The investigation did not confirm any transfer. |

The original review found no infection in the 64-bit executables it examined. A limitation of the 32-bit loader is one possible explanation. Architecture alone cannot establish that a file is safe.

## ANY.RUN comparison · different sample

The [public ANY.RUN report](https://any.run/report/bdcad3bd0023fcab3e03c7ab767f67f0c5763bb6d5a8da1a03a3b1ada3643889/adadfda6-16ec-4b2b-b00c-596f5c82e950) covers a separate `Synaptics.exe` analyzed on Windows 10 Pro x64 on 14 June 2025. Its SHA-256 is `bdcad3bd0023fcab3e03c7ab767f67f0c5763bb6d5a8da1a03a3b1ada3643889`. The external-drive sample above starts with `dace069b`. No matching sandbox run was verified for that file.

1. [Sample identity and verdict](https://any.run/report/bdcad3bd0023fcab3e03c7ab767f67f0c5763bb6d5a8da1a03a3b1ada3643889/adadfda6-16ec-4b2b-b00c-596f5c82e950#Analysis%20result) · Check the full hash before comparing the XRed label.
2. [Behavior panel](https://any.run/report/bdcad3bd0023fcab3e03c7ab767f67f0c5763bb6d5a8da1a03a3b1ada3643889/adadfda6-16ec-4b2b-b00c-596f5c82e950#Behavior%20activities) · ANY.RUN associates a registry startup change with PID 3656 and lists `._cache_Synaptics.exe` under PID 7116. The prefix provides a useful comparison with the drive inventory. The report's YARA detection belongs to that sandbox run and does not validate the rules below.

## Detection coverage

- [Selected indicators](iocs.csv) retain the original confidence ratings. Domains are defanged. Accounts, download links and secrets are omitted.
- [YARA](xred_synaptics.yar) covers PE files and DLLs. The original author reported matches on four PE files and one DLL, with no matches among 298 other files. The public version omits a sensitive alternative condition and may miss variants. It remains untested and does not cover workbooks.
- [Suricata](xred_synaptics.rules) covers DNS and HTTP. These experimental rules have not been tested in an engine. A User-Agent match alone has low specificity.

These case-specific files are separate from the main detection catalog. The current availability of the infrastructure is unknown.

## Incident response

Isolate the drive and suspected endpoints. Preserve evidence and review other exposed media. Prefer trusted copies of affected applications. Check Office policies and rotate potentially exposed credentials from a clean device.

## Further reading

- [ANY.RUN · XRed family overview](https://any.run/malware-trends/xred/)
- [eSentire · XRed Backdoor](https://www.esentire.com/blog/xred-backdoor-the-hidden-threat-in-trojanized-programs)
