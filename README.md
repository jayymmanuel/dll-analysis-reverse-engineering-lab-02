# 🧬 Malicious DLL Analysis & Reverse Engineering Lab 02

![REMnux](https://img.shields.io/badge/REMnux-Analysis%20VM-brightgreen?style=flat)
![IDA Pro](https://img.shields.io/badge/IDA%20Pro-Reverse%20Engineering-red?style=flat)
![Tools](https://img.shields.io/badge/Tools-PeStudio%20%7C%20Regshot%20%7C%20TCPView-orange?style=flat)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen?style=flat)

---

## Overview

| Field | Detail |
|---|---|
| **Sample** | malsample.dll |
| **Environment** | REMnux v6 + Windows XP (isolated VM) |
| **Initial Triage** | MD5 hash, VirusTotal (64 detections), JoeSandbox behaviour graph |
| **Dynamic Tools** | rundll32.exe, Regshot, Process Monitor, Wireshark, FakeNet, INetSim |
| **Static / RE Tools** | IDA Pro, PeStudio |
| **Network Tools** | TCPView, Wireshark, INetSim |
| **Key Finding** | ServiceMain sleeps 60 seconds (0xEA60 = 60,000ms) between execution cycles |

---

## Lab Walkthrough

### Phase 1 — Initial Triage & Infection Assessment
The MD5 hash of malsample.dll was extracted and submitted to VirusTotal, returning **64 detections** across independent security vendors. JoeSandbox automated analysis produced a behaviour graph revealing the full process chain and confirming malicious classification by antivirus, multi-AV scanner, and machine learning detection simultaneously.

**JoeSandbox Process Chain:**
```
malsample.dll → loaddll32.exe → rundll32.exe (×multiple) → WerFault.exe
```
WerFault.exe (Windows Error Reporting) was abused to disguise malicious activity as a legitimate Windows process.

### Phase 2 — Dynamic Analysis & System Change Monitoring
The DLL was executed via `rundll32.exe` in the isolated Windows XP environment. Regshot captured the following system changes:

- **Prefetch files created** for RUNDLL32.EXE and CMD.EXE confirming execution
- **HKLM Cryptography RNG Seed** modified — cryptographic function usage or anti-forensic technique
- **UserAssist entries** updated — recording evidence of executed programs
- **System and user registry logs** modified (software.LOG, NTUSER.DAT.LOG)

### Phase 3 — Identifying the Malicious DLL
Process Monitor was filtered for DLL load events during rundll32.exe execution (PID 1920), identifying **shimgp.dll** as the malicious DLL responsible for the observed behaviour.

### Phase 4 — Network Analysis Environment Setup
REMnux was configured with a static IP (192.168.10.2) via a custom Bash script (`netconf.sh`). INetSim was deployed to simulate internet services. No outbound connections were observed during the initial monitoring window — consistent with the 60-second Sleep delay identified later in reverse engineering.

### Phase 5 — Reverse Engineering with IDA Pro
**Exported Functions:**

| Function | Address |
|---|---|
| ServiceMain | 0x10003196 |
| Install | 0x10004706 |
| UninstallService | 0x10004B18 |
| installA | 0x10004B0B |
| uninstallA | 0x10004C2B |
| DllEntryPoint | 0x10004E4D |

The presence of `ServiceMain`, `Install`, and `UninstallService` confirms the DLL is designed to operate as a **Windows Service** — a persistent background process that survives reboots.

**API Cross-References:**
- `LoadLibraryA` — called twice within `sub_10003415`, suggesting runtime DLL loading to hide imports
- `Sleep` — called **17 times** across 7 functions, indicating timing-based evasion and periodic execution loops

### Phase 6 — ServiceMain Sleep Parameter Analysis
The `Sleep()` call within `ServiceMain` uses the parameter `0xEA60`:

```
0xEA60 = 60,000 ms = 60 seconds
```

After the conditional jump (JZ) in ServiceMain, the malware pauses for exactly **1 minute** before continuing — consistent with a beacon-style C2 polling loop. This interval also exceeds many automated sandbox execution timeouts, functioning as a sandbox evasion mechanism.

### Phase 7 — Additional Tool Evaluation

| Tool | Verdict |
|---|---|
| PeStudio | ✅ Recommended — blacklisted libraries (ws2_32.dll, wininet.dll), invalid checksum, missing ASLR/DEP, anonymous imports all surfaced in a single view |
| TCPView | ⚠️ Limited — captured ports 1044 and 1046 briefly before self-termination; insufficient depth compared to Process Monitor |

---

## Repository Files

| File | Description |
|---|---|
| [`Malicious-DLL-Analysis-Reverse-Engineering-Lab-02.pdf`](./Malicious-DLL-Analysis-Reverse-Engineering-Lab-02.pdf) | Full lab write-up with screenshots |

---

## Skills Demonstrated

`Malware Analysis` · `DLL Analysis` · `Reverse Engineering` · `IDA Pro` · `Static Analysis` · `Dynamic Analysis` · `PeStudio` · `Regshot` · `Process Monitor` · `Network Simulation` · `INetSim` · `Wireshark` · `TCPView` · `REMnux` · `Windows Internals`

---

> **Disclaimer:** All samples were analysed in a fully isolated virtual machine environment. No malicious code was executed on a production system. Repository contains documentation only — no malware samples are included.
