# VNVP Team 10 — W32/SirCam Defense Package (Final)

**Student:** Zhadyra Kurmanova · **Course:** CYB3003-ENG-1 · Individual project (all three roles)
**Specimen:** W32/SirCam (2001), e-mail and network-share worm

Defensive project. **No live malware was used.** Every emulation script performs benign actions only,
runs only inside the isolated lab, and ends with a verified clean-up step.

## Repository layout

| Path | Content |
|---|---|
| `rules/yara/` | 3 YARA rules (file name, lab marker, SirCam strings in an executable) |
| `rules/sigma/` | 3 Sigma rules for Sysmon logs (Run key, SMTP from PowerShell, write to share) |
| `emulation/` | 3 safe emulation scripts with clean-up |
| `lab/` | Sysmon configuration and lab setup steps (`LAB_SETUP.md`) |
| `tests/` | `run_yara.sh` (YARA tests), `sigma_eval.py` (Sigma rules on real .evtx logs) |
| `evidence/final/` | Final screenshots · `evidence/logs/` exported Sysmon logs · `evidence/stage2/` Stage 2 evidence |

## Rules

| Rule | Looks for | ATT&CK | Known false positives | Level |
|---|---|---|---|---|
| YARA `Sircam_Double_Extension` | File name like `report.doc.pif` | T1036.007 | Real files with two extensions | — |
| YARA `Emulation_Data_Marker` | Lab test text "Confidential test data" (lab check, **not** a SirCam signature) | T1005 | Any file with the same sentence | — |
| YARA `Sircam_Strings_In_Executable` | `Sircam` / `SirC32.exe` / `SCam32.exe` inside an MZ file | T1005 | Tools embedding these strings | — |
| Sigma rule1 | Sysmon ID 13: `...\CurrentVersion\Run\` value → `notepad.exe` | T1547.001 | Installers, OneDrive, admins | medium |
| Sigma rule2 | Sysmon ID 3: `powershell.exe` → TCP 25 | T1048 | Admin scripts using Send-MailMessage | high |
| Sigma rule3 | Sysmon ID 11: executable-named file on the lab share | T1080, T1570 | Software deployment to shares | medium |

## How to repeat every test

Lab setup: see [`lab/LAB_SETUP.md`](lab/LAB_SETUP.md). Revert both VMs to the clean snapshot first.

### 1. Clean baseline (negative test for all Sigma rules)
On Windows, before running any script:
```powershell
New-Item -ItemType Directory C:\Lab -Force                 # folder for exported logs
wevtutil cl Microsoft-Windows-Sysmon/Operational          # start from an empty log
# use the VM normally for ~5 minutes (open Explorer, Edge, Notepad)
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Lab\sysmon_clean.evtx
```
Expected: `sigma_eval.py` reports **NO DETECTIONS**.

### 2. Run the three emulations
```powershell
wevtutil cl Microsoft-Windows-Sysmon/Operational
powershell -ExecutionPolicy Bypass -File emulation\emulate_persistence.ps1   # -> Sysmon ID 13
powershell -ExecutionPolicy Bypass -File emulation\emulate_leak.ps1          # -> Sysmon ID 3, mail in Kali sink
powershell -ExecutionPolicy Bypass -File emulation\emulate_share.ps1         # -> Sysmon ID 11, Samba audit log
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Lab\sysmon_attack.evtx
```
Copy both `.evtx` files to `evidence/logs/`.

### 3. Sigma tests (on Kali)
```bash
pip3 install python-evtx pyyaml
python3 tests/sigma_eval.py rules/sigma evidence/logs/sysmon_attack.evtx   # expected: rule1, rule2, rule3 match
python3 tests/sigma_eval.py rules/sigma evidence/logs/sysmon_clean.evtx    # expected: NO DETECTIONS
```
Standard tool (optional, same result expected):
```bash
chainsaw hunt evidence/logs/sysmon_attack.evtx -s rules/sigma --mapping mappings/sigma-event-logs-all.yml
```

### 4. YARA tests (on Kali)
```bash
bash tests/run_yara.sh      # 3 positive + 3 negative tests, prints PASS/FAIL
```
Note: rule1 checks the **file name**, which YARA receives as an external variable:
`yara -d filename=report.doc.pif rules/yara/rule1.yar report.doc.pif`.

## Results

| Test | Expected | Result | Evidence |
|---|---|---|---|
| Sysmon ID 13 from Run-key emulation | logged | ☐ | `evidence/final/` |
| Kali sink receives test mail | received | ☐ | `evidence/final/` |
| Sysmon ID 3 shows powershell.exe → 10.165.149.16:25 | logged | ✅ Source 10.165.149.41 → 10.165.149.16:25 | `evidence/final/sysmon_id3_powershell_smtp25.png` |
| Share write: Sysmon ID 11 and/or Samba audit log | logged | ☐ | `evidence/final/` |
| Sigma on `sysmon_attack.evtx` | 3 rules match | ☐ | `evidence/final/` |
| Sigma on `sysmon_clean.evtx` | no detections | ☐ | `evidence/final/` |
| YARA `run_yara.sh` | 6/6 PASS | ☐ | `evidence/final/` |
| VM network = host-only | screenshot | ☐ | `evidence/final/` |

## Limits (stated openly)
- Rules were tested on safe emulation, not on a real SirCam sample.
- Port 25 and Run keys are not unique to malware; alerts need context.
- Sysmon on the client may not record files created on a remote share; the Samba audit log is the server-side evidence.
- `.exe` association hijack (T1546.001) is described in the report but not emulated, to avoid changing the real `.exe` handler.

## AI tools declaration
ChatGPT (OpenAI) and Claude (Anthropic) were used to help with structure, explanations, language editing,
rule metadata and script review. The student reviewed and tested all content and is responsible for it.

## References
CERT/CC Advisory CA-2001-22 · F-Secure Worm:W32/Sircam · MITRE ATT&CK · Microsoft Sysmon documentation ·
SwiftOnSecurity sysmon-config · SigmaHQ specification · YARA documentation.
