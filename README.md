# VNVP Team 10 — W32/SirCam Defense Package (Final)

**Student:** Zhadyra Kurmanova · **Course:** CYB3003-ENG-1 · Individual project (Malware Analyst, Detection Engineer, Defense Lead)
**Specimen:** W32/SirCam (2001), Windows mass-mailing and network-share worm
**Final report:** `VNVP_Team10_Final_Report.pdf` (submitted on the course page)

Defensive project. **No live malware was used.** Every emulation script performs benign actions only,
targets one fixed lab address (`10.165.149.16`) and ends with a verified clean-up step.

## Repository layout

| Path | Content |
|---|---|
| `rules/yara/` | 3 YARA rules: double extension (file name), lab marker, SirCam strings inside an executable |
| `rules/sigma/` | 3 Sigma rules for Sysmon: Run key (ID 13), SMTP from PowerShell (ID 3), executable written to the share (ID 11) |
| `emulation/` | 3 safe emulation scripts, each with a clean-up step |
| `lab/` | `sysmonconfig.xml` (SwiftOnSecurity v74 + one added rule) and `LAB_SETUP.md` (topology, setup, procedure) |
| `tests/` | `run_yara.sh` (YARA positive and negative tests), `sigma_eval.py` (Sigma rules on real `.evtx` logs) |
| `evidence/final/` | Final screenshots |
| `evidence/logs/` | Exported Sysmon logs used for the Sigma tests |
| `evidence/stage2/` | Stage 2 evidence, kept for the change log |

## Lab in one paragraph

Windows 10 VM (VirtualBox, Sysmon, Event Viewer) at `10.165.149.41` and Kali Linux VM (VMware, SMTP sink, Samba share `[Public]`)
at `10.165.149.16`. The VMs run on different hypervisors, so they are connected through a **private, logically isolated
ZeroTier network** (`10.165.149.0/24`) with only these two members. The lab is **not air-gapped**: both VMs keep a NAT
adapter, and the Windows Firewall was off during the tests. Details and the safety reasoning: [`lab/LAB_SETUP.md`](lab/LAB_SETUP.md).

## Emulation scripts

| Script | SirCam behaviour it imitates | Benign action | Trace | Clean-up |
|---|---|---|---|---|
| `emulate_persistence.ps1` | `RunServices\Driver32` autostart (T1547.001) | `HKCU\...\Run\SircamEmulation` = `notepad.exe` | Sysmon ID 13 | Value removed after 5 s, verified |
| `emulate_leak.ps1` | Document mailed by its own SMTP engine (T1005, T1048) | Text file "Confidential test data" sent to the Kali SMTP sink | Sysmon ID 3, mail in sink | Test file deleted, verified |
| `emulate_share.ps1` | Copy to `\Recycled` on a writable share (T1080, T1570) | Text marker `SirC32_TEST_MARKER.exe` written to `\\10.165.149.16\Public\Recycled` | File on the Samba share; Sysmon ID 11 if logged | Marker deleted after 5 s, verified |

The `.exe` file-association hijack (T1546.001) is analysed in the report but **not** emulated: changing the real handler is unsafe.

## Rules

| Rule | Looks for | ATT&CK | Known false positives | Level |
|---|---|---|---|---|
| YARA `Sircam_Double_Extension` | File name like `report.doc.pif` | T1036.007 | Real files with two extensions | — |
| YARA `Emulation_Data_Marker` | Lab text "Confidential test data" (lab check, **not** a SirCam signature) | T1005 | Any file with the same sentence | — |
| YARA `Sircam_Strings_In_Executable` | `Sircam` / `SirC32.exe` / `SCam32.exe` inside an MZ executable | T1005 | Tools that embed these strings | — |
| Sigma `rule1.yml` | ID 13: value under `\CurrentVersion\Run\` that starts `notepad.exe` | T1547.001, T1112 | Installers, OneDrive, admins | medium |
| Sigma `rule2.yml` | ID 3: `powershell.exe` → TCP 25 | T1048 | Admin scripts using Send-MailMessage | high |
| Sigma `rule3.yml` | ID 11: executable-named file created on the lab share | T1080, T1570 | Software deployment to shares | medium |

Every rule file carries a description, ATT&CK ID, author, references and known false positives.

## How to repeat every test

Set up both VMs as in [`lab/LAB_SETUP.md`](lab/LAB_SETUP.md). On Kali, start the SMTP sink first:
```bash
sudo python3 -m aiosmtpd -n -l 10.165.149.16:25
```

### 1. Clean baseline (Windows, PowerShell as Administrator)
```powershell
New-Item -ItemType Directory C:\Lab -Force
wevtutil sl Microsoft-Windows-Sysmon/Operational /e:true   # make sure the log is enabled
wevtutil cl Microsoft-Windows-Sysmon/Operational           # start from an empty log
# use the VM normally for ~5 minutes; run no script
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Lab\sysmon_clean.evtx
```

### 2. Run the three emulations (Windows, from the repository folder)
```powershell
wevtutil cl Microsoft-Windows-Sysmon/Operational
powershell -ExecutionPolicy Bypass -File emulation\emulate_persistence.ps1   # -> Sysmon ID 13
powershell -ExecutionPolicy Bypass -File emulation\emulate_leak.ps1          # -> Sysmon ID 3, mail in the Kali sink
powershell -ExecutionPolicy Bypass -File emulation\emulate_share.ps1         # -> marker on the share, ID 11 if logged
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Lab\sysmon_attack.evtx
Copy-Item C:\Lab\sysmon_*.evtx \\10.165.149.16\Public\
```
Each script must end with a green `Clean-up verified` line.

### 3. Sigma tests (Kali, from the repository folder)
```bash
cp /srv/public_share/sysmon_*.evtx evidence/logs/
# Kali's apt package python3-evtx is broken (missing Evtx._vendor), so use a virtual environment:
python3 -m venv ~/sigma-venv && ~/sigma-venv/bin/pip install python-evtx pyyaml
~/sigma-venv/bin/python tests/sigma_eval.py rules/sigma evidence/logs/sysmon_attack.evtx
~/sigma-venv/bin/python tests/sigma_eval.py rules/sigma evidence/logs/sysmon_clean.evtx
```
Expected: rule1 and rule2 match on the attack log; nothing matches on the clean log (rule3: see Limits).

### 4. YARA tests (Kali)
```bash
bash tests/run_yara.sh      # 3 positive + 3 negative tests, prints PASS/FAIL
```
Rule 1 checks the **file name**, which YARA receives as an external variable:
`yara -d filename=report.doc.pif rules/yara/rule1.yar report.doc.pif` (without `-d` the rule does not compile).

## Results

| Test | Expected | Result | Evidence |
|---|---|---|---|
| Sysmon ID 13 from the Run-key emulation | logged | ✅ `HKU\...\CurrentVersion\Run\SircamEmulation` → `notepad.exe`, RuleName `T1060,RunKey` | `evidence/final/sysmon_id13_runkey.png` |
| Sysmon ID 3 from the SMTP emulation | logged | ✅ `powershell.exe` 10.165.149.41 → 10.165.149.16:25 | `evidence/final/sysmon_id3_powershell_smtp25.png` |
| Kali sink receives the test mail | received | ✅ "Stolen doc", body "Confidential test data", peer 10.165.149.41 | `evidence/final/kali_smtp_sink_and_share_write.png` |
| Share write | logged | ✅ Server side: marker on the Samba share, owner `nobody` (SMB guest). Client-side Sysmon ID 11 not logged | `evidence/final/kali_smtp_sink_and_share_write.png` |
| Sigma on `sysmon_attack.evtx` (2,518 events) | rules fire on the emulation | ✅ rule1: 2, rule2: 1, rule3: 0 — no false positives on the other 2,515 events | `evidence/final/sigma_eval_attack_and_clean.png` |
| Sigma on `sysmon_clean.evtx` | no detections | ✅ 0 detections (short baseline: 4 events) | `evidence/final/sigma_eval_attack_and_clean.png` |
| YARA `run_yara.sh` | 6/6 PASS | ✅ 3 positive + 3 negative, false-positive case tuned out | `evidence/final/yara_run_tests_6of6.png` |
| Lab network | private | ✅ Private ZeroTier network 10.165.149.0/24, two members | `evidence/final/network_ipconfig_ip_a.png` |

## Limits (stated openly)

- Rules were tested on safe emulation, not on a real SirCam sample.
- **Sigma rule 3 is not confirmed on the client:** Sysmon did not log the remote file creation, although it logs local `.exe` creations. The share write is confirmed on the Samba server. In production, detect this on the file server (Windows event 5145 or Samba audit logs).
- The clean baseline is short (4 events); the 2,515 non-matching events in the attack log are the main false-positive evidence.
- Port 25 and Run keys are not unique to malware; alerts need context and allow-lists.
- The lab is a private ZeroTier network, not a host-only, air-gapped network (NAT adapters present, firewall off during tests).
- The `.exe` association hijack (T1546.001) is analysed but not emulated.

## AI tools declaration

ChatGPT (OpenAI): report structure, explanations, source checking and language editing (Stages 1–2).
Claude (Anthropic): repository review, rule metadata, test scripts, `emulate_share.ps1`, README, final presentation and report drafting.
The student ran every test in the lab, reviewed all AI-assisted content and is responsible for it.

## References

CERT/CC Advisory CA-2001-22 · F-Secure Worm:W32/Sircam · MyCERT MA-031.072001 · MITRE ATT&CK ·
Microsoft Sysmon documentation · SwiftOnSecurity sysmon-config (CC BY 4.0) · SigmaHQ specification · YARA documentation ·
NIST SP 800-61 Rev. 2. The full list (26 references) is in the final report.
