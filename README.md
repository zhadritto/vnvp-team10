# VNVP Team 10 — W32/SirCam Defense Package

## Student
Zhadyra Kurmanova

## Lab Setup
- **Windows VM**: Sysmon installed, isolated network.
- **Kali Linux VM**: `aiosmtpd` (SMTP sink on port 25) and Samba (network share).

## Techniques Emulated
1. Registry Persistence (T1547.001)
2. Data Leakage (T1048)

## How to Reproduce
1. Start Kali: `sudo python3 -m aiosmtpd -n -l 10.165.149.16:25`
2. Run scripts in the `emulation/` folder on Windows.
3. Check Sysmon Event Viewer (IDs 13 and 3).

## Safety
No live malware was used. All scripts are benign and include cleanup steps.

## Evidence
Screenshots of the successful emulation tests are located in the `tests/evidence/` folder:
1. SMTP Sink receiving the stolen document (Kali).
2. Sysmon Event ID 13 (Registry Persistence).
3. Sysmon Event ID 3 (SMTP Connection).
