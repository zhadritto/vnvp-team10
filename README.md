# VNVP Team 10 — W32/SirCam Defense Package

**Student:** Zhadyra Kurmanova  
**Course:** CYB3003-ENG-1 (Individual Project)

## Project Overview
This repository contains the deliverables for Stage 2. The project focuses on the defensive analysis and safe emulation of W32/SirCam (2001). No live malware was used; all scripts perform benign actions and include cleanup steps.

## Lab Environment
- **Windows 10/11 VM (Victim):** Sysmon installed with `sysmonconfig.xml`.
- **Kali Linux VM:** `aiosmtpd` on port 25 and Samba share at `/srv/public_share`.
- **Network:** VMware Fusion Host-Only for complete isolation.

## Emulated Techniques
1. **Registry Persistence (T1547.001):** Run key creation.
2. **Data Leakage (T1048):** Sending a marker to the Kali SMTP sink.
3. **Network Share Propagation (T1080):** Copying a file to the Kali Samba share.

## Detection Rules
- **YARA (3 rules):** Located in `rules/yara/`.
- **Sigma (3 rules):** Located in `rules/sigma/`.

## Evidence & Testing
All screenshots and test results are located in the **`evidence/`** folder.
1. **Persistence:** Sysmon Event ID 13.
2. **Data Leakage:** Kali SMTP sink + Sysmon Event ID 3.
3. **Network Share:** Successful file transfer on Kali Samba share.
4. **Isolation:** VMware Host-Only mode.
5. **YARA Tests:** Positive and Negative terminal results.
6. **Sigma Tests:** Python simulation showing positive match and negative clean baseline.

## How to Reproduce
1. Set up both VMs on a Host-Only network.
2. On Kali: `sudo python3 -m aiosmtpd -n -l 10.165.149.16:25` and restart Samba (`sudo systemctl restart smbd`).
3. On Windows: Run the scripts from the `emulation/` folder.
4. Check Sysmon Event Viewer for the Event IDs.
