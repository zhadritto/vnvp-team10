# Lab setup — VNVP Team 10 (W32/SirCam)

## Actual topology (as used for all final tests)

```
+------------------------------------+                                  +------------------------------------+
| Windows 10 VM  (VirtualBox)        |   ZeroTier private network       | Kali Linux VM  (VMware)            |
| monitored endpoint                 |   10.165.149.0/24                | receiver and test machine          |
|  ZeroTier One : 10.165.149.41  <---+--------------------------------->+  ztfcasjaqx : 10.165.149.16        |
|  Host-only    : 192.168.56.102     |   SMTP :25 (test mail)           |  eth0 (NAT)  : 192.168.243.137     |
|  NAT          : 10.0.2.15          |   SMB  (Public share)            |                                    |
| - Sysmon + lab/sysmonconfig.xml    |                                  | - aiosmtpd SMTP sink :25           |
| - emulation/*.ps1                  |                                  | - Samba share [Public]             |
+------------------------------------+                                  | - YARA, tests/sigma_eval.py        |
                                                                         +------------------------------------+
```

The two VMs run on different hypervisors, so they cannot share a host-only network.
They are connected through a **private ZeroTier network** (encrypted peer-to-peer overlay, 10.165.149.0/24).
All test traffic uses only this network: every script targets the fixed address `10.165.149.16`.

Evidence: `evidence/final/network_ipconfig_ip_a.png` (Windows `ipconfig` and Kali `ip a`).

### Why this is safe, and what is not ideal (stated openly)
- Only **benign emulation** runs: a Run value that starts notepad.exe, a test mail with the sentence
  "Confidential test data", a text marker copied to a test share. No live malware, no real documents.
- The SMTP sink (aiosmtpd) only prints mail; it relays nothing outside.
- The Samba share exists only on the Kali VM and is reachable only inside the ZeroTier network.
- **Not ideal:** both VMs also have a NAT adapter (internet access, used for installing tools), and the
  Windows Firewall was turned off during the tests. A stricter lab would disconnect the NAT adapters and
  keep the firewall on with explicit allow rules for SMTP and SMB to 10.165.149.16 only.

## 1. Windows VM

```powershell
# as Administrator, from the repository folder
.\Sysmon64.exe -accepteula -i lab\sysmonconfig.xml     # first install
.\Sysmon64.exe -c lab\sysmonconfig.xml                 # apply an updated config
wevtutil sl Microsoft-Windows-Sysmon/Operational /e:true   # make sure the log is enabled
Get-Service Sysmon64                                    # must be Running
```
Logs: Event Viewer > Applications and Services Logs > Microsoft > Windows > Sysmon > Operational.

`lab/sysmonconfig.xml` is SwiftOnSecurity sysmon-config v74 (CC BY 4.0) with one addition:
a FileCreate include rule `T1080,LabShareWrite` for files written to the lab share (10.165.149.16).

## 2. Kali VM

SMTP sink (prints every message, relays nothing):
```bash
sudo python3 -m aiosmtpd -n -l 10.165.149.16:25
```

Samba test share in `/etc/samba/smb.conf` (name must match `emulation/emulate_share.ps1`):
```ini
[Public]
   path = /srv/public_share
   read only = no
   guest ok = yes
```
```bash
sudo mkdir -p /srv/public_share && sudo chmod 777 /srv/public_share
sudo systemctl restart smbd
ls -la /srv/public_share          # server-side evidence of writes (owner nobody = SMB guest)
```
`chmod 777` and guest access are acceptable only because this share exists inside the private lab network.

## 3. Test and clean-up procedure

1. Clear the Sysmon log (`wevtutil cl ...`) before each recording.
2. Run ONE emulation script; every script removes its own traces and prints "Clean-up verified".
3. Export the log (`wevtutil epl ...`), copy it to `evidence/logs/`, save screenshots to `evidence/final/`.
4. Confirm the clean state (Run value gone, marker removed from the share).
