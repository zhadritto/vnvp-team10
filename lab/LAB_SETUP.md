# Lab setup — VNVP Team 10 (W32/SirCam)

## Diagram

```
+---------------------------+      VMware Fusion host-only network      +---------------------------+
| Windows 10/11 VM          |  <------------------------------------->  | Kali Linux VM             |
| monitored endpoint        |   SMTP :25 (test mail)  |  SMB (share)    | 10.165.149.16             |
| - Sysmon + sysmonconfig   |                                           | - aiosmtpd SMTP sink :25  |
| - Event Viewer            |   no bridged / NAT adapter                | - Samba share + full_audit|
| - emulation/*.ps1         |   no external mail relay                  | - YARA, Sigma tests       |
+---------------------------+                                           +---------------------------+
```

Isolation evidence: `evidence/final/vm_network_hostonly_*.png` (adapter settings of both VMs).

## 1. Windows VM

```powershell
# as Administrator, from the repository folder
.\Sysmon64.exe -accepteula -i lab\sysmonconfig.xml     # first install
.\Sysmon64.exe -c lab\sysmonconfig.xml                 # apply an updated config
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

Samba test share — add to `/etc/samba/smb.conf` (share name must match `emulation/emulate_share.ps1`):
```ini
[Public]
   path = /srv/public_share
   read only = no
   guest ok = yes
   vfs objects = full_audit
   full_audit:prefix = %u|%I
   full_audit:success = mkdirat openat unlinkat renameat
   full_audit:failure = none
   full_audit:facility = local5
   full_audit:priority = notice
```
```bash
sudo mkdir -p /srv/public_share && sudo chmod 777 /srv/public_share
sudo systemctl restart smbd
sudo journalctl -t smbd_audit -f      # server-side evidence of writes to the share
```
(`chmod 777` and guest access are acceptable only because the share exists inside the isolated lab.)

## 3. Snapshot and clean-up procedure

1. Take snapshot `clean-baseline` of both VMs.
2. Run ONE emulation script; every script removes its own traces and prints "Clean-up verified".
3. Export logs (see README), save screenshots to `evidence/final/`.
4. Revert to `clean-baseline` before the next test.
