# VNVP Team 10 - SAFE emulation of SirCam network-share propagation (T1080 / T1570)
# Benign: copies a TEXT file named like an executable to the lab Samba share, waits, then deletes it.
# The file contains only text and cannot run. Nothing is executed on the share.
# Expected trace: Sysmon Event ID 11 (if logged for the share path) -> Sigma rules/sigma/rule3.yml
#                 and the Samba full_audit log on Kali (server-side evidence).

param(
    [string]$Share = "\\10.165.149.16\Public"   # share name from /etc/samba/smb.conf (lab: [Public])
)

$target = Join-Path $Share "Recycled"
$marker = Join-Path $target "SirC32_TEST_MARKER.exe"

try {
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    "VNVP benign test marker - plain text, not an executable" | Out-File $marker -Encoding ascii
    Write-Host "[+] Marker written: $marker" -ForegroundColor Green
    Write-Host "[*] Check Sysmon Event ID 11 and the Samba audit log on Kali."
    Start-Sleep -Seconds 5
}
catch {
    Write-Host "[-] Error: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    Remove-Item $marker -ErrorAction SilentlyContinue
    Remove-Item $target -ErrorAction SilentlyContinue   # removes the folder only if empty
    if (Test-Path $marker) { Write-Host "[-] Clean-up FAILED" -ForegroundColor Red }
    else { Write-Host "[+] Clean-up verified: marker removed from the share" -ForegroundColor Green }
}
