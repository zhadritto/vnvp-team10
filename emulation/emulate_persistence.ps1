# VNVP Team 10 - SAFE emulation of SirCam Run-key persistence (T1547.001)
# Benign: writes a Run value that starts notepad.exe, waits, then always removes it.
# Expected trace: Sysmon Event ID 13 (RuleName T1060,RunKey) -> Sigma rules/sigma/rule1.yml
# Run only inside the isolated lab VM.

$path  = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$name  = "SircamEmulation"
$value = "notepad.exe"

try {
    Write-Host "[*] Creating Run value $name = $value"
    Set-ItemProperty -Path $path -Name $name -Value $value
    Write-Host "[+] Value created. Check Sysmon Event ID 13."
    Start-Sleep -Seconds 5
}
finally {
    Write-Host "[*] Cleaning up..."
    Remove-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
    if (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue) {
        Write-Host "[-] Clean-up FAILED: value still present" -ForegroundColor Red
    } else {
        Write-Host "[+] Clean-up verified: value removed" -ForegroundColor Green
    }
}
