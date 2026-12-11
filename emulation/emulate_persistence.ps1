$path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$name = "SircamEmulation"
$value = "notepad.exe"

try {
    Write-Host "[*] Creating Run key..."
    Set-ItemProperty -Path $path -Name $name -Value $value
    Write-Host "[+] Key created! Check Sysmon Event ID 13."
    Start-Sleep -Seconds 5
} finally {
    Write-Host "[*] Cleaning up..."
    Remove-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
    Write-Host "[+] Cleanup done."
}
