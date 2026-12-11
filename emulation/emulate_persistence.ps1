$path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$name = "SircamEmulation"
$value = "notepad.exe"
Set-ItemProperty -Path $path -Name $name -Value $value
Write-Host "[+] Key created!" -ForegroundColor Green
Start-Sleep -Seconds 5
Remove-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
Write-Host "[*] Cleanup done."
