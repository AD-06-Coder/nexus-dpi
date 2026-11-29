# Emergency helper to restore Windows User Proxy settings if a process was killed forcefully.
$RepoRoot = Split-Path -Parent $PSScriptRoot
$BackupFile = Join-Path $RepoRoot "backend\proxy_wininet_backup.json"
$RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

if (Test-Path $BackupFile) {
    $saved = Get-Content $BackupFile -Raw | ConvertFrom-Json
    Set-ItemProperty -Path $RegPath -Name ProxyEnable -Value ([int]$saved.proxy_enable)
    if ($saved.proxy_server) {
        Set-ItemProperty -Path $RegPath -Name ProxyServer -Value ([string]$saved.proxy_server)
    } else {
        Remove-ItemProperty -Path $RegPath -Name ProxyServer -ErrorAction SilentlyContinue
    }
    if ($saved.proxy_override) {
        Set-ItemProperty -Path $RegPath -Name ProxyOverride -Value ([string]$saved.proxy_override)
    } else {
        Remove-ItemProperty -Path $RegPath -Name ProxyOverride -ErrorAction SilentlyContinue
    }
    Remove-Item $BackupFile -Force -ErrorAction SilentlyContinue
    Write-Host "Restored Windows proxy settings from backup."
} else {
    Set-ItemProperty -Path $RegPath -Name ProxyEnable -Value 0
    Write-Host "No backup file found; disabled Windows ProxyEnable=0."
}
