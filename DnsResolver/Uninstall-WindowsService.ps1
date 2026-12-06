#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
$service = Get-Service -Name adguard -ErrorAction SilentlyContinue
if ($service) {
    Stop-Service -InputObject $service
    & (Join-Path $env:SystemRoot 'System32/sc.exe') delete adguard
    if ($LASTEXITCODE -ne 0) { throw "Service Control Manager exited with $LASTEXITCODE." }
}

$ruleNames = 'adguard DNS UDP', 'adguard DNS TCP', 'adguard Administration HTTP'
Get-NetFirewallRule -PolicyStore PersistentStore |
    Where-Object { $_.DisplayName -in $ruleNames } |
    Remove-NetFirewallRule

Write-Host 'Uninstall complete. The installation folder and data were kept.'
