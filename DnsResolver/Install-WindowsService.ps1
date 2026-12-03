#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$InstallDirectory,
    [Parameter(Mandatory)][ipaddress]$LanAddress,
    [Parameter(Mandatory)][ValidateRange(1,65535)][int]$DnsPort,
    [Parameter(Mandatory)][ValidateRange(1,65535)][int]$AdminPort
)

$ErrorActionPreference = 'Stop'
$directory = (Resolve-Path -LiteralPath $InstallDirectory).Path
$program = Join-Path $directory 'DnsResolver.exe'
$data = Join-Path $directory 'data'
$account = 'NT SERVICE\DnsFilter'
if (!(Test-Path -LiteralPath $program) -or !(Test-Path -LiteralPath (Join-Path $directory 'coreclr.dll'))) {
    throw 'Use a dedicated directory containing the self-contained folder publish.'
}
if ((Get-Service -Name DnsFilter -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $data)) {
    throw 'The service or its data directory already exists.'
}
if ($LanAddress.Equals([ipaddress]::Any) -or $LanAddress.Equals([ipaddress]::IPv6Any) -or
    [ipaddress]::IsLoopback($LanAddress) -or $DnsPort -eq $AdminPort) {
    throw 'Use a specific LAN address and different DNS and HTTP ports.'
}

function Invoke-Sc([string[]]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32/sc.exe'))
    $start.UseShellExecute = $false
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "Service Control Manager exited with $($process.ExitCode)." }
    }
    finally { $process.Dispose() }
}

$admin = [Net.IPEndPoint]::new($LanAddress, $AdminPort).ToString()
$command = '"{0}" --service' -f $program
Invoke-Sc @('create', 'DnsFilter', 'binPath=', $command, 'start=', 'auto', 'obj=', $account)
icacls.exe $directory /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "${account}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not set access on the installation directory.' }
New-Item -ItemType Directory -Path $data | Out-Null
icacls.exe $data /grant:r "${account}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not set access on the service data directory.' }
@{
    DnsAddresses = @($LanAddress.ToString())
    DnsPort = $DnsPort
    Workers = 8
    AdminAddress = $admin
} | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $data 'listeners.json')

Invoke-Sc @('failure', 'DnsFilter', 'reset=', '86400', 'actions=', 'restart/5000/restart/15000')
Invoke-Sc @('failureflag', 'DnsFilter', '1')
foreach ($rule in @(
    @{Name='DnsFilter DNS UDP'; Protocol='UDP'; Port=$DnsPort},
    @{Name='DnsFilter DNS TCP'; Protocol='TCP'; Port=$DnsPort},
    @{Name='DnsFilter Administration HTTP'; Protocol='TCP'; Port=$AdminPort}
)) {
    $ruleParameters = @{
        DisplayName = $rule.Name
        Direction = 'Inbound'
        Action = 'Allow'
        Program = $program
        LocalAddress = $LanAddress.ToString()
        LocalPort = $rule.Port
        Protocol = $rule.Protocol
        RemoteAddress = 'LocalSubnet'
        Profile = @('Domain', 'Private')
    }
    New-NetFirewallRule @ruleParameters | Out-Null
}
Start-Service -Name DnsFilter
Write-Host "Administration: http://$admin/"
Write-Host "Setup code: $(Join-Path $data 'setup-code.txt')"
