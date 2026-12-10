#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$InstallDirectory,
    [ipaddress]$LanAddress,
    [ValidateRange(1,65535)][int]$DnsPort,
    [ValidateRange(1,65535)][int]$AdminPort,
    [ValidateNotNullOrEmpty()][string]$PublishDirectory
)

$ErrorActionPreference = 'Stop'
if (!$PSBoundParameters.ContainsKey('DnsPort')) { $DnsPort = 53 }
if (!$PSBoundParameters.ContainsKey('AdminPort')) { $AdminPort = 18053 }
$provider = $null
$drive = $null
$directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $InstallDirectory, [ref]$provider, [ref]$drive)
if ($provider.Name -ne 'FileSystem') { throw 'Use a local installation folder.' }
$directory = [IO.Path]::GetFullPath($directory)
$root = [IO.Path]::GetPathRoot($directory)
if ($directory.TrimEnd('\') -eq $root.TrimEnd('\') -or $root.StartsWith('\\') -or
    [IO.DriveInfo]::new($root).DriveType -eq 'Network') {
    throw 'Use a dedicated installation folder on a local drive.'
}
$directory = $directory.TrimEnd('\')
if (Test-Path -LiteralPath $directory) {
    $installItem = Get-Item -LiteralPath $directory -Force
    if (!$installItem.PSIsContainer -or ($installItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The installation path must be a regular local directory, not a file or directory link.'
    }
}
$program = Join-Path $directory 'adguard.exe'
$data = Join-Path $directory 'data'
$account = 'NT AUTHORITY\LocalService'
$source = $directory
if ($PSBoundParameters.ContainsKey('PublishDirectory')) {
    $publishPath = Resolve-Path -LiteralPath $PublishDirectory
    if ($publishPath.Provider.Name -ne 'FileSystem') { throw 'Use a local publish folder or a UNC share path.' }
    $source = [IO.Path]::GetFullPath($publishPath.ProviderPath)
    if ($source.Length -gt [IO.Path]::GetPathRoot($source).Length) { $source = $source.TrimEnd('\') }
}
if (!(Test-Path -LiteralPath (Join-Path $source 'adguard.exe') -PathType Leaf) -or
    !(Test-Path -LiteralPath (Join-Path $source 'adguard.dll') -PathType Leaf) -or
    !(Test-Path -LiteralPath (Join-Path $source 'adguard.runtimeconfig.json') -PathType Leaf) -or
    !(Test-Path -LiteralPath (Join-Path $source 'adguard.deps.json') -PathType Leaf) -or
    (Test-Path -LiteralPath (Join-Path $source 'coreclr.dll'))) {
    throw 'Use a clean directory containing the framework-dependent folder publish. The host needs the .NET 10 ASP.NET Core Runtime.'
}
$existingService = Get-Service -Name adguard -ErrorAction SilentlyContinue
$existingData = Test-Path -LiteralPath $data
if ($existingData) {
    $dataItem = Get-Item -LiteralPath $data -Force
    if (!$dataItem.PSIsContainer -or ($dataItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The data path must be a regular directory inside the installation folder.'
    }
}
if ($source -ne $directory -and
    ((Test-Path -LiteralPath (Join-Path $source 'data')) -or
     (Test-Path -LiteralPath (Join-Path $directory 'coreclr.dll')))) {
    throw 'Use a publish folder without a data directory and a clean framework-dependent installation folder.'
}

if (!$PSBoundParameters.ContainsKey('LanAddress')) {
    $addresses = @(Get-NetIPConfiguration |
        Where-Object { $_.NetAdapter.Status -eq 'Up' } |
        ForEach-Object { $_.IPv4Address } |
        Where-Object { $_.AddressState -eq 'Preferred' -and !$_.SkipAsSource } |
        ForEach-Object { $_.IPAddress } |
        Where-Object { $_ -and $_ -notmatch '^(0\.|127\.|169\.254\.)' } |
        Sort-Object -Unique)
    if ($addresses.Count -eq 0) {
        throw 'No usable LAN IPv4 address found. Pass -LanAddress with the address to use.'
    }
    if ($addresses.Count -eq 1) {
        $LanAddress = [ipaddress]$addresses[0]
    } else {
        Write-Host 'Several LAN IPv4 addresses were found.'
        for ($index = 0; $index -lt $addresses.Count; $index++) {
            Write-Host ('  {0}. {1}' -f ($index + 1), $addresses[$index])
        }
        $answer = Read-Host 'Choose the LAN address number'
        $selection = 0
        if (![int]::TryParse($answer, [ref]$selection) -or $selection -lt 1 -or $selection -gt $addresses.Count) {
            throw 'Choose one of the listed numbers or pass -LanAddress with the address to use.'
        }
        $LanAddress = [ipaddress]$addresses[$selection - 1]
    }
}

if ($LanAddress.Equals([ipaddress]::Any) -or $LanAddress.Equals([ipaddress]::IPv6Any) -or
    [ipaddress]::IsLoopback($LanAddress) -or $DnsPort -eq $AdminPort) {
    throw 'Use a specific LAN address and different DNS and HTTP ports.'
}

function Invoke-Sc([string]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32/sc.exe'))
    $start.UseShellExecute = $false
    $start.Arguments = $Arguments
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "Service Control Manager exited with $($process.ExitCode)." }
    }
    finally { $process.Dispose() }
}

$admin = [Net.IPEndPoint]::new($LanAddress, $AdminPort).ToString()
$createArguments = 'create adguard binPath= "\"{0}\" --service" start= auto obj= "{1}"' -f $program, $account
$configArguments = 'config adguard binPath= "\"{0}\" --service" start= auto obj= "{1}"' -f $program, $account
if ($existingService -and $existingService.Status -ne 'Stopped') {
    Stop-Service -InputObject $existingService -Force
    $existingService.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
}
if ($source -ne $directory) {
    $null = [IO.Directory]::CreateDirectory($directory)
    xcopy.exe (Join-Path $source '*') $directory /D /Y /I /E
    if ($LASTEXITCODE -ne 0) { throw "Copy to $directory failed (xcopy exit code $LASTEXITCODE)." }
}
if ($existingService) { Invoke-Sc $configArguments } else { Invoke-Sc $createArguments }
if ($existingData) {
    Remove-Item -LiteralPath $data -Recurse -Force
}
icacls.exe $directory /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not set access on the installation directory.' }
$null = [IO.Directory]::CreateDirectory($data)
icacls.exe $data /grant:r '*S-1-5-19:(OI)(CI)M' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not set access on the service data directory.' }
$listeners = @{
    DnsAddresses = @($LanAddress.ToString())
    DnsPort = $DnsPort
    Workers = 8
    AdminAddress = $admin
} | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $data 'listeners.json'), $listeners)

Invoke-Sc 'failure adguard reset= 86400 actions= restart/5000/restart/15000'
Invoke-Sc 'failureflag adguard 1'
$ruleNames = 'adguard DNS UDP', 'adguard DNS TCP', 'adguard Administration HTTP'
Get-NetFirewallRule -PolicyStore PersistentStore |
    Where-Object { $_.DisplayName -in $ruleNames } |
    Remove-NetFirewallRule
foreach ($rule in @(
    @{Name='adguard DNS UDP'; Protocol='UDP'; Port=$DnsPort},
    @{Name='adguard DNS TCP'; Protocol='TCP'; Port=$DnsPort},
    @{Name='adguard Administration HTTP'; Protocol='TCP'; Port=$AdminPort}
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
Start-Service -Name adguard
$readyUrl = "http://$admin/api/setup"
$deadline = [DateTime]::UtcNow.AddSeconds(30)
for (;;) {
    try {
        $response = Invoke-WebRequest -Uri $readyUrl -UseBasicParsing -TimeoutSec 2
        if ($response.StatusCode -eq 200) { break }
    } catch { }
    if ([DateTime]::UtcNow -ge $deadline) {
        throw "The dashboard did not become ready. Check $(Join-Path $data 'startup-error.txt') and the service log."
    }
    Start-Sleep -Milliseconds 250
}
Write-Host "Administration: http://$admin/"
Write-Host "Setup code: $(Join-Path $data 'setup-code.txt')"
