param(
    [Parameter(Mandatory)][string]$Workspace,
    [Parameter(Mandatory)][ValidateRange(1,60)][int]$Seconds
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Workspace).ProviderPath
$work = Join-Path $root 'work'
$exe = Join-Path $work 'AdGuardHome/AdGuardHome.exe'
$filter = Join-Path $work 'inputs/filter.txt'
$run = Join-Path $work ('baseline-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $run 'data/filters') | Out-Null
xcopy $filter (Join-Path $run 'data/filters') /Y /I /E | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not copy the filter snapshot.' }
Move-Item -LiteralPath (Join-Path $run 'data/filters/filter.txt') -Destination (Join-Path $run 'data/filters/1.txt')
@"
schema_version: 35
http:
  address: 127.0.0.1:18053
dns:
  bind_hosts: [127.0.0.1]
  port: 15353
  upstream_dns: ['127.0.0.1:15354']
  bootstrap_dns: []
  fallback_dns: []
  use_private_ptr_resolvers: false
  edns_client_subnet:
    enabled: false
  ratelimit: 0
  cache_enabled: true
  cache_size: 4194304
filtering:
  protection_enabled: true
  filtering_enabled: true
  blocking_mode: nxdomain
  filters_update_interval: 24
filters:
  - enabled: true
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
    name: AdGuard DNS filter
    id: 1
clients:
  runtime_sources:
    whois: false
    rdns: false
    dhcp: false
dhcp:
  enabled: false
querylog:
  enabled: true
  file_enabled: false
  size_memory: 1000
statistics:
  enabled: true
"@ | Set-Content -Encoding ascii (Join-Path $run 'AdGuardHome.yaml')

$env:DOTNET_CLI_HOME = Join-Path $work 'dotnet-home'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$artifacts = Join-Path $work 'build'
dotnet build $PSScriptRoot -c Release --artifacts-path $artifacts -p:NuGetAudit=false
if ($LASTEXITCODE -ne 0) { throw 'Benchmark build failed.' }

$server = Start-Process -FilePath $exe -WorkingDirectory $run -ArgumentList @('--no-check-update', '--no-permcheck', '--web-addr', '127.0.0.1:18053', '--work-dir', ('"{0}"' -f $run), '--config', ('"{0}"' -f (Join-Path $run 'AdGuardHome.yaml'))) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $run 'stdout.log') -RedirectStandardError (Join-Path $run 'stderr.log')
try {
    $dll = Join-Path $artifacts 'bin/DnsBaseline/release/DnsBaseline.dll'
    $csv = Join-Path $run 'results.csv'
    dotnet $dll 15353 15354 $server.Id $Seconds $filter | Tee-Object -FilePath $csv
    if ($LASTEXITCODE -ne 0) { throw "Benchmark failed. See $run." }
    Write-Host "Results: $csv"
}
finally {
    if (!$server.HasExited) { Stop-Process -Id $server.Id }
    $server.Dispose()
}



