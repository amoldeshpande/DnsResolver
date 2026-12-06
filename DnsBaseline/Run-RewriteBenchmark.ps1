param(
    [Parameter(Mandatory)][string]$Workspace,
    [Parameter(Mandatory)][string]$ResolverExecutable,
    [Parameter(Mandatory)][ValidateRange(1,60)][int]$Seconds
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Workspace).ProviderPath
$program = (Resolve-Path -LiteralPath $ResolverExecutable).ProviderPath
$work = Join-Path $root 'work'
$filter = Join-Path $work 'inputs/filter.txt'
$run = Join-Path $work ('active-rewrite-benchmark-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $run | Out-Null
@{DnsAddresses=@('127.0.0.1');DnsPort=15353;Workers=8;AdminAddress='127.0.0.1:18053'} |
    ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $run 'listeners.json')
$rules = @(
    '||ip.rewrite-benchmark.example^$dnsrewrite=192.0.2.44',
    '||alias.rewrite-benchmark.example^$dnsrewrite=target.rewrite-benchmark.example',
    '||nxdomain.rewrite-benchmark.example^$dnsrewrite=NXDOMAIN',
    '||refused.rewrite-benchmark.example^$dnsrewrite=REFUSED;;',
    '||empty.rewrite-benchmark.example^$dnsrewrite=NOERROR;;'
) -join [Environment]::NewLine
@{Settings=@{Upstream='127.0.0.1:15354';CustomRules=$rules};
    Lists=@(@{Id=[guid]::NewGuid();Url='https://benchmark.example/filter.txt';Enabled=$true;
        Allowlist=$false;Updated=[DateTimeOffset]::UtcNow;Rules=(Get-Content -Raw $filter)});
    Salt=$null;Password=$null} |
    ConvertTo-Json -Compress | Set-Content -Encoding utf8 (Join-Path $run 'state.json')

$env:DOTNET_CLI_HOME = Join-Path $work 'dotnet-home'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$artifacts = Join-Path $work 'active-rewrite-benchmark-build'
dotnet build $PSScriptRoot -m:1 -c Release --artifacts-path $artifacts -p:NuGetAudit=false
if ($LASTEXITCODE -ne 0) { throw 'Benchmark build failed.' }

$server = Start-Process -FilePath $program -ArgumentList @('--serve',('"{0}"' -f $run)) -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $run 'stdout.log') -RedirectStandardError (Join-Path $run 'stderr.log')
try {
    $harness = Join-Path $artifacts 'bin/DnsBaseline/release/DnsBaseline.dll'
    dotnet $harness 15353 15354 $server.Id $Seconds $filter rewrites |
        Tee-Object -FilePath (Join-Path $run 'results.csv')
    if ($LASTEXITCODE -ne 0) { throw "Rewrite benchmark failed. See $run." }
    Write-Host "Results: $run"
}
finally {
    if (!$server.HasExited) { Stop-Process -Id $server.Id }
    $server.Dispose()
}
