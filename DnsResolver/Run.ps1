param (
    [Parameter(Mandatory)][string]$Workspace,
    [Parameter(Mandatory)][ValidateRange(1,60)][int]$Seconds,
    [Parameter(Mandatory)][ValidateRange(1,64)][int]$Workers
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Workspace).ProviderPath
$work = Join-Path $root 'work'
$filter = Join-Path $work 'inputs/filter.txt'
$run = Join-Path $work ('resolver-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $run | Out-Null

$env:DOTNET_CLI_HOME = Join-Path $work 'dotnet-home'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$artifacts = Join-Path $work 'build'

foreach ($project in @($PSScriptRoot, (Join-Path $PSScriptRoot '../DnsBaseline'))) {
    dotnet build $project -c Release --artifacts-path $artifacts -p:NuGetAudit=false
    if ($LASTEXITCODE -ne 0) { throw "Build failed for $project." }
}

$dll = Join-Path $artifacts 'bin/DnsResolver/release/adguard.dll'
$server = Start-Process -FilePath dotnet -ArgumentList @(
    ('"{0}"' -f $dll), 15353, 15354, $Workers, ('"{0}"' -f $filter)
) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $run 'stdout.log') -RedirectStandardError (Join-Path $run 'stderr.log')
try {
    $harness = Join-Path $artifacts 'bin/DnsBaseline/release/DnsBaseline.dll'
    $csv = Join-Path $run 'results.csv'
    dotnet $harness 15353 15354 $server.Id $Seconds $filter | Tee-Object -FilePath $csv
    if ($LASTEXITCODE -ne 0) { throw "Benchmark failed. See $run." }
    Write-Host "Results: $csv"
}
finally {
    if (!$server.HasExited) { Stop-Process -Id $server.Id }
    $server.Dispose()
}
