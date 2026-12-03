param(
    [Parameter(Mandatory)][string]$Workspace,
    [Parameter(Mandatory)][ValidateSet('win-x64','win-arm64')][string]$Runtime
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Workspace).Path
$package = Join-Path $root "outputs/DnsResolver-trimmed-$Runtime"
if (Test-Path -LiteralPath $package) { throw "Publish to a clean folder. Already exists: $package" }
$env:DOTNET_CLI_HOME = Join-Path $root 'work/dotnet-home'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
dotnet publish (Join-Path $PSScriptRoot 'DnsResolver.csproj') -c Release -r $Runtime --self-contained true `
    --artifacts-path (Join-Path $root 'work/folder-publish') -o $package `
    -p:PublishTrimmed=true -p:TrimMode=full -p:ILLinkTreatWarningsAsErrors=true -p:DebugType=None -p:NuGetAudit=false
if ($LASTEXITCODE -ne 0) { throw 'Self-contained publish failed.' }
