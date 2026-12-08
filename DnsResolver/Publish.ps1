param(
    [Parameter(Mandatory)][string]$Destination
)

$ErrorActionPreference = 'Stop'
$provider = $null
$drive = $null
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $Destination, [ref]$provider, [ref]$drive)
if ($provider.Name -ne 'FileSystem') { throw 'Use a local folder or a UNC share path.' }
$target = [IO.Path]::GetFullPath($target)
$runtime = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { 'win-x64' }
    'Arm64' { 'win-arm64' }
    default { throw 'Publishing requires x64 or ARM64 Windows.' }
}

$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'DnsResolver.csproj')).ProviderPath
$stagingRoot = [IO.Directory]::CreateDirectory((Join-Path (Split-Path -Parent $project) 'obj')).FullName
if ((Get-Item -LiteralPath $stagingRoot).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Use a local checkout with a regular obj directory.'
}
$stage = (New-Item -ItemType Directory -Path (Join-Path $stagingRoot ('DnsResolver-publish-' + [guid]::NewGuid().ToString('N')))).FullName
$package = Join-Path $stage 'publish'

try {
    dotnet publish $project -c Release -r $runtime --self-contained false --artifacts-path (Join-Path $stage 'build') `
        -o $package -p:DebugType=None -p:NuGetAudit=false
    if ($LASTEXITCODE -ne 0) { throw 'Build failed before copying any files.' }

    $directory = [IO.Directory]::CreateDirectory($target).FullName
    $root = [IO.Path]::GetPathRoot($directory)
    if ($directory.Length -gt $root.Length) { $directory = $directory.TrimEnd('\', '/') }
    xcopy.exe (Join-Path $package '*') $directory /D /Y /I /E
    if ($LASTEXITCODE -ne 0) { throw "Copy to $directory failed (xcopy exit code $LASTEXITCODE)." }
    Write-Host "Published DNS Filter to $directory"
}
finally {
    $resolved = Get-Item -LiteralPath $stage
    if ($resolved.Parent.FullName -eq $stagingRoot -and
        $resolved.Name -match '^DnsResolver-publish-[0-9a-f]{32}$' -and
        !($resolved.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $resolved.FullName -Recurse -Force
    }
}
