# Wrap the installed-profile PyInstaller --onedir payload in a single user-level EXE.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Payload,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$Compiler
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$payloadDir = (Resolve-Path -LiteralPath $Payload).Path
$out = [IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)).FullName
if ($out -eq $payloadDir -or $out.StartsWith("$payloadDir\", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Choose an output directory outside the payload.'
}
$runtime = Get-Content -LiteralPath (Join-Path $root 'nc/desktop_runtime.py') -Raw -Encoding utf8
$product = [regex]::Match($runtime, '(?m)^PRODUCT\s*=\s*"([A-Za-z][A-Za-z0-9]+)"').Groups[1].Value
$productId = [regex]::Match($runtime, '(?m)^APP_ID\s*=\s*"([A-F0-9-]+)"').Groups[1].Value
if (!$product -or ![guid]::ParseExact($productId, 'D')) { throw 'Invalid Windows application identity.' }
$entry = Join-Path $out "$product.exe"
$metadataPath = Join-Path $out "$product.build.json"
foreach ($old in @($entry, "$entry.sha256", $metadataPath)) {
    if (Test-Path -LiteralPath $old -PathType Leaf) { Remove-Item -LiteralPath $old -Force }
}

$program = Join-Path $payloadDir "$product.exe"
$built = Get-Content -LiteralPath (Join-Path $payloadDir '_internal/build-info.json') -Raw | ConvertFrom-Json
$version = [string]$built.version
$commit = [string]$built.commit
if ($version -cnotmatch '^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$' -or
    $commit -cnotmatch '^[a-f0-9]{40}$' -or $built.capabilities.installed_web -isnot [bool] -or
    !$built.capabilities.installed_web) { throw 'Missing installed-profile build identity.' }
$checkout = git -C $root rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $checkout -cne $commit) { throw 'Payload does not match this checkout.' }
foreach ($required in @("$product.exe", '_internal/base_library.zip', '_internal/web/app.js', '_internal/web/index.html')) {
    if (!(Test-Path -LiteralPath (Join-Path $payloadDir $required) -PathType Leaf)) {
        throw "Incomplete installer payload. Missing $required"
    }
}
$unexpected = @(Get-ChildItem -LiteralPath $payloadDir -Force | Where-Object { $_.Name -notin @("$product.exe", '_internal') })
if ($unexpected.Count) { throw 'Use a clean installed-profile build directory without user data or auxiliary files.' }
$unsafe = @(Get-ChildItem -LiteralPath $payloadDir -Force -Recurse | Where-Object {
    ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    ($_.Name -in @('netcheck.sqlite3', 'db.key', 'remote_auth.json', 'netcheck.log'))
})
if ($unsafe.Count) { throw 'The package contains linked or user-owned files.' }
$payloadHash = (Get-FileHash -LiteralPath $program -Algorithm SHA256).Hash
if (!$Compiler) {
    $installed = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($installed) { $Compiler = $installed.Source }
    else { $Compiler = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Inno Setup 6\ISCC.exe' }
}
$Compiler = (Resolve-Path -LiteralPath $Compiler).Path
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path -LiteralPath $csc -PathType Leaf)) { throw 'Windows .NET Framework compiler missing.' }
$icon = (Resolve-Path -LiteralPath (Join-Path $root 'web/icon.ico')).Path
$temp = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ("netcheck-build-" + [guid]::NewGuid().ToString('N')))).FullName
try {
    $marker = Join-Path $temp 'netcheck-installed.json'
    $identity = [ordered]@{
        product = $product; app_id = $productId; version = $version; commit = $commit; executable_sha256 = $payloadHash
    }
    [IO.File]::WriteAllText($marker, ($identity | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
    & $Compiler "/DProduct=$product" "/DProductId=$productId" "/DProductVersion=$version" "/DCommit=$commit" "/DPayload=$payloadDir" "/DAppIcon=$icon" "/DMarker=$marker" "/O$temp" (Join-Path $PSScriptRoot 'windows-installer.iss')
    $inner = Join-Path $temp 'Netcheck-Setup.exe'
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $inner -PathType Leaf)) { throw 'Inno Setup compilation failed.' }
    $setupHash = (Get-FileHash -LiteralPath $inner -Algorithm SHA256).Hash
    $metadata = Join-Path $temp 'BuildInfo.cs'
    @"
using System.Reflection;
[assembly: AssemblyProduct("Netcheck Center")]
[assembly: AssemblyTitle("Netcheck Center")]
[assembly: AssemblyDescription("$commit")]
[assembly: AssemblyVersion("$version.0")]
[assembly: AssemblyFileVersion("$version.0")]
internal static class BuildInfo {
    internal const string Product = "$product";
    internal const string AppId = "$productId";
    internal const string Version = "$version";
    internal const string Commit = "$commit";
    internal const string SetupHash = "$setupHash";
}
"@ | Set-Content -LiteralPath $metadata -Encoding utf8
    $sources = @((Join-Path $PSScriptRoot 'download-launcher.cs'), (Join-Path $PSScriptRoot 'installer-state.cs'), $metadata)
    $flags = @('/nologo', '/codepage:65001', '/platform:x64', '/optimize+', '/r:System.Runtime.Serialization.dll', '/r:System.Xml.dll')
    $policy = Join-Path $temp 'InstallerPolicyTests.exe'
    & $csc @flags /target:exe /main:InstallerPolicyTests "/out:$policy" @sources (Join-Path $PSScriptRoot 'installer-policy-tests.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Installer policy test compilation failed.' }
    & $policy
    if ($LASTEXITCODE -ne 0) { throw 'Installer policy tests failed.' }

    $manifest = Join-Path $PSScriptRoot 'download-launcher.manifest'
    $staged = Join-Path $temp "$product.exe"
    & $csc @flags /target:winexe "/win32manifest:$manifest" "/win32icon:$icon" "/resource:$inner,Netcheck.Setup" "/out:$staged" @sources
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $staged -PathType Leaf)) { throw 'Installer launcher compilation failed.' }
    $identity['sha256'] = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
    $identity | ConvertTo-Json | Set-Content -LiteralPath $metadataPath -Encoding utf8
    $identity.sha256 | Set-Content -LiteralPath "$entry.sha256" -Encoding ascii
    Move-Item -LiteralPath $staged -Destination $entry
    Write-Host "$entry ($version, $commit) SHA-256 $($identity.sha256)"
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
