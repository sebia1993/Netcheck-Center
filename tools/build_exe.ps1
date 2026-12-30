# Windows EXE 직접 빌드: powershell -ExecutionPolicy Bypass -File .\tools\build_exe.ps1
# CI는 -SkipInstall -BuildOnly로 빌드/검사한 뒤 -PackageOnly로 같은 배포 파일을 만듭니다.
param([switch]$SkipInstall, [switch]$BuildOnly, [switch]$PackageOnly, [string]$ArchivePath = "",
      [switch]$Installed, [string]$PreviousFixtureVersion = "")
$ErrorActionPreference = "Stop"
if ($BuildOnly -and $PackageOnly) { throw "-BuildOnly와 -PackageOnly는 함께 사용할 수 없습니다." }
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$d = Join-Path $root "dist\NetcheckCenter"
if ($Installed -and !$BuildOnly) { throw "설치형 본체는 -BuildOnly와 함께 빌드하세요." }
if ($PreviousFixtureVersion -and (!$Installed -or $env:RUNNER_ENVIRONMENT -ne "github-hosted" -or $PreviousFixtureVersion -cnotmatch '^\d+\.\d+\.\d+$')) {
    throw "이전 설치 시험용 버전은 격리된 Windows 러너에서만 빌드할 수 있습니다."
}
if (-not $ArchivePath) { $ArchivePath = Join-Path $root "dist\NetcheckCenter_windows_$(Get-Date -Format yyyyMMdd).zip" }
$ArchivePath = [IO.Path]::GetFullPath($ArchivePath)
$checksum = "$ArchivePath.sha256"
# 이전 성공 파일이 새 빌드의 결과로 오인되지 않게 먼저 제거합니다.
foreach ($previous in @($ArchivePath, $checksum)) {
    if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Force }
}

if (-not $PackageOnly) {
    if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force }
    if (-not $SkipInstall) {
        python -m pip install -r requirements-build.txt
        if ($LASTEXITCODE -ne 0) { throw "빌드 패키지 설치 실패: 종료 코드 $LASTEXITCODE" }
        python -m pip check
        if ($LASTEXITCODE -ne 0) { throw "빌드 패키지 의존성 확인 실패: 종료 코드 $LASTEXITCODE" }
    }
    $versionMatch = [regex]::Match((Get-Content -LiteralPath app.py -Raw), '(?m)^VERSION\s*=\s*"([^"]+)"')
    if (-not $versionMatch.Success) { throw "app.py에서 VERSION을 읽지 못했습니다." }
    # GitHub PR workflows expose a synthetic merge SHA in GITHUB_SHA.
    # The packaged identity must describe the checked-out source tree.
    $commit = ""
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $commit = git -C $root rev-parse HEAD 2>$null
        if ($LASTEXITCODE -ne 0) { $commit = "" }
    }
    if (-not $commit) { $commit = $env:GITHUB_SHA }
    if (-not $commit) { throw "소스 커밋을 확인할 수 없습니다." }
    $commit = "$commit".Trim()
    if ($commit -notmatch '^[0-9a-fA-F]{40}$') { throw "소스 커밋은 40자리 Git SHA여야 합니다." }
    $version = $versionMatch.Groups[1].Value
    if ($PreviousFixtureVersion) {
        if ([version]$PreviousFixtureVersion -ge [version]$version) { throw "시험용 버전은 후보 버전보다 낮아야 합니다." }
        $version = $PreviousFixtureVersion
    }
    $buildInfo = [ordered]@{
        version = $version
        commit = $commit
        capabilities = @{ demo_credentials_memory_only = $true; installed_web = [bool]$Installed }
    }
    [IO.File]::WriteAllText((Join-Path $root "build-info.json"), ($buildInfo | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
    $entry = if ($Installed) { "installed_entry.py" } else { "app.py" }
    python -m PyInstaller --noconfirm --clean --onedir --windowed `
      --name NetcheckCenter --icon web\icon.ico `
      --add-data "web;web" --add-data "config\config.example.json;config" --add-data "build-info.json;." `
      --hidden-import keyring.backends.Windows --collect-submodules netmiko --collect-submodules qrcode `
      $entry
    if ($LASTEXITCODE -ne 0) { throw "EXE 빌드 실패: 종료 코드 $LASTEXITCODE" }
    if (-not (Test-Path -LiteralPath "$d\NetcheckCenter.exe" -PathType Leaf)) { throw "빌드가 실행 파일을 만들지 않았습니다." }
}
if ($BuildOnly) { Write-Host "EXE 빌드 완료: $d"; exit }

if (-not (Test-Path -LiteralPath "$d\NetcheckCenter.exe" -PathType Leaf)) { throw "배포할 EXE가 없습니다." }
$builtInfoPath = Join-Path $d "_internal\build-info.json"
if (-not (Test-Path -LiteralPath $builtInfoPath -PathType Leaf)) { throw "EXE 리소스에 빌드 정보가 없습니다." }
$builtInfo = Get-Content -LiteralPath $builtInfoPath -Raw | ConvertFrom-Json
if (-not $builtInfo.version -or $builtInfo.commit -notmatch '^[0-9a-fA-F]{40}$') { throw "EXE 빌드 정보가 올바르지 않습니다." }
# 검사에서 생긴 계정·설정·보고서를 압축에서 제외합니다.
foreach ($relative in @("data", "data-demo", "보고서", "config\config.json")) {
    $runtimePath = Join-Path $d $relative
    if (Test-Path -LiteralPath $runtimePath) { Remove-Item -LiteralPath $runtimePath -Recurse -Force }
}
[IO.File]::WriteAllText((Join-Path $d "데모_실행.bat"), "@echo off`r`ncd /d `"%~dp0`"`r`nstart `"`" NetcheckCenter.exe --demo`r`n", [Text.Encoding]::ASCII)
[IO.File]::WriteAllText((Join-Path $d "웹_버전_실행.bat"), "@echo off`r`ncd /d `"%~dp0`"`r`nstart `"`" NetcheckCenter.exe --web`r`n", [Text.Encoding]::ASCII)
Copy-Item -LiteralPath (Join-Path $root "tools\install_autostart.ps1"), (Join-Path $root "tools\verify_windows_task.ps1"), (Join-Path $root "README.md"), $builtInfoPath -Destination $d
Compress-Archive -Force -Path "$d\*" -DestinationPath $ArchivePath
if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf) -or (Get-Item -LiteralPath $ArchivePath).Length -eq 0) { throw "ZIP 파일이 만들어지지 않았습니다." }
(Get-FileHash -Algorithm SHA256 -LiteralPath $ArchivePath).Hash | Out-File -Encoding ascii $checksum
Write-Host "완료: $ArchivePath  (압축을 풀고 NetcheckCenter.exe 실행)"
