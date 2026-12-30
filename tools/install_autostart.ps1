# Windows 로그인 시 점검 센터를 자동으로 켭니다(시작프로그램 바로가기).
#   powershell -ExecutionPolicy Bypass -File .\tools\install_autostart.ps1          등록
#   powershell -ExecutionPolicy Bypass -File .\tools\install_autostart.ps1 -Remove  해제
#   powershell -ExecutionPolicy Bypass -File .\install_autostart.ps1 -Check         대상 확인(JSON, 등록하지 않음)
param([switch]$Remove, [switch]$Check)
$ErrorActionPreference = "Stop"
if ($Remove -and $Check) { throw "-Remove와 -Check는 함께 사용할 수 없습니다." }
$lnk = Join-Path ([Environment]::GetFolderPath("Startup")) "무선망 통합 점검.lnk"
if ($Remove) { Remove-Item $lnk -ErrorAction SilentlyContinue; Write-Host "자동 시작을 해제했습니다."; exit }

# 배포본은 스크립트와 EXE가 같은 폴더, 소스는 tools 폴더의 한 단계 위에 app.py가 있습니다.
$root = $PSScriptRoot
$exe = Join-Path $root "NetcheckCenter.exe"
$packaged = Test-Path -LiteralPath $exe -PathType Leaf
if ($packaged) {
    $target = $exe
    $arguments = "--minimized"
} else {
    $root = Split-Path $PSScriptRoot -Parent
    $app = Join-Path $root "app.py"
    if (-not (Test-Path -LiteralPath $app -PathType Leaf)) { throw "NetcheckCenter.exe 또는 app.py를 찾지 못했습니다." }
    $target = (Get-Command pythonw.exe -ErrorAction Stop).Source
    $arguments = "`"$app`" --minimized"
}
if ($Check) {
    [ordered]@{ target = $target; arguments = $arguments; working_directory = $root; packaged = [bool]$packaged } | ConvertTo-Json -Compress
    exit
}
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut($lnk)
$s.TargetPath = $target
$s.Arguments = $arguments
$s.WorkingDirectory = $root
$s.WindowStyle = 1
$s.Save()
Write-Host "등록했습니다: $lnk"
Write-Host "다음 로그인부터 최소화된 상태로 켜집니다. 작업 표시줄에서 창을 열면 됩니다."
