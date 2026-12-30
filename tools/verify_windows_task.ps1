# Verify the packaged application's InteractiveToken task on a logged-in Windows PC.
# No Python, installation, real devices, saved credentials, or production task changes.
# Example: .\verify_windows_task.ps1 -ExePath .\NetcheckCenter.exe
# Exit: 0 = actual scheduled check verified; 2 = fresh SCHED_E_USER_NOT_LOGGED_ON;
#       1 = failed, unknown, or cleanup incomplete. Evidence JSON survives cleanup.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ExePath,
    [ValidateRange(30, 600)][int]$TimeoutSeconds = 120,
    [string]$OutputPath
)
$ErrorActionPreference = "Stop"
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw "This verifier requires Windows 10 or later." }
$sourceExe = (Resolve-Path -LiteralPath $ExePath).Path
if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf)) { throw "EXE not found." }
$sourceRuntime = Join-Path (Split-Path $sourceExe -Parent) "_internal"
if (-not (Test-Path -LiteralPath $sourceRuntime -PathType Container)) { throw "Keep the packaged _internal folder beside the EXE." }
# Older --demo builds could touch the user's Windows credential vault, which
# APPDATA redirection does not isolate. Reject them before creating any probe
# directory/task, loading native helpers, or starting an EXE.
$unsupportedPackage = "Unsupported validation package: memory-only demo credentials capability and valid build identity are required."
$sourceBuildPath = Join-Path $sourceRuntime "build-info.json"
if (-not (Test-Path -LiteralPath $sourceBuildPath -PathType Leaf)) { throw $unsupportedPackage }
try {
    $sourceBuildInfo = Get-Content -LiteralPath $sourceBuildPath -Raw -Encoding UTF8 | ConvertFrom-Json
} catch { throw $unsupportedPackage }
$versionPattern = '\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?\z'
if ($sourceBuildInfo -isnot [pscustomobject] -or
    $sourceBuildInfo.version -isnot [string] -or $sourceBuildInfo.version -notmatch $versionPattern -or
    $sourceBuildInfo.commit -isnot [string] -or $sourceBuildInfo.commit -notmatch '\A[0-9a-fA-F]{40}\z' -or
    $sourceBuildInfo.capabilities -isnot [pscustomobject] -or
    $sourceBuildInfo.capabilities.demo_credentials_memory_only -isnot [bool] -or
    $sourceBuildInfo.capabilities.demo_credentials_memory_only -ne $true) { throw $unsupportedPackage }
$probeId = [Guid]::NewGuid().ToString("N")
$taskName = "NetcheckCenter Validation $probeId"
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) "nc_task_validation_$probeId"
$work = Join-Path $temporaryRoot "NetcheckCenter"
$probeExe = Join-Path $work "NetcheckCenter.exe"
$markerPath = Join-Path $temporaryRoot "child-process.json"
if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location).Path "scheduler-validation-$probeId.json" }
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $OutputPath) { throw "Evidence output already exists; choose a new path: $OutputPath" }
$evidence = [ordered]@{
    outcome = "failed"; reason = "Verification has not completed"; task_name = $taskName
    scope = "Isolated demo EXE, synthetic loopback device, InteractiveToken, LeastPrivilege"
    build = [ordered]@{version=$sourceBuildInfo.version; commit=$sourceBuildInfo.commit; demo_credentials_memory_only=$true}
    production_credentials_tested = $false; bootstrap_verified = $false
    task_removed = $false; temporary_files_removed = $false
}
$createdTask = $false
$folder = $null
$bootstrapProcess = $null
$exitCode = 1

function Get-TaskSnapshot($Task) {
    [ordered]@{
        last_run_time = $Task.LastRunTime.ToUniversalTime().ToString("o")
        last_result = ([long]$Task.LastTaskResult -band [long]4294967295)
        state = [int]$Task.State
        logon_type = [int]$Task.Definition.Principal.LogonType
    }
}

function Read-LogTail([string]$Path, [long]$Offset) {
    if (-not (Test-Path -LiteralPath $Path)) { return "" }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        [void]$stream.Seek($Offset, [IO.SeekOrigin]::Begin)
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8)
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

try {
    # System SQLite reads only the disposable DB's unencrypted run metadata.
    # Windows includes winsqlite3.dll; no dependency download or saved key is used.
    # https://learn.microsoft.com/dotnet/standard/data/sqlite/custom-versions
    if (-not ("NetcheckTaskValidationSqlite" -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
public static class NetcheckTaskValidationSqlite {
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_open_v2(byte[] name, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int length, out IntPtr stmt, IntPtr tail);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_bind_double(IntPtr stmt, int index, double value);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_step(IntPtr stmt);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    private static extern long sqlite3_column_int64(IntPtr stmt, int column);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_finalize(IntPtr stmt);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_close(IntPtr db);
    public static long CompletedAutoRunsSince(string path, double since) {
        IntPtr db = IntPtr.Zero, stmt = IntPtr.Zero;
        try {
            int code = sqlite3_open_v2(Encoding.UTF8.GetBytes(path + "\0"), out db, 1, IntPtr.Zero);
            if (code != 0) throw new Exception("Read-only fixture DB open failed: " + code);
            byte[] sql = Encoding.UTF8.GetBytes("SELECT COUNT(*) FROM runs WHERE trigger='auto' AND started>=? AND finished IS NOT NULL\0");
            code = sqlite3_prepare_v2(db, sql, -1, out stmt, IntPtr.Zero);
            if (code != 0) throw new Exception("Fixture DB query failed: " + code);
            code = sqlite3_bind_double(stmt, 1, since);
            if (code != 0) throw new Exception("Fixture DB timestamp binding failed: " + code);
            code = sqlite3_step(stmt);
            if (code != 100) throw new Exception("Fixture DB row read failed: " + code);
            return sqlite3_column_int64(stmt, 0);
        } finally {
            if (stmt != IntPtr.Zero) sqlite3_finalize(stmt);
            if (db != IntPtr.Zero) sqlite3_close(db);
        }
    }
}
'@
    }
    [void](New-Item -ItemType Directory -Path $work)
    Copy-Item -LiteralPath $sourceExe -Destination $probeExe
    Copy-Item -LiteralPath $sourceRuntime -Destination $work -Recurse
    $demoDir = Join-Path $work "data-demo"
    [void](New-Item -ItemType Directory -Path $demoDir)
    $reportDir = Join-Path $work "reports"
    $db = Join-Path $demoDir "netcheck.sqlite3"
    $log = Join-Path $demoDir "netcheck.log"
    # --demo selects DemoWorld and memory-only credentials. A five-minute interval
    # makes app.py's interval-300 guard due even after the bootstrap check.
    $config = @{
        site_name = "Isolated Task Scheduler validation"
        devices = @(@{id="bb-validation"; role="BB"; name="Synthetic BB"; host="127.0.0.1"; port=1})
        schedule = @{enabled=$true; interval_minutes=5; align_to_clock=$false; background=$true}
        report = @{excel_auto=$true; folder=$reportDir; notify=$false; open_after=$false}
        remote = @{enabled=$false}
    }
    [IO.File]::WriteAllText((Join-Path $demoDir "config.json"), ($config | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))

    # The task uses a child PowerShell only to isolate this EXE's environment.
    # The caller's profile/env/config/vault and production instance remain untouched.
    $quotedRoot = $temporaryRoot.Replace("'", "''")
    $quotedExe = $probeExe.Replace("'", "''")
    $quotedWork = $work.Replace("'", "''")
    $quotedMarker = $markerPath.Replace("'", "''")
    $actionScript = @'
$ErrorActionPreference = 'Stop'
$env:LOCALAPPDATA = Join-Path '__ROOT__' 'LocalAppData'
$env:APPDATA = Join-Path '__ROOT__' 'AppData'
$env:NC_STATE_DIR = Join-Path '__ROOT__' 'State'
$env:NC_NO_DIALOG = '1'
$env:CI = '1'
New-Item -ItemType Directory -Path $env:LOCALAPPDATA, $env:APPDATA, $env:NC_STATE_DIR -Force | Out-Null
$child = Start-Process -FilePath '__EXE__' -ArgumentList '--demo','--auto-check' -WorkingDirectory '__WORK__' -PassThru
[void]$child.Handle
[IO.File]::WriteAllText('__MARKER__', (@{pid=$child.Id} | ConvertTo-Json -Compress))
$child.WaitForExit()
exit $child.ExitCode
'@
    $actionScript = $actionScript.Replace("__ROOT__", $quotedRoot).Replace("__EXE__", $quotedExe).Replace("__WORK__", $quotedWork).Replace("__MARKER__", $quotedMarker)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($actionScript))
    $powershell = (Get-Command powershell.exe -ErrorAction Stop).Source
    $arguments = "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $encoded"

    # Bootstrap is explicitly a direct check, not proof of Scheduler execution.
    $bootstrapAt = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    $bootstrapProcess = Start-Process -FilePath $powershell -ArgumentList $arguments -WorkingDirectory $work -WindowStyle Hidden -PassThru
    [void]$bootstrapProcess.Handle
    if (-not $bootstrapProcess.WaitForExit($TimeoutSeconds * 1000)) { throw "The isolated direct bootstrap timed out." }
    if ($bootstrapProcess.ExitCode -ne 0) { throw "The isolated direct bootstrap failed: $($bootstrapProcess.ExitCode)" }
    if ([NetcheckTaskValidationSqlite]::CompletedAutoRunsSince($db, $bootstrapAt) -ne 1) { throw "Bootstrap did not create one completed auto run." }
    $reportsBefore = @(Get-ChildItem -LiteralPath $reportDir -Filter "*.xlsx" -File).Name
    if ($reportsBefore.Count -ne 1) { throw "Bootstrap did not create one workbook." }
    $logOffset = (Get-Item -LiteralPath $log).Length
    $evidence.bootstrap_verified = $true

    $commandXml = [Security.SecurityElement]::Escape($powershell)
    $argumentsXml = [Security.SecurityElement]::Escape($arguments)
    $workXml = [Security.SecurityElement]::Escape($work)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $limit = $TimeoutSeconds + 30
    # On-demand only: no recurring trigger can survive an interrupted verifier.
    # Same security semantics as nc/wintask.py; never switch to S4U or SYSTEM.
    $xml = @"
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Disposable NetcheckCenter validation $probeId</Description></RegistrationInfo>
  <Triggers />
  <Principals><Principal id="Author"><UserId>$sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><ExecutionTimeLimit>PT${limit}S</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>$commandXml</Command><Arguments>$argumentsXml</Arguments><WorkingDirectory>$workXml</WorkingDirectory></Exec></Actions>
</Task>
"@
    $service = New-Object -ComObject "Schedule.Service"
    $service.Connect()
    $folder = $service.GetFolder("\")
    # TASK_CREATE=2 rejects an existing name; no /F, update flag, or production name.
    $registered = $folder.RegisterTask($taskName, $xml, 2, $null, $null, 3, $null)
    $createdTask = $true
    $before = Get-TaskSnapshot $registered
    if ($before.logon_type -ne 3) { throw "Registered task is not InteractiveToken." }
    $evidence.scheduler_before = $before
    $requestedAt = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    $evidence.requested_at_utc = [DateTimeOffset]::UtcNow.ToString("o")
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = (Get-Command schtasks.exe -ErrorAction Stop).Source
    $startInfo.Arguments = "/Run /TN `"$taskName`""
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $request = [Diagnostics.Process]::Start($startInfo)
    $evidence.run_request_output = $request.StandardOutput.ReadToEnd() + $request.StandardError.ReadToEnd()
    $request.WaitForExit()
    $evidence.run_request_returncode = $request.ExitCode
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $after = Get-TaskSnapshot ($folder.GetTask($taskName))
        $freshTime = $after.last_run_time -gt $before.last_run_time
        $freshResult = $after.last_result -ne $before.last_result
        $logDelta = Read-LogTail $log $logOffset
        $autoRows = [NetcheckTaskValidationSqlite]::CompletedAutoRunsSince($db, $requestedAt)
        $newReports = @(Get-ChildItem -LiteralPath $reportDir -Filter "*.xlsx" -File | Where-Object { $_.Name -notin $reportsBefore })
        $completion = $logDelta.Contains("[작업 스케줄러] 점검 완료")
        $noSession = $after.last_result -eq [Convert]::ToUInt32("80041320", 16) -and ($freshTime -or $freshResult)
        $finished = $after.state -notin @(2, 4)
        if ($finished -and ($noSession -or ($freshTime -and $completion))) { break }
        Start-Sleep -Milliseconds 500
    } while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    $evidence.scheduler_after = $after
    $evidence.last_result_hex = "0x{0:X8}" -f $after.last_result
    $evidence.new_auto_rows = $autoRows
    $evidence.new_reports = @($newReports | ForEach-Object { $_.Name })
    $evidence.completion_log = $completion
    $evidence.log_delta = $logDelta
    if ($after.logon_type -ne 3) { throw "The task's InteractiveToken principal changed during verification." }
    if ($finished -and $noSession -and $autoRows -eq 0 -and $newReports.Count -eq 0 -and -not $logDelta.Contains("[작업 스케줄러]")) {
        $evidence.outcome = "blocked_no_session"
        $evidence.reason = "Fresh 0x80041320 SCHED_E_USER_NOT_LOGGED_ON: InteractiveToken requires an existing interactive session. Actual scheduled execution is unverified."
        $exitCode = 2
    } elseif ($request.ExitCode -eq 0 -and $finished -and $freshTime -and $after.last_result -eq 0 -and $autoRows -eq 1 -and $newReports.Count -eq 1 -and $completion) {
        $evidence.outcome = "completed"
        $evidence.reason = "Actual scheduled demo check verified: fresh LastRunTime, result 0, completed auto DB row, workbook, and completion log."
        $exitCode = 0
    } else {
        throw "Actual scheduled execution failed or remains unverified; inspect Scheduler status and fresh output in this evidence file."
    }
} catch {
    $evidence.outcome = "failed"
    $evidence.reason = $_.Exception.Message
    $exitCode = 1
} finally {
    try {
        if ($createdTask) {
            $owned = $folder.GetTask($taskName)
            if ($owned.State -in @(2, 4)) { $owned.Stop(0) }
            $folder.DeleteTask($taskName, 0)
        }
        $evidence.task_removed = $true
    } catch { $evidence.task_cleanup_error = $_.Exception.Message; $exitCode = 1 }
    try {
        if ($bootstrapProcess -and -not $bootstrapProcess.HasExited) { $bootstrapProcess.Kill(); $bootstrapProcess.WaitForExit() }
        if (Test-Path -LiteralPath $markerPath) {
            $childId = [int](Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json).pid
            $childProcess = Get-Process -Id $childId -ErrorAction SilentlyContinue
            if ($childProcess -and $childProcess.Path -eq $probeExe) {
                $childProcess.Kill()
                $childProcess.WaitForExit()
            }
        }
        if (Test-Path -LiteralPath $temporaryRoot) { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force }
        $evidence.temporary_files_removed = $true
    } catch { $evidence.file_cleanup_error = $_.Exception.Message; $exitCode = 1 }
}
if (-not $evidence.task_removed -or -not $evidence.temporary_files_removed) {
    $evidence.outcome = "failed"
    $evidence.reason = "Verification cleanup was incomplete; inspect the cleanup error in this evidence file."
}
$json = $evidence | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($OutputPath, $json, [Text.UTF8Encoding]::new($false))
Write-Output $json
Write-Host "Evidence: $OutputPath"
exit $exitCode
