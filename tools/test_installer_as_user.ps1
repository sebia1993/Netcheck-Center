# Exercise the exact downloaded EXEs as a standard user on an ephemeral Windows runner.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Previous,
    [Parameter(Mandatory)][string]$Output
)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:GITHUB_REPOSITORY -ine 'sebia1993/Netcheck-Center' -or
    $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or $PSVersionTable.PSVersion.Major -lt 7 -or
    ![Environment]::Is64BitProcess -or !$IsWindows) {
    throw 'The standard-user installation test runs only in the manual GitHub-hosted Windows workflow.'
}

$repo = Split-Path -Parent $PSScriptRoot
$sha = (git -C $repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $sha -cnotmatch '^[a-f0-9]{40}$' -or $sha -cne $env:GITHUB_SHA) {
    throw 'Installer fixture source does not match this workflow.'
}
$source = Get-Content -LiteralPath (Join-Path $repo 'app.py') -Raw -Encoding utf8
$version = [regex]::Match($source, '(?m)^VERSION\s*=\s*"(\d+\.\d+\.\d+)"').Groups[1].Value
if (!$version) { throw 'Missing candidate release version.' }
$python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
& $python -E -s -B -c 'import win32gui, win32api, win32security, playwright.sync_api'
if ($LASTEXITCODE -ne 0) { throw 'Install requirements-build.txt and requirements-test.txt in the selected Python first.' }

function Read-TestInstaller([string]$File) {
    $path = (Resolve-Path -LiteralPath $File).Path
    $digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $record = (Get-Content -LiteralPath "$path.sha256" -Raw -Encoding ascii).Trim()
    if ($digest -cne $record) { throw 'Installer digest does not match the build.' }
    return @{ File = $path; Digest = $digest }
}

$candidate = Read-TestInstaller $Installer
$baseline = Read-TestInstaller $Previous
if ($baseline.Digest -eq $candidate.Digest) { throw 'The update fixture requires a distinct earlier installer.' }
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if (Test-Path -LiteralPath $outputPath) { throw 'Use a new receipt path for this run.' }

$description = 'Temporary Netcheck Center Windows CI account'
$name = 'NcTest' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$root = Join-Path $env:ProgramData ('NetcheckCenter-CI-' + [Guid]::NewGuid().ToString('N'))
$reports = Join-Path $root 'results'
$tests = Join-Path $root 'tests'
$receipt = Join-Path $reports 'lifecycle.json'
$profileBase = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -Name ProfilesDirectory).ProfilesDirectory
$expectedHome = [IO.Path]::GetFullPath((Join-Path ([Environment]::ExpandEnvironmentVariables($profileBase)) $name))
if ((Test-Path -LiteralPath $expectedHome) -or (Test-Path -LiteralPath $root)) {
    throw 'Refusing to reuse an existing fixture path.'
}

function Remove-TestAccount([string]$SidValue) {
    # Cleanup is bound to the SID issued by this invocation. Never remove a profile by directory alone.
    if ($name -cnotmatch '^NcTest[0-9a-f]{10}$' -or $SidValue -cnotmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') {
        throw 'Invalid fixture identity.'
    }
    $user = Get-LocalUser -Name $name -ErrorAction Stop
    if ($user.SID.Value -cne $SidValue -or $user.Description -cne $description) {
        throw 'Disposable user changed during the test.'
    }
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$SidValue'")
            if (!$profiles.Count) {
                if (Test-Path -LiteralPath $expectedHome) { throw 'Unverified fixture profile remains.' }
                return
            }
            if ($profiles.Count -ne 1 -or $profiles[0].SID -cne $SidValue -or $profiles[0].Special -or
                !$profiles[0].LocalPath -or [IO.Path]::GetFullPath($profiles[0].LocalPath) -ine $expectedHome) {
                throw 'Fixture profile ownership changed.'
            }
            if (!$profiles[0].Loaded) { break }
            Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($profiles[0].Loaded) { throw 'The temporary desktop did not release its profile.' }
        $folder = Get-Item -LiteralPath $expectedHome -Force
        while ($folder) {
            if ($folder -isnot [IO.DirectoryInfo] -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Refusing cleanup of a redirected profile.'
            }
            $folder = $folder.Parent
        }
        Remove-CimInstance -InputObject $profiles[0] -ErrorAction Stop
        if ((Test-Path -LiteralPath $expectedHome) -or (Get-CimInstance Win32_UserProfile -Filter "SID='$SidValue'")) {
            throw 'The Windows profile provider did not remove the disposable profile.'
        }
    } finally {
        Remove-LocalUser -SID $user.SID -ErrorAction Stop
    }
}

$account = $null
$createdRoot = $false
$secret = ConvertTo-SecureString (([Guid]::NewGuid().ToString('N')) + 'aA7!') -AsPlainText -Force
try {
    $account = New-LocalUser -Name $name -Password $secret -Description $description
    $sid = $account.SID.Value
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if (!(Get-LocalGroupMember -Group $users | Where-Object { $_.SID.Value -ceq $sid })) {
        Add-LocalGroupMember -Group $users -Member $account
    }
    New-Item -ItemType Directory -Path $root | Out-Null
    $createdRoot = $true
    & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ("*" + $sid + ':(OI)(CI)RX') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot isolate the fixture inputs.' }
    New-Item -ItemType Directory -Path $reports, $tests | Out-Null
    & icacls.exe $reports /grant:r ("*" + $sid + ':(OI)(CI)M') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot grant receipt access to the fixture account.' }

    foreach ($file in @('windows_installed_lifecycle.py', 'windows_tray_probe.py', 'create_legacy_profile.py')) {
        Copy-Item -LiteralPath (Join-Path $repo "tests\$file") -Destination $tests
    }
    # Only the isolated fixture generator extracts this pinned, historical source.
    $legacy = Join-Path $repo 'legacy-zip-source'
    $oldSha = 'b6709c14d68f7db534431a8370cfccd803188421'
    $archive = Join-Path $tests 'released-source.zip'
    git -C $legacy archive --format=zip -o $archive $oldSha nc app.py
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the v1.9.1 data generator.' }
    $packages = @{ candidate = $candidate; previous = $baseline }
    foreach ($role in $packages.Keys) {
        $folder = Join-Path $root $role
        New-Item -ItemType Directory -Path $folder | Out-Null
        $copy = Join-Path $folder 'NetcheckCenter.exe'
        Copy-Item -LiteralPath $packages[$role].File -Destination $copy
        if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -cne $packages[$role].Digest) {
            throw 'Staged installer identity changed.'
        }
    }

    # Keep the environment block unset. CreateProcessWithLogonW then uses the loaded
    # test profile instead of forwarding runner secrets, HOME or LOCALAPPDATA.
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $python
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.UserName = $name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $secret
    $start.LoadUserProfile = $true
    foreach ($argument in @('-E', '-s', '-B', '-X', 'utf8', (Join-Path $tests 'windows_installed_lifecycle.py'),
            '--installer', (Join-Path $root 'candidate\NetcheckCenter.exe'),
            '--previous', (Join-Path $root 'previous\NetcheckCenter.exe'),
            '--output', $receipt, '--sha', $sha, '--version', $version)) {
        $start.ArgumentList.Add($argument)
    }
    # A secondary logon can see the runner's taskbar without the right to add
    # a notification icon there. Never assume this solely from a failed probe.
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    foreach ($shell in Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session") {
        $owner = Invoke-CimMethod -InputObject $shell -MethodName GetOwnerSid
        if ($owner.ReturnValue -eq 0 -and $owner.Sid -and $owner.Sid -ne $sid) {
            $start.ArgumentList.Add('--foreign-explorer')
            $start.ArgumentList.Add([string]$shell.ProcessId)
        }
    }
    $child = [Diagnostics.Process]::Start($start)
    try {
        if (!$child.WaitForExit(720000)) {
            $child.Kill($true)
            throw 'The disposable-user installation test exceeded 12 minutes.'
        }
        $code = $child.ExitCode
    } finally {
        $child.Dispose()
    }
    $resultFile = Get-Item -LiteralPath $receipt -Force
    if ($resultFile.PSIsContainer -or $resultFile.Length -gt 1MB -or
        ($resultFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid lifecycle receipt.'
    }
    $evidence = Get-Content -LiteralPath $receipt -Raw -Encoding utf8 | ConvertFrom-Json
    Copy-Item -LiteralPath $receipt -Destination $outputPath
    if ($code -ne 0 -or $evidence.ok -isnot [bool] -or !$evidence.ok -or
        $evidence.sha256 -cne $candidate.Digest -or $evidence.commit -cne $sha -or $evidence.version -cne $version) {
        Write-Host ("Last phase {0}, exception {1}, test line {2}" -f $evidence.phase, $evidence.error, ($evidence.line -join ','))
        throw 'The installed candidate did not pass the standard-user lifecycle test.'
    }
    if ($evidence.tray -cne 'verified') {
        if ($evidence.tray -cnotin 'no-shell-interactive-test-required','different-user-shell-interactive-test-required' -or
            $evidence.passed -cnotcontains 'tray-unavailable-notice-and-web-exit') {
            throw 'Missing tray or fallback evidence.'
        }
        Write-Warning 'No own interactive Windows shell. Check packaged tray opening and exit on a desktop.'
    }
    if ($evidence.passed -cnotcontains 'single-ipv4-loopback-only' -or
        $evidence.passed -cnotcontains 'windowed-exes-and-hidden-runtime' -or
        $evidence.passed -cnotcontains 'manual-check-completed-after-browser-exit' -or
        $evidence.passed -cnotcontains 'shared-and-exception-account-import-retention-and-cleanup') {
        throw 'Missing listener, window, browser exit or saved account evidence.'
    }
    if ($evidence.imported_devices -ne 22 -or $evidence.runs.import -ne 3 -or $evidence.runs.upgraded -ne 3 -or
        $evidence.runs.kept -ne 3 -or $null -eq $evidence.runs.cleared -or $evidence.runs.cleared -ne 0 -or
        $evidence.demo_runs[1] -le $evidence.demo_runs[0]) { throw 'Incomplete data retention evidence.' }
    Write-Host "Netcheck Center $version, commit $sha, installer SHA-256 $($candidate.Digest) passed."
} finally {
    $secret.Dispose()
    try {
        if ($account) { Remove-TestAccount $account.SID.Value }
    } finally {
        if ($createdRoot -and (Test-Path -LiteralPath $root)) {
            if ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Fixture directory unexpectedly redirected.'
            }
            Remove-Item -LiteralPath $root -Recurse -Force
        }
    }
}
