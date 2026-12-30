# The packaged tests must own TCP 22, just as the submitted UI requests do.
# Only touch an idle inbox OpenSSH service on the disposable Actions VM.
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName='Check')][switch]$Preflight,
    [Parameter(Mandatory, ParameterSetName='Run')][scriptblock]$Test
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:NC_TEST_RUNNER -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
    $env:GITHUB_REPOSITORY -ine 'sebia1993/Netcheck-Center' -or
    $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch') {
    throw 'The port fixture requires the manual GitHub-hosted Windows job.'
}

function Get-IdleSshService {
    $rows = @(Get-NetTCPConnection | Where-Object { $_.LocalPort -eq 22 })
    $listeners = @($rows | Where-Object { $_.State -eq 'Listen' })
    if (!$listeners.Count) { return }
    $sshd = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'sshd'"
    if (!$sshd -or $sshd.State -ne 'Running' -or !$sshd.ProcessId -or
        @($rows | Where-Object { $_.OwningProcess -ne $sshd.ProcessId -or
            $_.State -notin 'Listen','Bound' }).Count) {
        throw 'TCP 22 has another owner or an active connection. No service changed.'
    }
    $process = Get-Process -Id $sshd.ProcessId
    $service = Get-Service -Name sshd
    if ($process.Path -ine (Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe') -or
        !$service.CanStop -or $service.DependentServices.Count -or
        @(Get-Process -Name sshd).Count -ne 1) {
        throw 'TCP 22 is not owned solely by idle Windows OpenSSH. No service changed.'
    }
    return $service
}

$service = Get-IdleSshService
if ($Preflight -and $service) {
    Write-Host 'TCP 22 is held by idle Windows OpenSSH. No change during preflight.'
    return
}
try {
    if ($service) {
        Write-Host 'TCP 22 is held by idle Windows OpenSSH. Temporarily stopping it for the fixture.'
        Stop-Service -InputObject $service -ErrorAction Stop
    }
    # Detect an excluded port before any SSH attempt. Never change reservations or firewall rules.
    $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 22)
    try {
        $probe.ExclusiveAddressUse = $true
        $probe.Start()
    } catch {
        $excluded = netsh.exe interface ipv4 show excludedportrange protocol=tcp |
            Where-Object { $_ -match '^\s*(\d+)\s+(\d+)' -and [int]$Matches[1] -le 22 -and [int]$Matches[2] -ge 22 }
        if ($excluded) { throw 'TCP 22 is excluded by Windows. Reservations left unchanged.' }
        throw
    } finally {
        $probe.Stop()
    }
    Write-Host 'Exclusive loopback TCP 22 probe passed.'
    if (!$Preflight) { & $Test }
} finally {
    if ($service) {
        Start-Service -InputObject $service -ErrorAction Stop
        $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
        Write-Host 'Windows OpenSSH restored to Running.'
    }
}
