#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [ValidateRange(30, 780)][int]$DurationSeconds = 120
)

$ErrorActionPreference = 'Stop'

function Read-ObserverEvents {
    foreach ($queued in @(Get-Event -SourceIdentifier $subscription -ErrorAction SilentlyContinue)) {
        if ($events.Count -ge 10000) { throw 'Process observation exceeded its event bound' }
        $native = $queued.SourceEventArgs.NewEvent
        $eventSid = if ($native.Sid.Length -gt 0) {
            [Security.Principal.SecurityIdentifier]::new([byte[]]$native.Sid, 0).Value
        }
        $events.Add([ordered]@{
            pid = [int]$native.ProcessID; parentPid = [int]$native.ParentProcessID; image = [string]$native.ProcessName
            userSid = $eventSid; session = [int]$native.SessionID; fileTimeUtc = [long]$native.TIME_CREATED
        })
        Remove-Event -EventIdentifier $queued.EventIdentifier
    }
}

function Invoke-InertObserverControl {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.ArgumentList.Add('--version')
    $process = [Diagnostics.Process]::Start($start)
    try {
        $null = $process.SafeHandle
        $stdout = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(5000) -or !$stdout.Wait(5000) -or $process.ExitCode -ne 0) {
            throw 'The inert observer control did not complete successfully'
        }
        @{ pid = $process.Id; output = $stdout.Result.Trim() }
    } catch {
        $failure = $_
        try { $process.Kill() } catch { $failure.Exception.Data['ControlKillError'] = $_.Exception.Message }
        try { $failure.Exception.Data['ControlJoined'] = $process.WaitForExit(5000) }
        catch { $failure.Exception.Data['ControlJoinError'] = $_.Exception.Message }
        throw $failure
    } finally {
        $process.Dispose()
    }
}

if (!$IsWindows -or $PSVersionTable.PSVersion.PreReleaseLabel -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'The observer requires stable PowerShell Core 7.6 or later on x64 Windows'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $observerSid = $identity.User.Value
    $observerAdministrator = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
} finally {
    $identity.Dispose()
}
$observerSession = (Get-Process -Id $PID).SessionId
$result = [ordered]@{
    schemaVersion = 'aiw.dev/intake-process-observation/v0alpha1'
    recordType = 'capture'
    complete = $false; stage = 'observer-start'; processEventLoss = 'unmeasured'
    observer = [ordered]@{
        pid = $PID; userSid = $observerSid; sessionId = $observerSession
        administratorRoleEnabled = $observerAdministrator; uacRequested = $false; subscriptionStopped = $false
    }
}
$events = [Collections.Generic.List[object]]::new()
$subscription = "aiw-intake-separate-$([guid]::NewGuid())"
$watcher = $null
$traceActive = $false
try {
    Add-Type -AssemblyName System.Management
    $scope = [Management.ManagementScope]::new('\\.\root\cimv2')
    $query = [Management.WqlEventQuery]::new('SELECT * FROM Win32_ProcessStartTrace')
    $watcher = [Management.ManagementEventWatcher]::new($scope, $query)
    $null = Register-ObjectEvent -InputObject $watcher -EventName EventArrived -SourceIdentifier $subscription
    $watcher.Start()
    $traceActive = $true
    $control = Invoke-InertObserverControl
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        Read-ObserverEvents
        $starts = @($events | Where-Object {
            $_.pid -eq $control.pid -and $_.parentPid -eq $PID -and $_.image -ieq 'pwsh.exe' -and
                $_.userSid -ceq $observerSid -and $_.session -eq $observerSession
        })
        if ($starts.Count -eq 1) { break }
        Start-Sleep -Milliseconds 100
    } while ($timer.ElapsedMilliseconds -lt 5000)
    if ($starts.Count -ne 1) { throw 'The observer did not capture an unambiguous inert control' }

    $result.observer.control = $control
    $result.observer.controlEvent = $starts[0]
    $result.durationSeconds = $DurationSeconds
    $result.stage = 'passive-capture'
    $ready = [ordered]@{
        schemaVersion = $result.schemaVersion
        recordType = 'ready'
        observer = $result.observer
        durationSeconds = $DurationSeconds
    }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $ready -Depth 12 -Compress))
    [Console]::Out.Flush()
    $timer.Restart()
    do {
        Read-ObserverEvents
        Start-Sleep -Milliseconds 100
    } while ($timer.Elapsed.TotalSeconds -lt $DurationSeconds)

    Read-ObserverEvents
    $watcher.Stop()
    $traceActive = $false
    Unregister-Event -SourceIdentifier $subscription
    Read-ObserverEvents
    $result.observer.subscriptionStopped = $true
    $result.stage = 'complete'
    $result.complete = $true
} catch {
    $result.error = $_.Exception.Message
    $result.controlJoined = $_.Exception.Data['ControlJoined']
    $result.controlKillError = $_.Exception.Data['ControlKillError']
    $result.controlJoinError = $_.Exception.Data['ControlJoinError']
    throw
} finally {
    try {
        if ($traceActive) {
            $watcher.Stop()
            $result.observer.subscriptionStopped = $true
            Read-ObserverEvents
        }
    } finally {
        Unregister-Event -SourceIdentifier $subscription -ErrorAction SilentlyContinue
        if ($null -ne $watcher) { $watcher.Dispose() }
        $result.events = $events.ToArray()
        [Console]::Out.WriteLine((ConvertTo-Json -InputObject $result -Depth 16 -Compress))
        [Console]::Out.Flush()
    }
}
