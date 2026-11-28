#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceParent,
    [Parameter(Mandatory)][ValidatePattern('^S-1-[0-9]+(?:-[0-9]+)+$')][string]$OperatorSid,
    [Parameter(Mandatory)][ValidateRange(1, 2147483647)][int]$OperatorSessionId,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$CliSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$DriverSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceRevision
)

$ErrorActionPreference = 'Stop'

function Get-IntakeProcessWindow($Events, $Driver, [string]$UserSid, [int]$SessionId) {
    if (!$Driver.intakeChecksPassed -or $Driver.complete -ne $false -or
        $Driver.processObservation -cne 'requiresSeparateObserver' -or
        $Driver.observer.userSid -cne $UserSid -or $Driver.observer.administratorRoleEnabled -ne $false -or
        $Driver.cliToken.userSid -cne $UserSid -or $Driver.cliToken.isElevated -ne $false -or
        $Driver.cliToken.integrity.level -cne 'medium' -or $Driver.cliToken.tokenType -cne 'primary') {
        throw 'The retained driver result does not identify the expected limited operator context'
    }
    $roots = @($Driver.processControls.firstPid) + @($Driver.cliCommandPids) + @($Driver.processControls.lastPid)
    if ($roots.Count -ne 17 -or @($roots | Sort-Object -Unique).Count -ne 17 -or $roots -contains $null) {
        throw 'Expected 15 distinct intake roots bracketed by two distinct controls'
    }
    $observed = foreach ($rootPid in $roots) {
        $matches = @($Events | Where-Object {
            $_.pid -eq $rootPid -and $_.parentPid -eq $Driver.observer.processId -and
                $_.image -ieq 'aiw.exe' -and $_.userSid -ceq $UserSid -and $_.session -eq $SessionId
        })
        if ($matches.Count -ne 1) { throw "Missing or ambiguous CLI start for PID $rootPid" }
        $matches[0]
    }
    $first = $observed[0].fileTimeUtc
    $last = $observed[-1].fileTimeUtc
    if ($first -ge $last -or @($observed | Where-Object { $_.fileTimeUtc -lt $first -or $_.fileTimeUtc -gt $last }).Count) {
        throw 'Intake process starts fall outside their control window'
    }
    $window = @($Events | Where-Object { $_.fileTimeUtc -ge $first -and $_.fileTimeUtc -le $last })
    $forbidden = @('msiexec.exe', 'tool.exe', 'payload.exe', 'wsb.exe', 'vmwp.exe')
    $unexpected = @($window | Where-Object {
        $_.parentPid -in $roots -or $_.image -in $forbidden -or $_.image -like 'WindowsSandbox*'
    })
    [ordered]@{
        observedCliRoots = @($observed); windowEventCount = $window.Count; unexpectedStarts = $unexpected
    }
}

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
$parent = Get-Item -LiteralPath $EvidenceParent
if ($parent -isnot [IO.DirectoryInfo] -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    @(Get-ChildItem -LiteralPath $parent.FullName -Force).Count -ne 0) {
    throw 'The observer requires a fresh ordinary evidence directory'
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
    complete = $false; stage = 'observer-start'; processEventLoss = 'unmeasured'
    sourceRevision = $SourceRevision; cliSha256 = $CliSha256; driverSha256 = $DriverSha256
    operatorSid = $OperatorSid; operatorSessionId = $OperatorSessionId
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
    $result.stage = 'awaiting-operator'
    [IO.File]::WriteAllText((Join-Path $parent.FullName 'observer-ready.json'), (ConvertTo-Json -InputObject $result -Depth 12))
    $timer.Restart()
    $driver = $null
    do {
        Read-ObserverEvents
        $runs = @(Get-ChildItem -LiteralPath $parent.FullName -Directory -Filter 'intake-51-*')
        if ($runs.Count -gt 1) { throw 'Expected one fresh operator intake run' }
        if ($runs.Count -eq 1) {
            if ($runs[0].Name -cnotmatch '^intake-51-[0-9a-f-]{36}$' -or
                ($runs[0].Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'The operator evidence directory is outside the expected shape'
            }
            $record = Join-Path $runs[0].FullName 'result.json'
            if (Test-Path -LiteralPath $record) {
                $item = Get-Item -LiteralPath $record
                if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    $item.Length -gt 128KB) { throw 'The operator result exceeds its ordinary-file evidence contract' }
                # The operator updates this record in place. Wait for a complete JSON object.
                try { $driver = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json }
                catch { $driver = $null }
                if ($driver.error) { throw "Operator intake failed at $($driver.stage)" }
                if ($driver.intakeChecksPassed) { break }
            }
        }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalMinutes -lt 13)
    if (!$driver.intakeChecksPassed -or $driver.evidenceRoot -cne $runs[0].FullName -or
        $driver.cliSha256 -cne $CliSha256 -or $driver.driverSha256 -cne $DriverSha256 -or
        $driver.sourceRevision -cne $SourceRevision) {
        throw 'The operator did not reach a terminal result with the expected pins'
    }

    Start-Sleep -Seconds 2
    Read-ObserverEvents
    $watcher.Stop()
    $traceActive = $false
    Unregister-Event -SourceIdentifier $subscription
    Read-ObserverEvents
    $result.observer.subscriptionStopped = $true
    $result.stage = 'correlate'
    $result.window = Get-IntakeProcessWindow $events.ToArray() $driver $OperatorSid $OperatorSessionId
    if ($result.window.observedCliRoots[0].fileTimeUtc -le $result.observer.controlEvent.fileTimeUtc) {
        throw 'The operator started before the observer control'
    }
    if ($result.window.unexpectedStarts.Count) { throw 'Unexpected process start in the intake window' }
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
        [IO.File]::WriteAllText((Join-Path $parent.FullName 'separate-process-starts.json'),
            (ConvertTo-Json -InputObject $events.ToArray() -Depth 16))
        [IO.File]::WriteAllText((Join-Path $parent.FullName 'separate-observer-result.json'),
            (ConvertTo-Json -InputObject $result -Depth 16))
    }
}
ConvertTo-Json -InputObject $result -Depth 16
