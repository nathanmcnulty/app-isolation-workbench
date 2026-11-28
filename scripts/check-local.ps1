#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Format', 'Provider', 'Cli', 'Platform', 'Workspace', 'Clippy', 'Msrv', 'Governance')]
    [string[]]$Check
)

# AIW runtime contract: stable PowerShell Core >=7.6; no compatibility session.
if ($PSVersionTable.PSEdition -cne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.PreReleaseLabel -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') { throw 'AIW requires stable x64 PowerShell Core 7.6 or later' }
foreach ($aiwNativeModule in @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security','Microsoft.PowerShell.Archive')) { Import-Module (Join-Path $PSHOME ('Modules\'+$aiwNativeModule+'\'+$aiwNativeModule+'.psd1')) -SkipEditionCheck -ErrorAction Stop }
$PSModuleAutoLoadingPreference = 'None'
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count) { throw 'AIW prohibits Windows PowerShell compatibility sessions' }
$PSNativeCommandUseErrorActionPreference = $false
$env:AIW_TEST_PWSH = Join-Path $PSHOME 'pwsh.exe'
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'build-storage.ps1')
$logRoot = Join-Path ([IO.Path]::GetTempPath()) ('aiw-local-checks-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $logRoot | Out-Null
$results = @()
$startedAt = [DateTime]::UtcNow.ToString('o')
$head = $null
$before = @()
$after = @()
Push-Location -LiteralPath $repoRoot
try {
    $head = & git rev-parse HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Cannot identify checkout' }
    $before = @(& git status --porcelain=v1)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read checkout status' }
    foreach ($name in ($Check | Select-Object -Unique)) {
        $program = 'cargo'
        $arguments = switch ($name) {
            Format { @('fmt', '--all', '--check') }
            Provider { @('test', '-p', 'aiw-provider-wsb', '--locked', '--offline') }
            Cli { @('test', '-p', 'aiw-cli', '--locked', '--offline') }
            Platform { @('test', '-p', 'aiw-windows-platform', '--locked', '--offline') }
            Workspace { @('test', '--workspace', '--locked', '--offline') }
            Clippy { @('clippy', '--workspace', '--all-targets', '--locked', '--offline', '--', '-D', 'warnings') }
            Msrv { @('+1.88.0', 'check', '--workspace', '--all-targets', '--locked', '--offline') }
            Governance {
                $program = Join-Path $PSHOME 'pwsh.exe'
                @('-NoProfile', '-NonInteractive', '-File', (Join-Path $PSScriptRoot 'verify.ps1'), '-GovernanceOnly')
            }
        }
        $stdout = Join-Path $logRoot "$name.stdout.log"
        $stderr = Join-Path $logRoot "$name.stderr.log"
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $exitCode = $null
        $failure = $null
        $previousTemp = $env:TEMP
        $previousTmp = $env:TMP
        $testTemp = $null
        $testTempParent = [IO.Path]::GetTempPath()
        $testTempDisposition = $null
        $showOwnerProof = $name -eq 'Workspace' -and $env:GITHUB_ACTIONS -eq 'true'
        try {
            if ($program -eq 'cargo' -and $name -ne 'Format') {
                $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
            }
            if ($program -eq 'cargo' -and $arguments[0] -eq 'test') {
                # Native parent-entry checks are bounded. Unrelated files in a
                # long-lived user TEMP must not determine whether fixtures work.
                # Keep the fixture root short for Win32 APIs without long-path prefixes.
                $candidateTemp = Join-Path $testTempParent ('aiwt-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
                New-Item -ItemType Directory -Path $candidateTemp -ErrorAction Stop | Out-Null
                # Register ownership only after exclusive directory creation succeeds.
                $testTemp = $candidateTemp
                $testTempDisposition = 'preserved'
                $env:TEMP = $testTemp
                $env:TMP = $testTemp
            }
            if ($showOwnerProof) { $arguments += @('--', '--show-output') }
            & $program @arguments 1> $stdout 2> $stderr
            $exitCode = $LASTEXITCODE
            if ($showOwnerProof -and $exitCode -eq 0) {
                $expected = @(
                    'file-msi/intake', 'file-msi/payload', 'file-exe/intake', 'file-exe/payload',
                    'file-msix/intake', 'file-msix/payload', 'portable/intake', 'portable/payload',
                    'workspace/inherited-file', 'mismatch'
                )
                $prefix = 'aiw-owner-context '
                $proofs = @(Get-Content -LiteralPath $stdout | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) })
                $labels = @($proofs | ForEach-Object { $_.Substring($prefix.Length).Split(' ')[0] })
                if ($labels.Count -ne $expected.Count -or @($expected | Where-Object { $_ -cnotin $labels }).Count) {
                    throw 'Hosted workspace tests did not produce the complete owner-context proof'
                }
                $proofs | Write-Host
            }
        } catch { $failure = $_.Exception.Message }
        finally {
            $env:TEMP = $previousTemp
            $env:TMP = $previousTmp
            if ($testTemp -and $null -eq $failure -and $exitCode -eq 0) {
                try {
                    Remove-AiwOwnedTestDirectory -Path $testTemp -Parent $testTempParent
                    $testTempDisposition = 'removed'
                }
                catch { $failure = "$failure Owned test cleanup failed: $($_.Exception.Message)".Trim() }
            }
        }
        $timer.Stop()
        $record = [ordered]@{
            check = $name
            program = $program
            arguments = $arguments
            passed = $null -eq $failure -and $exitCode -eq 0
            exitCode = $exitCode
            seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 2)
            stdout = $stdout
            stderr = $stderr
            testTemp = $testTemp
            testTempRemoved = $testTempDisposition -ceq 'removed'
            testTempDisposition = $testTempDisposition
        }
        if (!$record.passed) {
            $record.failure = $failure
            # Hosted runners are ephemeral: paths alone lose the actual panic
            # after the job exits. Preserve failed-check logs in the job output.
            if ($env:GITHUB_ACTIONS -eq 'true') {
                foreach ($path in @($stderr, $stdout)) {
                    if (Test-Path -LiteralPath $path) {
                        Write-Host "Failed $name log: $path"
                        Get-Content -LiteralPath $path | Write-Host
                    }
                }
            }
            $record.tail = @(foreach ($path in @($stderr, $stdout)) {
                if (Test-Path -LiteralPath $path) {
                    Get-Content -LiteralPath $path -Tail 8 | ForEach-Object { $_.Substring(0, [Math]::Min(300, $_.Length)) }
                }
            })
        }
        $results += $record
        # Persist each result so an interrupted later check does not lose earlier logs.
        ConvertTo-Json -InputObject $results -Depth 5 | Set-Content -LiteralPath (Join-Path $logRoot 'checks.json')
        if (!$record.passed) { break }
    }
    $after = @(& git status --porcelain=v1)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read final checkout status' }
} finally { Pop-Location }
$summary = [ordered]@{
    root = $repoRoot
    head = $head
    startedAtUtc = $startedAt
    finishedAtUtc = [DateTime]::UtcNow.ToString('o')
    statusBefore = $before
    statusAfter = $after
    # Status is diagnostic only, not a content fingerprint or a reusable validation cache.
    requested = $Check
    passed = @($results | Where-Object { !$_.passed }).Count -eq 0
    checks = $results
    logs = $logRoot
}
$json = $summary | ConvertTo-Json -Depth 6
$json | Set-Content -LiteralPath (Join-Path $logRoot 'summary.json')
[ordered]@{
    root = $repoRoot
    head = $head
    passed = $summary.passed
    changedEntriesBefore = $before.Count
    changedEntriesAfter = $after.Count
    checks = @($results | ForEach-Object {
        $brief = [ordered]@{ check = $_.check; passed = $_.passed; exitCode = $_.exitCode; seconds = $_.seconds }
        if ($_.testTempDisposition -ceq 'preserved') { $brief.preservedTestTemp = $_.testTemp }
        if (!$_.passed) { $brief.failure = $_.failure; $brief.tail = $_.tail }
        $brief
    })
    logs = $logRoot
} | ConvertTo-Json -Depth 5
# A terminating error is required for in-process callers such as verify.ps1.
# `exit 1` only sets LASTEXITCODE there, which later native commands can erase.
if (!$summary.passed) { throw 'AIW local checks failed; inspect the emitted summary and log paths' }
