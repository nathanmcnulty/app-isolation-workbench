#Requires -Version 7.6
#Requires -PSEdition Core
# Exercise the unmodified helper in-process; no compiler or provider is invoked.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'build-storage.ps1')
$originalTemp = $env:TEMP
$originalTmp = $env:TMP
$originalTarget = $env:CARGO_TARGET_DIR
$parent = [IO.Path]::GetTempPath()
$owned = Join-Path $parent ('aiwt-' + [guid]::NewGuid().ToString('N').Substring(0,12))
$null = New-Item -ItemType Directory -Path $owned -ErrorAction Stop
function cargo {
    'inert formatter stub; no compiler execution'
    & (Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe') /d /c 'exit /b 101'
}
try {
    $env:TEMP = $owned
    $env:TMP = $owned
    $captured = [Collections.Generic.List[object]]::new()
    $continued = $false
    $threw = $false
    try {
        & (Join-Path $PSScriptRoot 'check-local.ps1') -Check Format | ForEach-Object { $captured.Add($_) }
        $continued = $true
    } catch {
        if ($_.Exception.Message -cne 'AIW local checks failed; inspect the emitted summary and log paths') { throw }
        $threw = $true
    }
    $failure = ($captured -join "`n") | ConvertFrom-Json
    if (-not $threw -or $continued -or $failure.passed -ne $false -or $failure.checks[0].exitCode -ne 101) {
        throw 'A failing local check continued its in-process caller'
    }
    function cargo {
        'inert formatter stub; no compiler execution'
        & (Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe') /d /c 'exit /b 0'
    }
    $captured.Clear()
    & (Join-Path $PSScriptRoot 'check-local.ps1') -Check Format | ForEach-Object { $captured.Add($_) }
    $success = ($captured -join "`n") | ConvertFrom-Json
    if ($success.passed -ne $true -or $success.checks[0].exitCode -ne 0) {
        throw 'A successful local check did not return normally'
    }

    # Exercise the real test TEMP disposition with a compiler-free Cargo stub.
    $env:CARGO_TARGET_DIR = Join-Path $owned 'unused-target'
    $null = New-Item -ItemType Directory -Path $env:CARGO_TARGET_DIR -ErrorAction Stop
    foreach ($stubExit in @(101, 0)) {
        function cargo {
            if ($args[0] -cne 'test' -or $env:TEMP -ceq $owned -or $env:TEMP -cne $env:TMP) {
                throw 'Cargo stub did not receive an invocation-owned test TEMP'
            }
            Set-Content -LiteralPath (Join-Path $env:TEMP 'fixture.txt') -Value 'inert test fixture'
            & (Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe') /d /c "exit /b $stubExit"
        }
        $captured.Clear()
        $threw = $false
        try {
            & (Join-Path $PSScriptRoot 'check-local.ps1') -Check Platform | ForEach-Object { $captured.Add($_) }
        } catch {
            if ($_.Exception.Message -cne 'AIW local checks failed; inspect the emitted summary and log paths') { throw }
            $threw = $true
        }
        $summary = ($captured -join "`n") | ConvertFrom-Json
        $record = (Get-Content -LiteralPath (Join-Path $summary.logs 'summary.json') -Raw | ConvertFrom-Json).checks[0]
        if ($record.exitCode -ne $stubExit -or $env:TEMP -cne $owned -or $env:TMP -cne $owned) {
            throw 'Test exit status or original TEMP/TMP was lost'
        }
        if ($stubExit -ne 0) {
            if (!$threw -or $record.testTempDisposition -cne 'preserved' -or
                $summary.checks[0].preservedTestTemp -cne $record.testTemp -or
                -not (Test-Path -LiteralPath (Join-Path $record.testTemp 'fixture.txt') -PathType Leaf)) {
                throw 'Failed test fixture was not preserved and reported'
            }
        } elseif ($threw -or $record.testTempDisposition -cne 'removed' -or (Test-Path -LiteralPath $record.testTemp)) {
            throw 'Successful test fixture was not removed'
        }
    }
} finally {
    $env:TEMP = $originalTemp
    $env:TMP = $originalTmp
    $env:CARGO_TARGET_DIR = $originalTarget
    Remove-AiwOwnedTestDirectory -Path $owned -Parent $parent
}
[ordered]@{passed=$true;cases=4;compilerCalls=0;providerCalls=0;ownedTempRemoved=(-not (Test-Path -LiteralPath $owned))} | ConvertTo-Json -Compress
