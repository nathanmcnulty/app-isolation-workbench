#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$driver = Join-Path $PSScriptRoot '..\verify-intake-acceptance.ps1'
$tokens = $null
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($driver, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw ($parseErrors | Out-String) }

# Load only the fixed process helpers. The acceptance driver itself is not run.
foreach ($name in 'Stop-OwnedCli', 'Invoke-IntakeCli') {
    $definition = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $false)
    . ([scriptblock]::Create($definition.Extent.Text))
}

$cliPath = Join-Path $PSHOME 'pwsh.exe'
$CliSha256 = (Get-FileHash -LiteralPath $cliPath).Hash.ToLowerInvariant()
$script:observer = $null
$script:cleanupRecord = $null

function Write-Evidence([string]$Name, $Value) {
    if ($Name -ceq 'fault-command' -and $null -eq $Value.exitCode) {
        # An independent handle observes the exit. Only the driver terminates its child.
        $script:observer = [Diagnostics.Process]::GetProcessById($Value.pid)
        $null = $script:observer.SafeHandle
        throw 'injected command evidence write failure after Start'
    }
    if ($Name -ceq 'fault-cleanup') {
        $script:cleanupRecord = $Value
        throw 'injected cleanup evidence write failure'
    }
    throw "Unexpected evidence write $Name"
}

$root = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "aiw-intake-fault-$([guid]::NewGuid())")).FullName
try {
    $failure = $null
    try {
        $null = Invoke-IntakeCli 'fault' @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 10')
    } catch {
        $failure = $_
    }
    if ($failure.Exception.Message -cne 'injected command evidence write failure after Start') {
        throw 'The original post-start failure was lost'
    }
    if (!$script:cleanupRecord.killRequested -or !$script:cleanupRecord.joined -or
        !$failure.Exception.Data['AiwOwnedCliCleanup'].joined -or
        $failure.Exception.Data['AiwOwnedCliCleanupEvidenceError'] -cne 'injected cleanup evidence write failure') {
        throw 'The failure did not preserve the owned process cleanup outcome'
    }
    if ($null -eq $script:observer -or !$script:observer.WaitForExit(1000) -or $script:observer.ExitCode -eq 0) {
        throw 'The inert process did not terminate under driver-owned cleanup'
    }
    [ordered]@{
        passed = $true
        exited = $true
        exitCode = $script:observer.ExitCode
        originalFailurePreserved = $true
        cleanupEvidenceFailurePreserved = $true
    } | ConvertTo-Json -Compress
} finally {
    if ($null -ne $script:observer) {
        try {
            if (!$script:observer.WaitForExit(15000)) { throw 'Inert fault control did not exit within its deadline' }
        } finally {
            $script:observer.Dispose()
        }
    }
    [IO.Directory]::Delete($root)
}
