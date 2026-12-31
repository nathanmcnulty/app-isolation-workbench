#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [switch]$GovernanceOnly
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
Push-Location -LiteralPath $repoRoot

try {
    $requiredFiles = @(
        'LICENSE',
        'CONTRIBUTING.md',
        'SECURITY.md',
        'README.md',
        'docs\ARCHITECTURE.md',
        'docs\ROADMAP.md',
        'docs\REPOSITORY-SCOPE.md',
        'docs\THREAT-MODEL.md',
        '.github\workflows\ci.yml',
        '.github\pull_request_template.md',
        '.github\ISSUE_TEMPLATE\config.yml'
    )

    foreach ($relativePath in $requiredFiles) {
        $path = Join-Path $repoRoot $relativePath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Required governance file is missing: $relativePath"
        }
    }

    $licenseText = Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'LICENSE')
    if ($licenseText -notmatch 'This is free and unencumbered software released into the public domain\.' -or $licenseText -notmatch 'https://unlicense\.org/') {
        throw 'LICENSE does not contain the Unlicense text'
    }
    foreach ($manifest in @('Cargo.toml', 'gui/Cargo.toml')) {
        if ((Get-Content -Raw -LiteralPath (Join-Path $repoRoot $manifest)) -notmatch '(?m)^license = "Unlicense"\r?$') {
            throw "Project license metadata differs: $manifest"
        }
    }
    & (Join-Path $PSScriptRoot 'verify-repository-content.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-repository-content.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-assessment-distribution.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-assessment-distribution-assembly.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-assessment-distribution-inventory.ps1') | ConvertFrom-Json | Out-Null

    $readmeText = Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'README.md')
    foreach ($requiredTerm in @('Workbench', 'alpha', 'experimental', 'Windows 11 24H2', 'no automatic telemetry')) {
        if ($readmeText -notmatch [regex]::Escape($requiredTerm)) {
            throw "README.md is missing required product-status term: $requiredTerm"
        }
    }

    $workflows = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot '.github\workflows') -File | Where-Object Extension -In @('.yml', '.yaml'))
    $actionCount = 0
    foreach ($workflow in $workflows) {
        $workflowText = Get-Content -Raw -LiteralPath $workflow.FullName
        $workflowUses = [regex]::Matches($workflowText, '(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)')
        foreach ($match in $workflowUses) {
            if ($match.Groups[1].Value -notmatch '@[0-9a-fA-F]{40}$') {
                throw "GitHub Actions must be pinned to a full commit SHA in $($workflow.Name): $($match.Groups[1].Value)"
            }
            $actionCount++
        }
    }
    if ($actionCount -eq 0) {
        throw 'Repository workflows do not declare a pinned action'
    }

    & (Join-Path $PSScriptRoot 'test-powershell-runtime-policy.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'vm-msix/tests/test-powershell-runtime.ps1') | ConvertFrom-Json | Out-Null

    if ($GovernanceOnly) {
        Write-Host 'AIW governance-file verification passed.' -ForegroundColor Green
        return
    }

    & (Join-Path $PSScriptRoot 'test-hosted-bootstrap-shell.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-build-storage.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-build-assessment-logs.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-build-cache-measurement.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-assessment-tool-measurement-scope.ps1') | ConvertFrom-Json | Out-Null
    & (Join-Path $PSScriptRoot 'test-local-check-failure.ps1') | ConvertFrom-Json | Out-Null
    if ($IsWindows) {
        & (Join-Path $PSScriptRoot 'test-aiw-pair.ps1')
    }

    cargo fmt --all --check
    if ($LASTEXITCODE -ne 0) { throw 'cargo fmt failed' }

    $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
    cargo clippy --workspace --all-targets --locked -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'cargo clippy failed' }

    & (Join-Path $PSScriptRoot 'check-local.ps1') -Check Workspace
    # check-local is an in-process script: its terminating error is authoritative.

    & (Join-Path $PSScriptRoot 'test-preview-package-verifier.ps1')

    $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
    cargo run --quiet --locked -p aiw-cli -- project validate --path .\examples\minimal.aiw.yaml | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'example project validation failed' }

    $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
    cargo run --quiet --locked -p aiw-cli -- provider compile-msi-scenario --project .\examples\notepad-plus-plus-msi.aiw.yaml --scenario install-launch-close | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'typed MSI scenario compilation failed' }

    $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
    cargo run --quiet --locked -p aiw-cli -- provider compile-bambu-scenario --project .\examples\bambu-studio-info.json --scenario local-file-info | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'typed Bambu scenario compilation failed' }

    $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
    cargo run --quiet --locked -p aiw-cli -- model-pack validate --path .\examples\model-pack.json | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'example model-pack validation failed' }

    $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
    cargo run --quiet --locked -p aiw-cli -- analyst validate --report .\examples\analyst-report.json --evidence-log .\examples\analyst-evidence.jsonl --model-pack .\examples\model-pack.json | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'example analyst report validation failed' }

    cargo run --quiet --locked -p aiw-cli -- schema project | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'project schema generation failed' }

    cargo run --quiet --locked -p aiw-cli -- probe host | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'host probe failed' }

    cargo run --quiet --locked -p aiw-cli -- probe token | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'token probe failed' }

    cargo run --quiet --locked -p aiw-cli -- provider mxc --plan .\examples\mxc-golden-probe-plan.json | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'MXC plan generation failed' }

    cargo run --quiet --locked -p aiw-cli -- provider mxc-probe --binary C:\AIW\MXC\wxc-exec.exe | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'MXC probe plan generation failed' }

    $bundleManifestPath = Join-Path ([IO.Path]::GetTempPath()) "aiw-bundle-$([guid]::NewGuid()).json"
    try {
        $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
        $bundleJson = cargo run --quiet --locked -p aiw-cli -- bundle build --root . --spec .\examples\assessment-bundle-spec.json
        if ($LASTEXITCODE -ne 0) { throw 'assessment bundle build failed' }
        $bundleJson | ConvertFrom-Json | Out-Null
        [IO.File]::WriteAllText(
            $bundleManifestPath,
            ($bundleJson -join [Environment]::NewLine),
            [Text.UTF8Encoding]::new($false)
        )
        cargo run --quiet --locked -p aiw-cli -- bundle verify --root . --manifest $bundleManifestPath | ConvertFrom-Json | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'assessment bundle verification failed' }
    }
    finally {
        Remove-Item -LiteralPath $bundleManifestPath -Force -ErrorAction SilentlyContinue
    }

    $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
    cargo run --quiet --locked -p aiw-cli -- canary evaluate --plan .\examples\canary-plan.json --observations .\examples\canary-observations.json --evidence-log .\examples\canary-evidence.jsonl | ConvertFrom-Json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'canary evaluation failed' }

    foreach ($schemaKind in @(
        'compiled-msi-scenario',
        'msi-scenario-compilation',
        'compiled-bambu-scenario',
        'bambu-scenario-compilation',
        'msi-application-token',
        'msi-runtime-context',
        'msi-registry',
        'msi-failed-snapshots',
        'msi-product-registration',
        'wsb-msi-assessment-report',
        'wsb-msi-report-set-input',
        'wsb-report-set-input',
        'wsb-report-set',
        'wsb-msi-report-set',
        'application-file-authority',
        'application-file-import-receipt',
        'application-file-import-verification',
        'portable-directory-import-receipt',
        'portable-directory-import-verification',
        'application-inspection',
        'portable-directory-authority',
        'portable-content-manifest',
        'assessment-bundle-manifest',
        'assessment-bundle-spec',
        'assessment-bundle-verification',
        'canary-observation-set',
        'canary-plan',
        'canary-report',
        'analyst-report',
        'analyst-report-validation',
        'token-evidence',
        'run-plan-v0alpha1',
        'run-plan-v0alpha2',
        'run-plan-v0alpha3',
        'run-plan-v0alpha4',
        'imported-msi-guest-request',
        'imported-msi-scenario-result',
        'wsb-approved-execution',
        'workspace-binding-evidence',
        'wsb-golden-probe-start',
        'wsb-golden-probe-execution',
        'wsb-preparation-receipt',
        'wsb-preparation-result',
        'wsb-planning-import-receipt',
        'wsb-planning-import-result',
        'wsb-revocation-record',
        'windows-sandbox-plan',
        'windows-sandbox-cli-lifecycle-plan',
        'windows-sandbox-completion-expectation',
        'windows-sandbox-completion-receipt',
        'windows-sandbox-completion-verification',
        'wsb-session-transaction',
        'mxc-golden-probe-plan'
    )) {
        cargo run --quiet --locked -p aiw-cli -- schema $schemaKind | ConvertFrom-Json | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "schema generation failed: $schemaKind" }
    }

    Write-Host 'AIW local verification passed.' -ForegroundColor Green
}
finally {
    Pop-Location
}
