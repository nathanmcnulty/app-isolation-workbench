#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName='Inventory')][string]$RepositoryRoot,
    [Parameter(Mandatory, ParameterSetName='Inventory')][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceRevision,
    [Parameter(Mandatory, ParameterSetName='SelfTest')][switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $false
$target = 'x86_64-pc-windows-msvc'
$utf8 = [Text.UTF8Encoding]::new($false, $true)

function Sort-Text([string[]]$Values) {
    $unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($value in $Values) { $null = $unique.Add($value) }
    $sorted = [string[]]@($unique)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $sorted
}
function Hash-Bytes([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Read-Lock([string]$Text) {
    $checksums = @{}
    foreach ($section in ($Text -split '(?m)^\[\[package\]\]\r?$')) {
        $fields = @{}
        foreach ($match in [regex]::Matches($section, '(?m)^(name|version|source|checksum) = "([^"]+)"\r?$')) {
            $fields[$match.Groups[1].Value] = $match.Groups[2].Value
        }
        if ($fields.ContainsKey('source') -and $fields.ContainsKey('checksum')) {
            if ($fields.checksum -cnotmatch '^[a-f0-9]{64}$') { throw 'Unexpected registry checksum in Cargo.lock' }
            $key = "$($fields.name) $($fields.version)|$($fields.source)"
            if ($checksums.ContainsKey($key)) { throw 'Duplicate registry package in Cargo.lock' }
            $checksums[$key] = $fields.checksum
        }
    }
    $checksums
}
function Read-TreeLine([string]$Line) {
    if (-not $Line.Trim()) { return }
    $parts = ($Line -replace '\s+\(\*\)$','') -split '\|', 3
    $match = [regex]::Match($parts[0], '^([a-zA-Z0-9_-]+) v([^ ]+)(?: \(.*\))?$')
    if ($parts.Count -ne 3 -or -not $match.Success) { throw 'Unexpected cargo tree row' }
    [pscustomobject]@{ key=("$($match.Groups[1].Value) $($match.Groups[2].Value)"); features=$parts[2].Trim() }
}
function Invoke-CargoText([string[]]$Arguments) {
    $result = & cargo @Arguments | Out-String
    if ($LASTEXITCODE -ne 0) { throw "Cargo notice inventory command failed (exit $LASTEXITCODE)" }
    $result
}
function Read-OrdinaryText([string]$Root, [string]$Relative, [long]$MaximumBytes = 1MB) {
    $path = [IO.Path]::GetFullPath([IO.Path]::Combine($Root, $Relative))
    if (-not $path.StartsWith($Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Notice path leaves its source package' }
    $current = $path
    while (-not $current.Equals($Root, [StringComparison]::OrdinalIgnoreCase)) {
        if ([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected notice refused' }
        $current = [IO.Path]::GetDirectoryName($current)
    }
    if ([IO.File]::GetAttributes($Root) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected source package refused' }
    if ([IO.FileInfo]::new($path).Length -gt $MaximumBytes) { throw 'Notice text exceeds its read bound' }
    $bytes = [IO.File]::ReadAllBytes($path)
    [pscustomobject]@{ sha256=(Hash-Bytes $bytes); text=$utf8.GetString($bytes) }
}
function Find-LicenseFiles([string]$Root, [string]$Declared) {
    if ([IO.File]::GetAttributes($Root) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected source package refused' }
    $options = [IO.EnumerationOptions]::new()
    $options.RecurseSubdirectories = $true
    $options.AttributesToSkip = [IO.FileAttributes]::ReparsePoint
    $options.IgnoreInaccessible = $false
    $found = [Collections.Generic.List[string]]::new()
    foreach ($path in [IO.Directory]::EnumerateFiles($Root,'*',$options)) {
        $relative = [IO.Path]::GetRelativePath($Root,$path)
        if ([IO.Path]::GetFileName($path) -match '^(licen[cs]e|notice|copyright|copying|unlicense|third[-_ ]party|authors)([-_. ].*)?$' -or $relative -match '(^|[\\/])licenses?[\\/]') {
            $found.Add($relative)
        }
    }
    if ($Declared) {
        $declaredPath = [IO.Path]::GetFullPath([IO.Path]::Combine($Root,$Declared))
        if (-not $declaredPath.StartsWith($Root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Declared license leaves package directory' }
        $found.Add([IO.Path]::GetRelativePath($Root,$declaredPath))
    }
    Sort-Text $found.ToArray()
}
if ($SelfTest) {
    $hash = 'a' * 64
    $lock = @('[[package]]','name = "test"','version = "0.1.0"','source = "registry+https://github.com/rust-lang/crates.io-index"',('checksum = "'+$hash+'"')) -join [char]10
    if ((Read-Lock $lock)['test 0.1.0|registry+https://github.com/rust-lang/crates.io-index'] -cne $hash) { throw 'Lock parser failed' }
    $row = Read-TreeLine 'test v0.1.0 (proc-macro)|MIT|feature (*)'
    if ($row.key -cne 'test 0.1.0' -or $row.features -cne 'feature') { throw 'Tree parser failed' }
    if ((@(Sort-Text @('z','a','z','A')) -join ',') -cne 'A,a,z') { throw 'Ordinal deduplication failed' }
    try { Read-TreeLine 'unexpected row' | Out-Null; throw 'Invalid row was accepted' }
    catch { if ($_.Exception.Message -eq 'Invalid row was accepted') { throw } }
    'Third-party notice parser and deterministic order controls passed.'
    return
}

$root = [IO.Path]::GetFullPath($RepositoryRoot)
function Assert-NoticeSource {
    $head = (& git --no-optional-locks -C $root rev-parse HEAD | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $head -cne $SourceRevision) { throw 'Notice source revision does not match checkout' }
    $changes = & git --no-optional-locks -C $root status --porcelain=v1 --untracked-files=no
    if ($LASTEXITCODE -ne 0 -or $changes) { throw 'Notice source checkout has tracked changes' }
}
Assert-NoticeSource
$overrides = Get-Content -LiteralPath (Join-Path $root 'packaging\desktop\dependency-notice-overrides.json') -Raw | ConvertFrom-Json -Depth 20
$unresolved = [Collections.Generic.List[string]]::new()
$release = @(
    @{ label='CLI + MSIX worker'; manifest='Cargo.toml'; packages=@('-p','aiw-cli','-p','aiw-msix-worker'); toolchain=@('+stable') },
    @{ label='Guest agent'; manifest='Cargo.toml'; packages=@('-p','aiw-guest-agent'); toolchain=@() },
    @{ label='Desktop'; manifest='gui\Cargo.toml'; packages=@(); toolchain=@('+stable') }
)
$records = @{}
$blocks = @{}
$lockHashes = @{}
$toolVersions = [Collections.Generic.List[string]]::new()
function Add-Notice([string]$Digest,[string]$Text) {
    if ($blocks.ContainsKey($Digest) -and $blocks[$Digest] -cne $Text) { throw 'Notice digest collision' }
    $blocks[$Digest] = $Text
}

Push-Location -LiteralPath $root
try {
    foreach ($selection in $release) {
        $toolchain = [string[]]$selection.toolchain
        $manifest = Join-Path $root $selection.manifest
        $lock = Join-Path ([IO.Path]::GetDirectoryName($manifest)) 'Cargo.lock'
        $lockHashes[$selection.manifest] = Hash-Bytes ([IO.File]::ReadAllBytes($lock))
        $checksums = Read-Lock ([IO.File]::ReadAllText($lock))
        $toolVersions.Add($selection.label + ': ' + (Invoke-CargoText ($toolchain + @('--version'))).Trim())
        # Metadata locates source packages; the selected trees, not the
        # entire workspace metadata graph, define the release inventory.
        $metadata = Invoke-CargoText ($toolchain + @('metadata','--locked','--offline','--format-version','1','--filter-platform',$target,'--manifest-path',$manifest)) | ConvertFrom-Json -Depth 100
        $byName = @{}
        foreach ($package in $metadata.packages) {
            $name = "$($package.name) $($package.version)"
            if (-not $byName.ContainsKey($name)) { $byName[$name] = @() }
            $byName[$name] += $package
        }
        foreach ($kind in @('runtime','normal+build')) {
            $edges = if ($kind -eq 'runtime') { 'normal,no-proc-macro' } else { 'normal,build' }
            $arguments = $toolchain + @('tree','--locked','--offline','--target',$target,'--manifest-path',$manifest,'--edges',$edges,'--prefix','none','--format','{p}|{l}|{f}') + [string[]]$selection.packages
            foreach ($line in ((Invoke-CargoText $arguments) -split '\r?\n')) {
                $row = Read-TreeLine $line
                if ($null -eq $row) { continue }
                if (-not $byName.ContainsKey($row.key) -or $byName[$row.key].Count -ne 1) { throw "Ambiguous metadata package: $($row.key)" }
                $package = $byName[$row.key][0]
                if ($null -eq $package.source) {
                    if ($package.name -notlike 'aiw-*') { $unresolved.Add("Unreviewed local dependency: $($row.key)") }
                    continue
                }
                $id = "$($row.key)|$($package.source)"
                if (-not $records.ContainsKey($id)) {
                    $records[$id] = @{
                        key=$row.key; source=$package.source; license=[string]$package.license
                        root=[IO.Path]::GetDirectoryName($package.manifest_path); declared=[string]$package.license_file
                        checksum=$checksums[$id]; runtime=[Collections.Generic.List[string]]::new()
                        build=[Collections.Generic.List[string]]::new(); references=[Collections.Generic.List[string]]::new()
                    }
                }
                $record = $records[$id]
                if (-not $checksums.ContainsKey($id) -or $record.checksum -cne $checksums[$id]) { $unresolved.Add("Missing or inconsistent package lock checksum: $($row.key)") }
                if ($kind -eq 'runtime') { $record.runtime.Add("$($selection.label) [$($row.features)]") }
                else { $record.build.Add("$($selection.label) [$($row.features)]") }
            }
        }
    }
    $versionInfo = [Collections.Generic.List[string]]::new()
    foreach ($toolchain in @('', '+stable')) {
        $arguments = [string[]]@(if ($toolchain) { $toolchain })
        $version = & rustc @arguments -Vv | Out-String
        if ($LASTEXITCODE) { throw 'Rust toolchain version unavailable' }
        $toolchainLabel = if ($toolchain) { $toolchain } else { 'default' }
        $versionInfo.Add("Rust $toolchainLabel" + [char]10 + $version.Trim())
        $sysroot = (& rustc @arguments --print sysroot | Out-String).Trim()
        if ($LASTEXITCODE) { throw 'Rust sysroot unavailable' }
        $docs = Join-Path $sysroot 'share\doc\rust'
        try {
            $copyright = Read-OrdinaryText $docs 'COPYRIGHT-library.html' 4MB
            Add-Notice $copyright.sha256 $copyright.text
            $versionInfo.Add("Rust library copyright inventory (original HTML retained): $($copyright.sha256)")
            $licenseDirectory = Join-Path $docs 'licenses'
            foreach ($file in (Sort-Text @([IO.Directory]::EnumerateFiles($licenseDirectory,'*.txt') | ForEach-Object {[IO.Path]::GetFileName($_)}))) {
                $license = Read-OrdinaryText $docs ('licenses\' + $file)
                Add-Notice $license.sha256 $license.text
                $versionInfo.Add("Rust installed supplementary license text (reference, not linkage evidence) $file SHA-256 $($license.sha256)")
            }
        } catch { $unresolved.Add("Rust library notice files unavailable for '$toolchain' toolchain") }
    }

    foreach ($id in (Sort-Text @($records.Keys))) {
        $record = $records[$id]
        if ($record.runtime.Count -eq 0) { continue }
        if ($record.source -cne 'registry+https://github.com/rust-lang/crates.io-index') {
            $unresolved.Add("Non-crates.io runtime source requires review: $($record.key)")
            continue
        }
        if (-not $record.license) { $unresolved.Add("Missing declared license expression: $($record.key)") }
        try {
            foreach ($file in @(Find-LicenseFiles $record.root $record.declared)) {
                try {
                    $notice = Read-OrdinaryText $record.root $file
                    Add-Notice $notice.sha256 $notice.text
                    $record.references.Add("$($file.Replace('\','/')) SHA-256 $($notice.sha256)")
                } catch { $unresolved.Add("Unreadable notice: $($record.key) / $file") }
            }
        } catch { $unresolved.Add("Cannot enumerate notices: $($record.key)") }
        foreach ($override in $overrides.packageNotices) {
            if ($record.key -cin $override.packages) {
                $digest = Hash-Bytes ($utf8.GetBytes($override.text))
                Add-Notice $digest $override.text
                $record.references.Add("$($override.name): $($override.source) SHA-256 $digest")
            }
        }
        if ($record.references.Count -eq 0) { $unresolved.Add("No notice text found: $($record.key)") }
        $sourceNotice = @($overrides.sourceNotices | Where-Object {$_.package -ceq $record.key})
        if ($record.license -match 'MPL|GPL|LGPL|AGPL|EUPL|CDDL|SSPL' -and $sourceNotice.Count -eq 0) {
            $unresolved.Add("Review source obligations for $($record.key) ($($record.license))")
        }
        foreach ($notice in $sourceNotice) {
            if ($record.checksum -cne $notice.checksum) { $unresolved.Add("Source notice checksum differs: $($record.key)") }
            # The cached archive is source-acquisition evidence, not proof
            # of a fresh network download. Keep the public source URL visible.
            $registryIndex = [IO.Directory]::GetParent($record.root)
            $registry = $registryIndex.Parent.Parent
            $cache = Join-Path $registry.FullName ('cache\' + $registryIndex.Name + '\' + ($record.key.Replace(' ','-')) + '.crate')
            $archive = 'local cache not observed'
            if (Test-Path -LiteralPath $cache -PathType Leaf) {
                $archive = if ((Get-FileHash -LiteralPath $cache -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $notice.checksum) { 'local source archive SHA-256 matches' } else { 'local source archive SHA-256 differs' }
                if ($archive -eq 'local source archive SHA-256 differs') { $unresolved.Add("Cached source archive differs: $($record.key)") }
            }
            $record.references.Add("Source under $($notice.license): $($notice.source) ; exact registry archive $($notice.archive) (SHA-256 $($notice.checksum); $archive); license $($notice.licenseSource). Verify recipient access before public distribution.")
        }
        $component = @($overrides.components | Where-Object {$_.trigger -ceq $record.key})
        if ($record.key -match '^(webview2-com-sys|tauri|tauri-plugin-dialog|tauri-plugin-fs) ' -and $component.Count -eq 0) {
            $unresolved.Add("Review updated embedded native/JS asset for $($record.key)")
        }
        foreach ($asset in $component) {
            $actual = $null
            try { $actual = (Get-FileHash -LiteralPath (Join-Path $record.root $asset.file) -Algorithm SHA256).Hash.ToLowerInvariant() } catch {}
            if ($actual -cne $asset.expectedSha256) { $unresolved.Add("Embedded asset identity differs or absent: $($asset.name)") }
            $digest = Hash-Bytes ($utf8.GetBytes($asset.text))
            Add-Notice $digest $asset.text
            $record.references.Add("$($asset.name) ; selected asset SHA-256 $actual ; notice $($asset.source) SHA-256 $digest ; $($asset.note)")
        }
    }
} finally { Pop-Location }
Assert-NoticeSource

# A Cargo graph cannot identify actual selected SDK/MSVC libraries or
# establish redistribution rights. Candidate generation is not a legal conclusion.
$unresolved.Add('MSVC/UCRT: all release invocations request +crt-static; exact linked library/toolset provenance and applicable Microsoft redistribution terms still require review.')
$unresolved.Add('This is a resolved dependency and notice inventory, not proof of which symbols or generated code were linked, or of all legal obligations.')
$lines = [Collections.Generic.List[string]]::new()
$lines.Add('AIW candidate third-party notices (publication review outstanding)')
$lines.Add("Source revision: $SourceRevision")
$lines.Add("Target: $target; release defaults; -C target-feature=+crt-static")
$lines.Add('The Unlicense covers original AIW code/assets only. These texts identify other applicable terms. Windows, SDK tools, PowerShell and WebView2 Runtime are separately acquired; embedded native loader and CRT are distinct.')
foreach ($key in (Sort-Text @($lockHashes.Keys))) { $lines.Add("Lock $key SHA-256 $($lockHashes[$key])") }
$lines.AddRange($toolVersions.ToArray())
$lines.AddRange($versionInfo.ToArray())
$lines.Add('')
$lines.Add('RUNTIME-GRAPH INVENTORY (normal edges excluding proc-macro traversal; not a linker map)')
foreach ($id in (Sort-Text @($records.Keys))) {
    $record = $records[$id]
    if ($record.runtime.Count -eq 0) { continue }
    $lines.Add("=== $($record.key) | $($record.license) | $($record.source) | registry SHA-256 $($record.checksum)")
    foreach ($entry in (Sort-Text $record.runtime.ToArray())) { $lines.Add("  $entry") }
    foreach ($entry in (Sort-Text $record.references.ToArray())) { $lines.Add("  $entry") }
}
$lines.Add('')
$lines.Add('BUILD / PROC-MACRO INVENTORY (normal+build graph; dev excluded; generated output may require separate attribution)')
foreach ($id in (Sort-Text @($records.Keys))) {
    $record = $records[$id]
    if ($record.runtime.Count -eq 0) {
        $lines.Add("$($record.key) | $($record.license) | $($record.source) | registry SHA-256 $($record.checksum) | $((Sort-Text $record.build.ToArray()) -join '; ')")
    }
}
$lines.Add('')
$lines.Add('REVIEW REMAINING')
foreach ($entry in (Sort-Text $unresolved.ToArray())) { $lines.Add("- $entry") }
$lines.Add('Microsoft guidance: https://learn.microsoft.com/en-us/cpp/c-runtime-library/crt-library-features ; https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files ; https://visualstudio.microsoft.com/license-terms/')
$lines.Add('')
$lines.Add('LICENSE AND NOTICE TEXTS (deduplicated by SHA-256; references above)')
foreach ($digest in (Sort-Text @($blocks.Keys))) {
    $lines.Add("----- SHA-256 $digest -----")
    $lines.Add($blocks[$digest])
    $lines.Add('')
}
[pscustomobject]@{
    text=($lines -join [char]10)
    runtimePackages=@($records.Values | Where-Object {$_.runtime.Count -gt 0}).Count
    buildOnlyPackages=@($records.Values | Where-Object {$_.runtime.Count -eq 0}).Count
    unresolved=@(Sort-Text $unresolved.ToArray())
}
