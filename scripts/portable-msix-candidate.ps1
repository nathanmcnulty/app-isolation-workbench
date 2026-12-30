#Requires -Version 7.6
#Requires -PSEdition Core
# Resolve only validated local directory handles. This expands custom short
# names as well as ordinary aliases, and refuses a DOS drive whose root maps
# to a different directory (for example SUBST) before checking descendants.
function Get-AiwExistingLocalDirectoryPath([string]$Path) {
    $location = Get-AiwLocalDirectoryParts $Path
    if (-not ('AiwMsixDirectoryPath' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class AiwMsixDirectoryPath {
 [StructLayout(LayoutKind.Sequential)] struct Tag { public uint Attributes, ReparseTag; }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern SafeFileHandle CreateFileW(string p,uint a,uint s,IntPtr sa,uint d,uint f,IntPtr t);
 [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int kind,out Tag tag,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder path,uint size,uint flags);
 public static SafeFileHandle Open(string p) {
    var h=CreateFileW(p,0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
    Tag tag;
    if(h.IsInvalid || !GetFileInformationByHandleEx(h,9,out tag,8) || (tag.Attributes & 0x410)!=0x10) {
        h.Dispose(); throw new InvalidOperationException("Could not hold ordinary local directory.");
    }
    return h;
 }
 public static string FinalName(SafeFileHandle h) {
    var b=new StringBuilder(32768);uint n=GetFinalPathNameByHandleW(h,b,(uint)b.Capacity,0);
    if(n==0 || n>=b.Capacity || !b.ToString().StartsWith(@"\\?\",StringComparison.Ordinal)) throw new InvalidOperationException("Could not resolve held local directory.");
    return b.ToString().Substring(4);
 }
}
'@
    }
    $rootHandle = [AiwMsixDirectoryPath]::Open($location.root)
    try {
        if ([AiwMsixDirectoryPath]::FinalName($rootHandle) -ine $location.root) { throw 'Local drive root is redirected.' }
        Assert-AiwBuildLocalDirectory $Path -Existing
        $directory = [AiwMsixDirectoryPath]::Open($Path)
        try {
            $canonical = [AiwMsixDirectoryPath]::FinalName($directory)
            if ($canonical -cnotmatch '^[A-Za-z]:\\' -or $canonical.Substring(0,3) -ine $location.root) { throw 'Held local directory is not on the validated drive.' }
            if ($canonical.Length -gt 3) { $canonical.TrimEnd('\') } else { $canonical }
        } finally { $directory.Dispose() }
    } finally { $rootHandle.Dispose() }
}
function Assert-AiwMsixArchitecture([string]$Path,[string]$Architecture) {
    if ($Architecture -cnotin @('x64','x86')) { throw 'Unsupported reviewed executable architecture.' }
    $machine = if ($Architecture -ceq 'x64') { 0x8664 } else { 0x014c }
    $magic = if ($Architecture -ceq 'x64') { 0x20b } else { 0x10b }
    $minimumOptional = if ($Architecture -ceq 'x64') { 112 } else { 96 }
    $r = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        if ($r.BaseStream.Length -lt 64 -or $r.ReadUInt16() -ne 0x5a4d) { throw 'Missing PE DOS header.' }
        $r.BaseStream.Position=60; $offset=$r.ReadUInt32()
        if ($offset -lt 64 -or $offset -gt $r.BaseStream.Length-26) { throw 'Invalid PE offset.' }
        $r.BaseStream.Position=$offset
        if ($r.ReadUInt32() -ne 0x4550 -or $r.ReadUInt16() -ne $machine) { throw "Selected executable is not the reviewed $Architecture PE." }
        $r.BaseStream.Position=[long]$offset+20
        $optionalSize=$r.ReadUInt16(); $flags=$r.ReadUInt16()
        if ($optionalSize -lt $minimumOptional -or ([long]$offset+24+$optionalSize) -gt $r.BaseStream.Length -or
            -not ($flags -band 2) -or ($flags -band 0x2000) -or $r.ReadUInt16() -ne $magic) { throw "Selected file is not a bounded $Architecture executable PE image." }
    } finally { $r.Dispose() }
}
function New-AiwPortableMsixManifest([string]$Name,[string]$Publisher,[string]$Version,[string]$Executable,[bool]$FullTrust=$true,[string]$Architecture='x64') {
    if ($Architecture -cnotin @('x64','x86')) { throw 'Unsupported reviewed package architecture.' }
    # Caller validates names before interpolation. No signing OID, extensions, services or implicit network grants.
    $target=[Security.SecurityElement]::Escape('App\'+$Executable.Replace('/','\'))
    $entry=if ($FullTrust) { 'Windows.FullTrustApplication' } else { 'windows.partialTrustApplication' }
    $cap=if ($FullTrust) { "<rescap:Capability Name='runFullTrust'/>" } else { '' }
    $pub=[Security.SecurityElement]::Escape($Publisher)
    "<Package xmlns='http://schemas.microsoft.com/appx/manifest/foundation/windows10' xmlns:uap='http://schemas.microsoft.com/appx/manifest/uap/windows10' xmlns:rescap='http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities' IgnorableNamespaces='uap rescap'>
<Identity Name='$Name' Publisher='$pub' Version='$Version' ProcessorArchitecture='$Architecture'/>
<Properties><DisplayName>$Name</DisplayName><PublisherDisplayName>$pub</PublisherDisplayName><Logo>Logo.png</Logo></Properties>
<Dependencies><TargetDeviceFamily Name='Windows.Desktop' MinVersion='10.0.19041.0' MaxVersionTested='10.0.26100.0'/></Dependencies>
<Resources><Resource Language='en-us'/></Resources>
<Applications><Application Id='App' Executable='$target' EntryPoint='$entry'><uap:VisualElements DisplayName='$Name' Description='$Name' Square150x150Logo='Logo.png' Square44x44Logo='Logo.png' BackgroundColor='transparent'/></Application></Applications>
<Capabilities>$cap</Capabilities></Package>"
}
# The caller must authenticate and retain the replay; never accept UI-provided manifest bytes.
function Invoke-AiwPortableMsixCandidate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Source,
        [Parameter(Mandatory)][byte[]]$LogoBytes,
        [Parameter(Mandatory)][ValidateSet('cli','workbench')][string]$VerificationEngine,
        [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$VerificationEngineSha256,
        [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$PackageSha256,
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]{2,49}$')][string]$Name,
    [Parameter(Mandatory)][ValidatePattern('^CN=[A-Za-z0-9][A-Za-z0-9 .-]{0,62}(, ?(?:O|OU|L|S|ST|C)=[A-Za-z0-9][A-Za-z0-9 .-]{0,62})*$')][string]$Publisher,
    [Parameter(Mandatory)][version]$Version,
    [ValidateSet('FullTrust','AppContainer')][string]$PackageMode='FullTrust',
    [Parameter(Mandatory)][string]$Output,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovePlanSha256
    )
    if (-not $IsWindows -or $Version.Revision -lt 0 -or $Version.Major -lt 1 -or
        @($Version.Major,$Version.Minor,$Version.Build,$Version.Revision | Where-Object { $_ -gt 65535 }).Count) {
        throw 'Requires Windows and a four-part MSIX version (major >= 1, each component <= 65535).'
    }
    $root = Get-AiwExistingLocalDirectoryPath $Package
    if ($Output -cnotmatch '^[A-Za-z]:\\' -or $Output.Contains('\\')) { throw 'Choose an ordinary absolute local DOS output file.' }
    $separator = $Output.LastIndexOf('\')
    if ($separator -lt 2) { throw 'Choose a new absolute local .msix file.' }
    $leaf = $Output.Substring($separator+1)
    Assert-AiwLocalPathComponent $leaf
    Assert-AiwPortableMsixPath $leaf
    if (-not $leaf -or [IO.Path]::GetExtension($leaf) -ine '.msix') { throw 'Choose a new .msix file.' }
    $parent = Get-AiwExistingLocalDirectoryPath ($Output.Substring(0,[Math]::Max(3,$separator)))
    $out = [IO.Path]::Combine($parent,$leaf)
    if ($out.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $out)) {
        throw 'Choose a new .msix file outside the replay package in an existing local directory.'
    }
    $tool = Get-AiwPortableMsixTool
    $kit = $tool.path
    $kitPin = $tool.sha256
    if ($kit.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Never use SDK tools from inside the replay package.'
    }
    $architecture = [string]$source.project.application.architecture
    if ($architecture -cnotin @('x64','x86')) { throw 'Only reviewed x64 or x86 portable sources are supported.' }
    if ($architecture -ceq 'x86' -and $source.compiled.schemaVersion -cne 'aiw.dev/compiled-x86-packaging-source/v0alpha1') { throw 'A reviewed x86 packaging-only source is required.' }
    $files = @($source.compiled.portableEntries | Where-Object kind -ceq file | ForEach-Object {
        $rel = [string]$_.relativePath
        Assert-AiwPortableMsixPath $rel
        [ordered]@{ source=$rel; destination="App/$rel"; size=[long]$_.sizeBytes; sha256=[string]$_.sha256 }
    })
    $launches = @($source.compiled.steps | Where-Object { $_.type -ceq 'launch' -and $_.path -ceq $Executable })
    if (@($launches | Where-Object { $_.arguments.Count -eq 0 }).Count -eq 0 -or @($files | Where-Object source -ceq $Executable).Count -ne 1 -or
        -not $Executable.EndsWith('.exe',[StringComparison]::OrdinalIgnoreCase)) { throw 'Choose an exact executable launched without arguments by the reviewed replay project.' }
    Assert-AiwMsixArchitecture (Join-Path (Join-Path $root 'payload') $Executable) $architecture
    $fullTrust = $PackageMode -ieq 'FullTrust'
    $manifest = New-AiwPortableMsixManifest $Name $Publisher $Version.ToString() $Executable $fullTrust $architecture
    # Preserve the original Windows manifest bytes whether the shared function
    # came from a CRLF checkout or LF embedded native transport.
    $manifest = $manifest.Replace([string][char]13+[char]10,[string][char]10).Replace([string][char]10,[string][char]13+[char]10)
    $utf8 = [Text.UTF8Encoding]::new($false)
    $manifestBytes = $utf8.GetBytes($manifest)
    $plan = [ordered]@{schema='aiw.dev/portable-msix-candidate/v1'; sourcePackage=$root; sourcePackageSha256=$PackageSha256; name=$Name;
        publisher=$Publisher; version=$Version.ToString(); architecture=$architecture; fullTrust=$fullTrust; executable=$Executable;
        payload=$files; manifestSha256=(Get-AiwMsixDigest $manifestBytes); logoSha256=(Get-AiwMsixDigest $logoBytes);
        verificationEngine=$VerificationEngine; verificationEngineSha256=$VerificationEngineSha256; makeAppxSha256=$kitPin; output=$out}
    $pin = Get-AiwMsixDigest $utf8.GetBytes(($plan | ConvertTo-Json -Depth 8 -Compress))
    if (-not $ApprovePlanSha256) { return [pscustomobject]@{status='review'; planSha256=$pin; makeAppxVersion=$tool.version; plan=$plan} }
    if ($pin -cne $ApprovePlanSha256) { throw 'Review changed; the supplied approval does not match this plan.' }
    $kitHandle = [IO.File]::OpenRead($kit)
    $owned = $null
    try {
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($kitHandle)).ToLowerInvariant() -cne $kitPin) { throw 'MakeAppx differs from reviewed SDK.' }
        # Scratch and final file share a volume for no-overwrite atomic publication.
        $owned = Join-Path $parent ('.aiw-msix-'+[guid]::NewGuid().ToString('N'))
        if (Test-Path -LiteralPath $owned) { throw 'Scratch name already exists.' }
        $stage = Join-Path $owned 'stage'
        $null = [IO.Directory]::CreateDirectory($stage)
        foreach ($file in $files) {
            $src = Join-Path (Join-Path $root 'payload') $file.source
            $dst = Join-Path $stage $file.destination
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst))
            Assert-AiwBuildLocalDirectory ([IO.Path]::GetDirectoryName($src))
            if ([IO.File]::GetAttributes($src) -band [IO.FileAttributes]::ReparsePoint) { throw 'Source file is a redirect.' }
            $inputStream=[IO.File]::OpenRead($src)
            try {
                if ($inputStream.Length -ne $file.size -or
                    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($inputStream)) -ine $file.sha256) { throw 'Source changed after review.' }
                $inputStream.Position=0
                $outputStream=[IO.File]::Open($dst,'CreateNew','Write','None')
                try { $inputStream.CopyTo($outputStream) } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
            if ((Get-FileHash -LiteralPath $dst).Hash -ine $file.sha256 -or (Get-Item -LiteralPath $dst).Length -ne $file.size) { throw 'Source changed after review.' }
        }
        Assert-AiwMsixArchitecture (Join-Path $stage ('App/'+$Executable)) $architecture
        [IO.File]::WriteAllBytes((Join-Path $stage 'AppxManifest.xml'),$manifestBytes)
        [IO.File]::WriteAllBytes((Join-Path $stage 'Logo.png'),$logoBytes)
        $scratch = Join-Path $owned 'candidate.msix'
        $log = & $kit pack /d $stage /p $scratch /h SHA256 /nc /v 2>&1
        if ($LASTEXITCODE -ne 0) { throw ('MakeAppx refused the candidate: '+($log | Select-Object -Last 5 | Out-String)) }
        $held = [IO.File]::Open($scratch,'Open','Read',([IO.FileShare]::Read -bor [IO.FileShare]::Delete))
        try {
            $inventoryPin = Test-AiwPortableMsixArchive $held $plan
            $held.Position = 0
            $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($held)).ToLowerInvariant()
            [IO.File]::Move($scratch,$out,$false)
        } finally { $held.Dispose() }
        # Move uses delete sharing on the original handle. Reopen the final name denying replacement
        # before claiming that its bytes match the verified archive. Never delete an unknown output.
        Assert-AiwPublishedMsixDigest $out $digest
        [pscustomobject]@{status='pre-sign candidate'; path=$out; sha256=$digest; planSha256=$pin;
            contentSha256=$inventoryPin; payloadFiles=$files.Count; signed=$false; installationTested=$false; isolationTested=$false}
    } finally {
        $kitHandle.Dispose()
        if ($owned -and [IO.Directory]::Exists($owned) -and
            [IO.Path]::GetDirectoryName($owned) -ceq $parent -and [IO.Path]::GetFileName($owned) -cmatch '^\.aiw-msix-[0-9a-f]{32}$') {
            Assert-AiwBuildLocalDirectory $owned
            Remove-Item -LiteralPath $owned -Force -Recurse
        }
    }
}
