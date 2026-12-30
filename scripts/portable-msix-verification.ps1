#Requires -Version 7.6
#Requires -PSEdition Core
# Internal helpers for New-AiwPortableMsix.ps1; no app or installer execution.
# Only the machine SDK registration (or its standard installed path) can select
# the tool for production. The root parameter below is for isolated tests.
function Get-AiwPortableMsixSdkRoot {
    # A missing registration is normal, but a failed lookup must not silently
    # choose a different SDK location. Read only the machine's 64-bit view.
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $machine.OpenSubKey('SOFTWARE\Microsoft\Windows Kits\Installed Roots',$false)
        if ($null -ne $key) {
            try {
                if ($key.GetValueNames() -contains 'KitsRoot10') {
                    if ($key.GetValueKind('KitsRoot10') -ne [Microsoft.Win32.RegistryValueKind]::String) {
                        throw 'The registered Windows Kits root must be a local directory string.'
                    }
                    $root = $key.GetValue('KitsRoot10',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($root -isnot [string] -or [string]::IsNullOrWhiteSpace($root)) {
                        throw 'The registered Windows Kits root is empty or invalid.'
                    }
                    return $root
                }
            } finally { $key.Dispose() }
        }
    } finally { $machine.Dispose() }
    Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10'
}
function Get-AiwPortableMsixTool([string]$SdkRoot = (Get-AiwPortableMsixSdkRoot)) {
    Assert-AiwBuildLocalDirectory $SdkRoot
    $SdkRoot = [IO.Path]::GetFullPath($SdkRoot)
    # Prefer the latest independently qualified tool. The older pin is only a
    # transition for machines where the latest executable is not installed.
    $choices = @(
        @{version='10.0.28000.3231'; directory='10.0.28000.0'; sha256='82ab8af0d40180615ec443ad7fa0b04845135e1cf326b26441803bc60686db37'},
        @{version='10.0.26100.7705'; directory='10.0.26100.0'; sha256='00fff202b71c1266b8c3899701e42b5468ea153b2b33a0a47215fe27695f16d0'}
    )
    foreach ($choice in $choices) {
        $path = Join-Path $SdkRoot ("bin\"+$choice.directory+"\x64\makeappx.exe")
        Assert-AiwBuildLocalDirectory ([IO.Path]::GetDirectoryName($path))
        try { $attributes = [IO.File]::GetAttributes($path) }
        catch [IO.FileNotFoundException] { continue }
        catch [IO.DirectoryNotFoundException] { continue }
        if ($attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) {
            throw "MakeAppx at '$path' cannot be a redirect or directory."
        }
        $held = [IO.File]::OpenRead($path)
        try {
            if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($held)) -ine $choice.sha256) {
                throw "MakeAppx at '$path' is not the reviewed x64 $($choice.version) binary; no plan issued. Install Windows SDK 10.0.28000.3231 packaging tools."
            }
        } finally { $held.Dispose() }
        return [pscustomobject]@{path=$path;version=$choice.version;sha256=$choice.sha256}
    }
    throw "Pinned MakeAppx is missing from '$SdkRoot'. Install the x64 Windows SDK 10.0.28000.3231 packaging tools; see https://learn.microsoft.com/windows/apps/windows-sdk/downloads."
}
function Get-AiwMsixDigest([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Assert-AiwPortableMsixPath([string]$Path) {
    foreach ($part in $Path.Split('/')) {
        if ($part -cnotmatch '^[a-zA-Z0-9_+(). -]+$' -or $part -match '[. ]$' -or
            $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])([.]|$)') { throw 'Unsupported or ambiguous payload path.' }
    }
}
function Assert-AiwMsixX64([string]$Path) {
    $r = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        if ($r.ReadUInt16() -ne 0x5a4d) { throw 'Missing PE DOS header.' }
        $r.BaseStream.Position=60; $offset=$r.ReadInt32()
        if ($offset -lt 64 -or $offset -gt $r.BaseStream.Length-26) { throw 'Invalid PE offset.' }
        $r.BaseStream.Position=$offset
        if ($r.ReadUInt32() -ne 0x4550 -or $r.ReadUInt16() -ne 0x8664) { throw 'Selected executable is not an x64 PE.' }
        $r.BaseStream.Position=$offset+22
        $flags=$r.ReadUInt16()
        if (-not ($flags -band 2) -or ($flags -band 0x2000) -or $r.ReadUInt16() -ne 0x20b) { throw 'Selected file is not a PE32+ executable image.' }
    } finally { $r.Dispose() }
}
function New-AiwPortableMsixManifest([string]$Name,[string]$Publisher,[string]$Version,[string]$Executable,[bool]$FullTrust=$true) {
    # Caller validates names before interpolation. No signing OID, extensions, services or implicit network grants.
    $target=[Security.SecurityElement]::Escape('App\'+$Executable.Replace('/','\'))
    $entry=if ($FullTrust) { 'Windows.FullTrustApplication' } else { 'windows.partialTrustApplication' }
    $cap=if ($FullTrust) { "<rescap:Capability Name='runFullTrust'/>" } else { '' }
    $pub=[Security.SecurityElement]::Escape($Publisher)
    "<Package xmlns='http://schemas.microsoft.com/appx/manifest/foundation/windows10' xmlns:uap='http://schemas.microsoft.com/appx/manifest/uap/windows10' xmlns:rescap='http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities' IgnorableNamespaces='uap rescap'>
<Identity Name='$Name' Publisher='$pub' Version='$Version' ProcessorArchitecture='x64'/>
<Properties><DisplayName>$Name</DisplayName><PublisherDisplayName>$pub</PublisherDisplayName><Logo>Logo.png</Logo></Properties>
<Dependencies><TargetDeviceFamily Name='Windows.Desktop' MinVersion='10.0.19041.0' MaxVersionTested='10.0.26100.0'/></Dependencies>
<Resources><Resource Language='en-us'/></Resources>
<Applications><Application Id='App' Executable='$target' EntryPoint='$entry'><uap:VisualElements DisplayName='$Name' Description='$Name' Square150x150Logo='Logo.png' Square44x44Logo='Logo.png' BackgroundColor='transparent'/></Application></Applications>
<Capabilities>$cap</Capabilities></Package>"
}
function Test-AiwPortableMsixArchive([IO.Stream]$Stream,$Plan) {
    Test-AiwPortableMsixLogicalArchive $Stream $Plan
}


function Assert-AiwPublishedMsixDigest([string]$Path,[string]$Expected) {
    $published=[IO.File]::OpenRead($Path)
    try {
        $actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($published)).ToLowerInvariant()
        if ($actual -cne $Expected) { throw 'Published file differs from the verified archive; no receipt issued. Inspect the destination before retrying.' }
    } finally { $published.Dispose() }
}
