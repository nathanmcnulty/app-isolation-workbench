#Requires -Version 7.6
#Requires -PSEdition Core
# Internal helpers for New-AiwPortableMsix.ps1; no app or installer execution.
function Get-AiwPortableMsixTool([string]$SdkRoot = (Get-AiwMachineSdkRoot)) {
    $tool = Get-AiwMachineSdkTool MakeAppx $SdkRoot
    $pin = switch ($tool.version) {
        '10.0.28000.3231' { '82ab8af0d40180615ec443ad7fa0b04845135e1cf326b26441803bc60686db37' }
        '10.0.26100.7705' { '00fff202b71c1266b8c3899701e42b5468ea153b2b33a0a47215fe27695f16d0' }
        default { throw 'Unqualified MakeAppx version.' }
    }
    $held = [IO.File]::OpenRead($tool.path)
    try {
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($held)) -ine $pin) {
            throw "MakeAppx at '$($tool.path)' is not the reviewed x64 $($tool.version) binary; no plan issued. Install Windows SDK 10.0.28000.3231 packaging tools."
        }
    } finally { $held.Dispose() }
    [pscustomobject]@{path=$tool.path;version=$tool.version;sha256=$pin}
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
