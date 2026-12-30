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
    $expected=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $Plan.payload) { $expected.Add($file.destination,$file.sha256) }
    $expected.Add('AppxManifest.xml',$Plan.manifestSha256); $expected.Add('Logo.png',$Plan.logoSha256)
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $archive=[IO.Compression.ZipArchive]::new($Stream,'Read',$true)
    try {
        foreach ($entry in $archive.Entries) {
            $encoded=$entry.FullName
            # Only accepted input characters can be decoded. Reject encoded path separators, '%' or double escaping.
            if ($encoded -match '(?i)%2f|%5c|%25' -or $encoded.Contains('\')) { throw 'Unsafe OPC path.' }
            $key=[Uri]::UnescapeDataString($encoded)
            if (-not $seen.Add($key)) { throw 'Duplicate logical OPC entry.' }
            if ($key -cin @('[Content_Types].xml','AppxBlockMap.xml')) { continue }
            if (-not $expected.ContainsKey($key) -or $expected.Keys -cnotcontains $key) { throw 'Unexpected archive entry.' }
            $stream=$entry.Open()
            try {
                $actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
            } finally { $stream.Dispose() }
            if ($actual -cne $expected[$key]) { throw 'Archived payload or manifest differs from review.' }
            if ($key -ceq 'AppxManifest.xml') {
                $stream=$entry.Open()
                try {
                    $xml=[xml]::new(); $xml.XmlResolver=$null; $xml.Load($stream)
                    $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable)
                    $ns.AddNamespace('m','http://schemas.microsoft.com/appx/manifest/foundation/windows10')
                    $id=$xml.SelectSingleNode('/m:Package/m:Identity',$ns)
                    $apps=@($xml.SelectNodes('/m:Package/m:Applications/m:Application',$ns))
                    $caps=@($xml.SelectNodes('/m:Package/m:Capabilities/*',$ns))
                    $modeOk=$Plan.fullTrust -is [bool] -and $apps.Count -eq 1 -and $apps[0].Id -ceq 'App' -and
                        $apps[0].Attributes.Count -eq 3 -and !$xml.SelectSingleNode('//m:Extensions',$ns) -and $xml.SelectNodes('/m:Package/m:Capabilities',$ns).Count -eq 1
                    if ($modeOk -and $Plan.fullTrust) {
                        $modeOk=$apps[0].EntryPoint -ceq 'Windows.FullTrustApplication' -and $caps.Count -eq 1 -and
                            $caps[0].NamespaceURI -ceq 'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities' -and
                            $caps[0].LocalName -ceq 'Capability' -and $caps[0].Name -ceq 'runFullTrust'
                    } elseif ($modeOk) {
                        $modeOk=$apps[0].EntryPoint -ceq 'windows.partialTrustApplication' -and $caps.Count -eq 0
                    }
                    if ($id.Name -cne $Plan.name -or $id.Publisher -cne $Plan.publisher -or $id.Version -cne $Plan.version -or
                        $id.ProcessorArchitecture -cne 'x64' -or $apps.Count -ne 1 -or
                        $apps[0].Executable -cne ('App\'+$Plan.executable.Replace('/','\')) -or -not $modeOk) { throw 'Manifest differs from administrator intent.' }
                } finally { $stream.Dispose() }
            }
        }
        foreach ($name in @($expected.Keys)+'[Content_Types].xml'+'AppxBlockMap.xml') {
            if (-not $seen.Contains($name)) { throw 'Required archive entry is missing.' }
        }
        $names=[string[]]$expected.Keys; [Array]::Sort($names,[StringComparer]::Ordinal)
        $records=foreach ($name in $names) { $name+':'+$expected[$name] }
        Get-AiwMsixDigest ([Text.Encoding]::UTF8.GetBytes(($records -join "`n")))
    } finally { $archive.Dispose() }
}

function Assert-AiwPublishedMsixDigest([string]$Path,[string]$Expected) {
    $published=[IO.File]::OpenRead($Path)
    try {
        $actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($published)).ToLowerInvariant()
        if ($actual -cne $Expected) { throw 'Published file differs from the verified archive; no receipt issued. Inspect the destination before retrying.' }
    } finally { $published.Dispose() }
}
