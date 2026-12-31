#Requires -Version 7.6
#Requires -PSEdition Core
# Shared exact portable manifest validation for assembly, signed-copy verification,
# and pre/post-install lifecycle checks; mode is an intent, not a runtime claim.
function Read-AiwPortableMsixManifest([IO.Stream]$Stream) {
 $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing='Prohibit';$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=1MB
 $reader=[Xml.XmlReader]::Create($Stream,$settings)
 try{$xml=[xml]::new();$xml.XmlResolver=$null;$xml.Load($reader);return ,$xml}finally{$reader.Dispose()}
}
# Closed explicit capability policy. Absence retains exact historical behavior;
# an explicit null/false/other value or full-trust combination is not a grant.
function Get-AiwPortableMsixInternetClient($Record) {
 $keys=if($Record -is [Collections.IDictionary]){@($Record.Keys)}else{@($Record.PSObject.Properties.Name)}
 if($keys -cnotcontains 'internetClient'){return $false}
 if($Record.internetClient -isnot [bool] -or !$Record.internetClient -or $Record.fullTrust -isnot [bool] -or $Record.fullTrust){
  throw 'Internet client is an explicit restricted-only reviewed capability.'
 }
 return $true
}
function Assert-AiwPortableMsixManifest([xml]$Xml,[string]$Name,[string]$Publisher,[string]$Version,[string]$Architecture,[string]$Executable,$FullTrust,$InternetClient=$false) {
 $ns=[Xml.XmlNamespaceManager]::new($Xml.NameTable)
 $ns.AddNamespace('m','http://schemas.microsoft.com/appx/manifest/foundation/windows10')
 $identity=@($Xml.SelectNodes('/m:Package/m:Identity',$ns))
 $apps=@($Xml.SelectNodes('/m:Package/m:Applications/m:Application',$ns))
 $containers=@($Xml.SelectNodes('/m:Package/m:Capabilities',$ns))
 $caps=@($Xml.SelectNodes('/m:Package/m:Capabilities/*',$ns))
 $modeOk=$FullTrust -is [bool] -and $InternetClient -is [bool] -and !($FullTrust -and $InternetClient) -and $apps.Count -eq 1 -and
    $apps[0].Attributes.Count -eq 3 -and $containers.Count -eq 1 -and
    $containers[0].Attributes.Count -eq 0 -and @($Xml.SelectNodes("//*[local-name()='Extensions']")).Count -eq 0
 if($modeOk -and $FullTrust){
  $modeOk=$apps[0].GetAttribute('EntryPoint') -ceq 'Windows.FullTrustApplication' -and
      $caps.Count -eq 1 -and $caps[0].LocalName -ceq 'Capability' -and $caps[0].Attributes.Count -eq 1 -and
      $caps[0].GetAttribute('Name') -ceq 'runFullTrust' -and
      $caps[0].NamespaceURI -ceq 'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities'
 }elseif($modeOk){
  $modeOk=$apps[0].GetAttribute('EntryPoint') -ceq 'windows.partialTrustApplication'
  if($InternetClient){
   $modeOk=$modeOk -and $caps.Count -eq 1 -and $caps[0].LocalName -ceq 'Capability' -and
      $caps[0].Attributes.Count -eq 1 -and !$caps[0].HasChildNodes -and
      $caps[0].GetAttribute('Name') -ceq 'internetClient' -and
      $caps[0].NamespaceURI -ceq 'http://schemas.microsoft.com/appx/manifest/foundation/windows10'
  }else{$modeOk=$modeOk -and $caps.Count -eq 0}
 }
 if(!$modeOk -or $identity.Count -ne 1 -or $identity[0].GetAttribute('Name') -cne $Name -or
    $identity[0].GetAttribute('Publisher') -cne $Publisher -or $identity[0].GetAttribute('Version') -cne $Version -or
    $Architecture -cnotin @('x64','x86') -or $identity[0].GetAttribute('ProcessorArchitecture') -cne $Architecture -or
    $apps[0].GetAttribute('Id') -cne 'App' -or $apps[0].GetAttribute('Executable') -cne ('App\'+$Executable.Replace('/','\'))){
  throw 'Manifest differs from administrator intent (identity or requested runtime).'
 }
}


# Exact PE identity from the held selected source, stage, or archive stream.
function Assert-AiwMsixExecutableArchitecture([IO.Stream]$Stream,[long]$Length,[string]$Architecture) {
    if ($Architecture -cnotin @('x64','x86')) { throw 'Unsupported reviewed executable architecture.' }
    $machine = if ($Architecture -ceq 'x64') { 0x8664 } else { 0x014c }
    $magic = if ($Architecture -ceq 'x64') { 0x20b } else { 0x10b }
    $minimumOptional = if ($Architecture -ceq 'x64') { 112 } else { 96 }
    $bytes=[byte[]]::new([int][Math]::Min($Length,128KB))
    $Stream.ReadExactly($bytes,0,$bytes.Length)
    if ($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes,0) -ne 0x5a4d) { throw 'Missing PE DOS header.' }
    $offset=[BitConverter]::ToUInt32($bytes,60)
    if ($offset -lt 64 -or $offset -gt $bytes.Length-26) { throw 'Invalid bounded PE offset.' }
    if ([BitConverter]::ToUInt32($bytes,$offset) -ne 0x4550 -or [BitConverter]::ToUInt16($bytes,$offset+4) -ne $machine) { throw "Selected executable is not the reviewed $Architecture PE." }
    $optionalSize=[BitConverter]::ToUInt16($bytes,$offset+20); $flags=[BitConverter]::ToUInt16($bytes,$offset+22)
    if ($optionalSize -lt $minimumOptional -or ([long]$offset+24+$optionalSize) -gt $bytes.Length -or
        -not ($flags -band 2) -or ($flags -band 0x2000) -or [BitConverter]::ToUInt16($bytes,$offset+24) -ne $magic) { throw "Selected file is not a bounded $Architecture executable PE image." }
}

# Both stages independently read the same closed logical roster. The signed
# stage admits only the known signature metadata; signature trust and original
# raw member equivalence remain separate checks in the signed-copy verifier.
function Test-AiwPortableMsixLogicalArchive([IO.Stream]$Stream,$Plan,[bool]$Signed=$false) {
 $expected=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
 $sizes=[Collections.Generic.Dictionary[string,long]]::new([StringComparer]::Ordinal)
 foreach($file in $Plan.payload){$expected.Add($file.destination,$file.sha256);$sizes.Add($file.destination,[long]$file.size)}
 $entrypoint='App/'+$Plan.executable
 if(!$sizes.ContainsKey($entrypoint)){throw 'Reviewed executable absent from payload.'}
 $expected.Add('AppxManifest.xml',$Plan.manifestSha256);$expected.Add('Logo.png',$Plan.logoSha256)
 $required=@('[Content_Types].xml','AppxBlockMap.xml')
 if($Signed){$required+='AppxSignature.p7x'}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 $archive=[IO.Compression.ZipArchive]::new($Stream,'Read',$true)
 try {
  foreach($entry in $archive.Entries){
   $encoded=$entry.FullName
   if($encoded -match '(?i)%2f|%5c|%25' -or $encoded.Contains('\')){throw 'Unsafe OPC path.'}
   $key=[Uri]::UnescapeDataString($encoded)
   if(!$seen.Add($key)){throw 'Duplicate logical OPC entry.'}
   if($key -cin $required -or ($Signed -and $key -ceq 'AppxMetadata/CodeIntegrity.cat')){
    if($entry.Length -eq 0){throw 'Empty package metadata part.'}
    continue
   }
   if(!$expected.ContainsKey($key)){throw 'Unexpected archive entry.'}
   if($sizes.ContainsKey($key) -and $entry.Length -ne $sizes[$key]){throw 'Archived payload length differs from review.'}
   if($key -ceq 'AppxManifest.xml' -and $entry.Length -gt 1MB){throw 'Manifest exceeds bounded read.'}
   $part=$entry.Open()
   try {$actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($part)).ToLowerInvariant()}
   finally{$part.Dispose()}
   if($actual -cne $expected[$key]){throw 'Archived payload or manifest differs from review.'}
   if($key -ceq $entrypoint){
    $part=$entry.Open()
    try{Assert-AiwMsixExecutableArchitecture $part $entry.Length $Plan.architecture}finally{$part.Dispose()}
   }
   if($key -ceq 'AppxManifest.xml'){
    $part=$entry.Open()
    try {$xml=Read-AiwPortableMsixManifest $part}finally{$part.Dispose()}
    Assert-AiwPortableMsixManifest $xml $Plan.name $Plan.publisher $Plan.version $Plan.architecture $Plan.executable $Plan.fullTrust (Get-AiwPortableMsixInternetClient $Plan)
   }
  }
  foreach($name in @($expected.Keys)+$required){if(!$seen.Contains($name)){throw 'Required archive entry is missing.'}}
  $names=[string[]]$expected.Keys;[Array]::Sort($names,[StringComparer]::Ordinal)
  $records=foreach($name in $names){$name+':'+$expected[$name]}
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($records -join "`n")))).ToLowerInvariant()
 }finally{$archive.Dispose()}
}
