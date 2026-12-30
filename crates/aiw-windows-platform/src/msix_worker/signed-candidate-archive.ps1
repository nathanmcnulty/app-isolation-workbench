#Requires -Version 7.6
#Requires -PSEdition Core
# Read only verified logical parts. Never extract or execute archive members.
function Assert-AiwReviewedSignedArchive([string]$Path,$Request) {
 $expected=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
 $sizes=[Collections.Generic.Dictionary[string,long]]::new([StringComparer]::Ordinal)
 foreach($file in $Request.payload){$expected.Add($file.destination,$file.sha256);$sizes.Add($file.destination,[long]$file.size)}
 $expected.Add('AppxManifest.xml',$Request.manifestSha256)
 $expected.Add('Logo.png',$Request.logoSha256)
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 $fileStream=[IO.File]::OpenRead($Path)
 try {
  $archive=[IO.Compression.ZipArchive]::new($fileStream,'Read',$true)
  try {
   foreach($entry in $archive.Entries){
    $encoded=$entry.FullName
    if($encoded -match '(?i)%2f|%5c|%25' -or $encoded.Contains('\')){throw 'Unsafe signed OPC part.'}
    $key=[Uri]::UnescapeDataString($encoded)
    if(!$seen.Add($key)){throw 'Duplicate signed OPC part.'}
    if($key -cin @('[Content_Types].xml','AppxBlockMap.xml','AppxSignature.p7x','AppxMetadata/CodeIntegrity.cat')){
     if($entry.Length -eq 0){throw 'Empty signed metadata part.'}
     continue
    }
    if(!$expected.ContainsKey($key)){throw 'Unexpected signed archive part.'}
    if($sizes.ContainsKey($key) -and $entry.Length -ne $sizes[$key]){throw 'Signed payload length differs.'}
    if($key -ceq 'AppxManifest.xml' -and $entry.Length -gt 1MB){throw 'Manifest exceeds bounded read.'}
    $stream=$entry.Open()
    try {$actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()}
    finally{$stream.Dispose()}
    if($actual -cne $expected[$key]){throw 'Signed file differs from reviewed content.'}
    if($key -ceq 'AppxManifest.xml'){
     $stream=$entry.Open()
     try {
      $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing='Prohibit';$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=1MB
      $reader=[Xml.XmlReader]::Create($stream,$settings)
      try{$xml=[xml]::new();$xml.XmlResolver=$null;$xml.Load($reader)}finally{$reader.Dispose()}
     }finally{$stream.Dispose()}
     $ns=[Xml.XmlNamespaceManager]::new($xml.NameTable)
     $ns.AddNamespace('m','http://schemas.microsoft.com/appx/manifest/foundation/windows10')
     $identity=@($xml.SelectNodes('/m:Package/m:Identity',$ns))
     $apps=@($xml.SelectNodes('/m:Package/m:Applications/m:Application',$ns))
     $caps=@($xml.SelectNodes('/m:Package/m:Capabilities/*',$ns))
     if($identity.Count -ne 1 -or $identity[0].GetAttribute('Name') -cne $Request.packageName -or
        $identity[0].GetAttribute('Publisher') -cne $Request.publisher -or $identity[0].GetAttribute('Version') -cne $Request.version -or
        $identity[0].GetAttribute('ProcessorArchitecture') -cne $Request.architecture -or $apps.Count -ne 1 -or
        $apps[0].GetAttribute('Id') -cne 'App' -or $apps[0].GetAttribute('Executable') -cne ('App\'+$Request.executable.Replace('/','\')) -or
        $apps[0].GetAttribute('EntryPoint') -cne 'Windows.FullTrustApplication' -or
        $caps.Count -ne 1 -or $caps[0].GetAttribute('Name') -cne 'runFullTrust' -or
        $caps[0].NamespaceURI -cne 'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities' -or
        @($xml.SelectNodes("//*[local-name()='Extensions']")).Count -ne 0){throw 'Signed manifest identity or runtime differs from reviewed lifecycle intent.'}
    }
   }
   foreach($name in @($expected.Keys)+'[Content_Types].xml'+'AppxBlockMap.xml'+'AppxSignature.p7x'){
    if(!$seen.Contains($name)){throw 'Required signed archive part missing.'}
   }
   $names=[string[]]$expected.Keys;[Array]::Sort($names,[StringComparer]::Ordinal)
   $records=foreach($name in $names){$name+':'+$expected[$name]}
   $content=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($records -join "`n")))).ToLowerInvariant()
   if($content -cne $Request.contentSha256){throw 'Signed logical content digest differs from reviewed receipt.'}
  }finally{$archive.Dispose()}
 }finally{$fileStream.Dispose()}
}
