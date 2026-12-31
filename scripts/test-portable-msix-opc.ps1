#Requires -Version 7.6
#Requires -PSEdition Core
# Header/manifest-only controls: no PE execution, package signing or runtime claim.
function Test-AiwPortableMsixArchitectures([string]$Root,[string]$X64Control) {
    $synthetic=Join-Path $Root 'x86-header-only.exe'
    $bytes=[byte[]]::new(200)
    $bytes[0]=0x4d; $bytes[1]=0x5a; $bytes[60]=64
    $bytes[64]=0x50; $bytes[65]=0x45
    $bytes[68]=0x4c; $bytes[69]=1
    $bytes[84]=96; $bytes[86]=2; $bytes[88]=0x0b; $bytes[89]=1
    [IO.File]::WriteAllBytes($synthetic,$bytes)
    Assert-AiwMsixArchitecture $synthetic x86
    Assert-AiwMsixArchitecture $X64Control x64
    Expect-Refusal { Assert-AiwMsixArchitecture $synthetic x64 } 'reviewed x64 PE'
    Expect-Refusal { Assert-AiwMsixArchitecture $X64Control x86 } 'reviewed x86 PE'
    $bytes[87]=0x20 # DLL characteristics, never an executable entry.
    [IO.File]::WriteAllBytes($synthetic,$bytes)
    Expect-Refusal { Assert-AiwMsixArchitecture $synthetic x86 } 'bounded x86 executable'
    $bytes[87]=0; $bytes[89]=2 # Mismatched PE32+ optional magic.
    [IO.File]::WriteAllBytes($synthetic,$bytes)
    Expect-Refusal { Assert-AiwMsixArchitecture $synthetic x86 } 'bounded x86 executable'
    $bytes[89]=1; $bytes[84]=2 # Truncated declared optional header.
    [IO.File]::WriteAllBytes($synthetic,$bytes)
    Expect-Refusal { Assert-AiwMsixArchitecture $synthetic x86 } 'bounded x86 executable'
    $x64=New-AiwPortableMsixManifest 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' 'control.exe'
    $explicit=New-AiwPortableMsixManifest 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' 'control.exe' $true x64
    if($x64 -cne $explicit){throw 'Historical default x64 manifest changed.'}
    $canonical=$x64.Replace([string][char]13+[char]10,[string][char]10).Replace([string][char]10,[string][char]13+[char]10)
    if((Get-AiwMsixDigest ([Text.Encoding]::UTF8.GetBytes($canonical))) -cne '4fdc2802c923e71c5e2c2502ce35106154b18f1d72cfc48e27acd5b3912994a1'){throw 'Historical exact x64 manifest changed.'}
    foreach($fullTrust in $true,$false){
        $xml=[xml](New-AiwPortableMsixManifest 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' 'control.exe' $fullTrust x86)
        Assert-AiwPortableMsixManifest $xml 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' x86 'control.exe' $fullTrust
        Expect-Refusal { Assert-AiwPortableMsixManifest $xml 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' x64 'control.exe' $fullTrust } 'Manifest differs'
        Expect-Refusal { Assert-AiwPortableMsixManifest $xml 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' x86 'control.exe' (!$fullTrust) } 'Manifest differs'
    }
    foreach($arch in 'x64','x86'){
        $xml=[xml](New-AiwPortableMsixManifest 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' 'control.exe' $false $arch $true)
        Assert-AiwPortableMsixManifest $xml 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' $arch 'control.exe' $false $true
        Expect-Refusal { Assert-AiwPortableMsixManifest $xml 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' $arch 'control.exe' $false } 'Manifest differs'
        Expect-Refusal { Assert-AiwPortableMsixManifest $xml 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' $arch 'control.exe' $true $true } 'Manifest differs'
        Expect-Refusal { New-AiwPortableMsixManifest 'AIW.PortableControl' 'CN=AIW Control' '1.0.0.0' 'control.exe' $true $arch $true } 'restricted-only'
    }
    [IO.File]::Delete($synthetic)
}

# Alter only a copy of the project-owned test archive; recompute its manifest hash
# in the test plan to exercise semantic policy separately from byte authentication.
function Test-AiwPortableMsixMode([string]$Path,$ReviewedPlan) {
    $bytes=[IO.File]::ReadAllBytes($Path)
    foreach ($change in 'none','wrongPlan','wrongArchitecture','wrongArchitectureWithPlan','extraCapability','fullTrust','missingCapabilities','conflictingTrust','extension') {
        $plan=@{} + $ReviewedPlan
        $ms=[IO.MemoryStream]::new()
        try {
            $ms.Write($bytes); $ms.Position=0
            $zip=[IO.Compression.ZipArchive]::new($ms,'Update',$true)
            try {
                $entry=$zip.GetEntry('AppxManifest.xml')
                $s=$entry.Open()
                try {
                    $reader=[IO.StreamReader]::new($s,[Text.Encoding]::UTF8,$true,1024,$true)
                    try { $manifest=$reader.ReadToEnd() } finally { $reader.Dispose() }
                    if (!$manifest.Contains("EntryPoint='windows.partialTrustApplication'") -or !$manifest.Contains('<Capabilities></Capabilities>') -or $manifest.Contains('runFullTrust')) { throw 'Native restricted manifest was not as requested.' }
                    switch ($change) {
                        wrongPlan { $plan.fullTrust=$true }
                        wrongArchitecture { $other=if($ReviewedPlan.architecture -ceq 'x86'){'x64'}else{'x86'}; $manifest=$manifest.Replace("ProcessorArchitecture='$($ReviewedPlan.architecture)'","ProcessorArchitecture='$other'") }
                        wrongArchitectureWithPlan {
                            $other=if($ReviewedPlan.architecture -ceq 'x86'){'x64'}else{'x86'}
                            $manifest=$manifest.Replace("ProcessorArchitecture='$($ReviewedPlan.architecture)'","ProcessorArchitecture='$other'")
                            $plan.architecture=$other
                        }
                        extraCapability { $manifest=$manifest.Replace('<Capabilities>',"<Capabilities><Capability Name='internetClient'/>") }
                        fullTrust { $manifest=$manifest.Replace('windows.partialTrustApplication','Windows.FullTrustApplication') }
                        missingCapabilities { $manifest=$manifest.Replace('<Capabilities></Capabilities>','') }
                        extension { $manifest=$manifest.Replace('</Application>',"<Extensions><Extension Category='windows.backgroundTasks'/></Extensions></Application>") }
                        conflictingTrust { $manifest=$manifest.Replace(" Id='App'"," xmlns:uap10='http://schemas.microsoft.com/appx/manifest/uap/windows10/10' uap10:TrustLevel='mediumIL' Id='App'") }
                    }
                    $updated=[Text.Encoding]::UTF8.GetBytes($manifest)
                    $s.SetLength(0); $s.Write($updated)
                    $plan.manifestSha256=Get-AiwMsixDigest $updated
                } finally { $s.Dispose() }
            } finally { $zip.Dispose() }
            $ms.Position=0
            if ($change -ceq 'none') { $null=Test-AiwPortableMsixArchive $ms $plan }
            elseif ($change -ceq 'wrongArchitectureWithPlan') { Expect-Refusal { Test-AiwPortableMsixArchive $ms $plan } 'reviewed (x64|x86) PE|bounded (x64|x86) executable' }
            else { Expect-Refusal { Test-AiwPortableMsixArchive $ms $plan } 'Manifest differs' }
        } finally { $ms.Dispose() }
    }
}
# Reuse an exact restricted fixture archive, mutating only in-memory copies and
# recomputing the synthetic plan manifest SHA to exercise semantic rejection.
function Test-AiwPortableMsixInternetClientMode([string]$Path,$ReviewedPlan) {
    $bytes=[IO.File]::ReadAllBytes($Path)
    foreach($case in 'allowed','missing','duplicate','extra','wrongNamespace','wrongPolicy','wrongAttribute','fullTrust'){
        $plan=@{}+$ReviewedPlan
        $plan.schema='aiw.dev/portable-msix-candidate/v2'
        $plan.internetClient=$true
        $ms=[IO.MemoryStream]::new()
        try {
            $ms.Write($bytes);$ms.Position=0
            $zip=[IO.Compression.ZipArchive]::new($ms,'Update',$true)
            try {
                $entry=$zip.GetEntry('AppxManifest.xml')
                $s=$entry.Open()
                try {
                    $reader=[IO.StreamReader]::new($s,[Text.Encoding]::UTF8,$true,1024,$true)
                    try{$manifest=$reader.ReadToEnd()}finally{$reader.Dispose()}
                    $cap="<Capability Name='internetClient'/>"
                    switch($case){
                        missing {$cap=''}
                        duplicate {$cap+=$cap}
                        extra {$cap+="<Capability Name='privateNetworkClientServer'/>"}
                        wrongNamespace {$cap="<rescap:Capability Name='internetClient'/>"}
                        wrongAttribute {$cap="<Capability Name='internetClient' Other='invalid'/>"}
                        wrongPolicy {$plan.Remove('internetClient')}
                        fullTrust {$plan.fullTrust=$true}
                    }
                    $manifest=$manifest.Replace('<Capabilities></Capabilities>',"<Capabilities>$cap</Capabilities>")
                    $updated=[Text.Encoding]::UTF8.GetBytes($manifest)
                    $s.SetLength(0);$s.Write($updated)
                    $plan.manifestSha256=Get-AiwMsixDigest $updated
                }finally{$s.Dispose()}
            }finally{$zip.Dispose()}
            $ms.Position=0
            if($case -ceq 'allowed'){$null=Test-AiwPortableMsixArchive $ms $plan}
            else{Expect-Refusal {Test-AiwPortableMsixArchive $ms $plan} 'Manifest differs|restricted-only'}
        }finally{$ms.Dispose()}
    }
}
# Extract and repack only the caller's project-owned fixture; never read an operator's application into this scenario.
function Test-AiwPortableMsixOpc([string]$Root,[string]$ControlArchive,$ReviewedPlan) {
    . (Join-Path $PSScriptRoot 'portable-msix-manifest.ps1')
    . (Join-Path $PSScriptRoot 'portable-msix-verification.ps1')
    . (Join-Path $PSScriptRoot 'local-directory.ps1')
    . (Join-Path $PSScriptRoot 'machine-sdk.ps1')
    $before=(Get-FileHash -LiteralPath $ControlArchive).Hash
    Expect-Refusal { Assert-AiwPublishedMsixDigest $ControlArchive ('0'*64) } 'Published file differs'
    if ((Get-FileHash -LiteralPath $ControlArchive).Hash -cne $before) { throw 'Publication refusal modified an unknown file.' }
    $testPlan=($ReviewedPlan | ConvertTo-Json -Depth 12 | ConvertFrom-Json -AsHashtable)
    $stage=Join-Path $Root 'opc-control'
    [IO.Compression.ZipFile]::ExtractToDirectory($ControlArchive,$stage)
    # Remove only SDK-generated metadata from our known, verified control archive.
    [IO.File]::Delete((Join-Path $stage '[Content_Types].xml')); [IO.File]::Delete((Join-Path $stage 'AppxBlockMap.xml'))
    [IO.File]::Move((Join-Path $stage 'App/data.txt'),(Join-Path $stage 'App/data+.txt'))
    $item=@($testPlan.payload | Where-Object destination -ceq 'App/data.txt')[0]
    $item.destination='App/data+.txt'
    $out=Join-Path $Root 'opc-control.msix'
    $kit=(Get-AiwPortableMsixTool).path
    $held=[IO.File]::OpenRead($kit)
    try {
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($held)) -ine $testPlan.makeAppxSha256) { throw 'Unexpected test tool.' }
        $log=& $kit pack /d $stage /p $out /h SHA256 /nc 2>&1
        if ($LASTEXITCODE) { throw ($log -join "`n") }
    } finally { $held.Dispose() }
    $held=[IO.File]::OpenRead($out)
    try {
        $inventory=Test-AiwPortableMsixArchive $held $testPlan
        $z=[IO.Compression.ZipArchive]::new($held,'Read',$true)
        try {
            if (@($z.Entries | Where-Object FullName -ceq 'App/data%2B.txt').Count -ne 1) { throw 'SDK did not produce expected encoded entry.' }
        } finally { $z.Dispose() }
        $testPlan.publisher='CN=Not The Reviewed Publisher'
        Expect-Refusal { Test-AiwPortableMsixArchive $held $testPlan } 'Manifest differs'
        $testPlan.publisher=$ReviewedPlan.publisher
    } finally { $held.Dispose() }
    foreach ($type in 'duplicate','missing') {
        $bad=[IO.MemoryStream]::new(); $bytes=[IO.File]::ReadAllBytes($out); $bad.Write($bytes); $bad.Position=0
        $z=[IO.Compression.ZipArchive]::new($bad,'Update',$true)
        try {
            if ($type -ceq 'duplicate') { $null=$z.CreateEntry('App/data+.txt') }
            else { $z.GetEntry('App/data%2B.txt').Delete() }
        } finally { $z.Dispose() }
        $bad.Position=0; $held=$bad
        try { Expect-Refusal { Test-AiwPortableMsixArchive $held $testPlan } 'Duplicate logical|entry is missing' }
        finally { $held.Dispose() }
    }
    $inventory
}
