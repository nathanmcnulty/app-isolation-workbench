#Requires -Version 7.6
#Requires -PSEdition Core
# Alter only a copy of the project-owned test archive; recompute its manifest hash
# in the test plan to exercise semantic policy separately from byte authentication.
function Test-AiwPortableMsixMode([string]$Path,$ReviewedPlan) {
    $bytes=[IO.File]::ReadAllBytes($Path)
    foreach ($change in 'none','wrongPlan','extraCapability','fullTrust','missingCapabilities','conflictingTrust','extension') {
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
            else { Expect-Refusal { Test-AiwPortableMsixArchive $ms $plan } 'Manifest differs' }
        } finally { $ms.Dispose() }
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
