#Requires -Version 7.6
#Requires -PSEdition Core
# Extract and repack only the caller's project-owned fixture; never read an operator's application into this scenario.
function Test-AiwPortableMsixOpc([string]$Root,[string]$ControlArchive,$ReviewedPlan) {
    . (Join-Path $PSScriptRoot 'portable-msix-verification.ps1')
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
    $kit=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin\10.0.26100.0\x64\makeappx.exe'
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
