#Requires -Version 7.6
#Requires -PSEdition Core
# Test fixtures only: ephemeral signing key, never enrolled or trusted.
function Test-AiwSignedPortableControl([string]$Root,$Review,$Receipt,[string]$AlternateUnsigned) {
    . (Join-Path $PSScriptRoot 'portable-msix-manifest.ps1')
    . (Join-Path $PSScriptRoot 'signed-portable-msix-verification.ps1')
    $entry=Join-Path $PSScriptRoot 'Test-AiwSignedPortableMsix.ps1'
    $signed=Join-Path $Root 'signed-copy.msix'
    Copy-Item -LiteralPath $Receipt.path -Destination $signed
    Expect-Refusal { & $entry $Review $Receipt $signed } 'does not contain an embedded'
    $key=[Security.Cryptography.RSA]::Create(2048)
    try {
        $req=[Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=AIW Control',$key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $oids=[Security.Cryptography.OidCollection]::new()
        $null=$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
        $cert=$req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddHours(1))
        try {
            $pfx=Join-Path $Root 'temporary-test-signer.pfx'
            $secret=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
            [IO.File]::WriteAllBytes($pfx,$cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$secret))
            # Both fixture tools use the same installed SDK lookup as their product entry points.
            $make=Get-AiwPortableMsixTool
            if ($make.sha256 -cne $Review.plan.makeAppxSha256) { throw 'Native control requires the just-reviewed x64 Windows SDK.' }
            $tool=Get-AiwSignedCopySignTool
            $heldTool=[IO.File]::OpenRead($tool)
            try {
                $toolTrust=Get-AuthenticodeSignature -LiteralPath $tool
                if ($toolTrust.Status -ne 'Valid' -or $toolTrust.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
                    throw 'Expected Microsoft-signed machine SDK SignTool.'
                }
                $log=& $tool sign /fd SHA256 /f $pfx /p $secret $signed 2>&1
                if ($LASTEXITCODE) { throw ('Test signing failed: '+($log -join ' ')) }
                # A different package signed by the same real certificate still must not match.
                $stage=Join-Path $Root 'different-signed-input'
                [IO.Compression.ZipFile]::ExtractToDirectory($Receipt.path,$stage)
                foreach ($foot in '[Content_Types].xml','AppxBlockMap.xml') { [IO.File]::Delete((Join-Path $stage $foot)) }
                [IO.File]::WriteAllText((Join-Path $stage 'App/data.txt'),'different data')
                $different=Join-Path $Root 'different-signed.msix'
                $log=& $make.path pack /d $stage /p $different /h SHA256 /nc 2>&1
                if ($LASTEXITCODE) { throw 'Building the independent different-content control failed.' }
                $log=& $tool sign /fd SHA256 /f $pfx /p $secret $different 2>&1
                if ($LASTEXITCODE) { throw 'Signing the different-content control failed.' }
                Expect-Refusal { & $entry $Review $Receipt $different } 'contents differ'
            } finally { $heldTool.Dispose(); [IO.File]::Delete($pfx) }
        } finally { $cert.Dispose() }
    } finally { $key.Dispose() }
    . (Join-Path $PSScriptRoot 'portable-msix-verification.ps1')
    # Exercise the documented CLI JSON receipt roundtrip AND reordered native JSON,
    # including payload records. Keys are unordered, but array order still matters.
    $savedReview=$Review | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $savedBuild=$Receipt | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    if ((Get-AiwReviewedMsixPlanDigest $savedReview.plan) -cne $savedBuild.planSha256) { throw 'Retained JSON receipts changed the plan pin.' }
    $sorted=[ordered]@{}
    foreach ($k in ($savedReview.plan.PSObject.Properties.Name | Sort-Object)) {
        if ($k -ceq 'payload') {
            $sorted[$k]=@(foreach ($item in $savedReview.plan.payload) {
                $record=[ordered]@{}
                foreach ($name in ($item.PSObject.Properties.Name | Sort-Object)) { $record[$name]=$item.$name }
                $record
            })
        } else { $sorted[$k]=$savedReview.plan.$k }
    }
    if ((Get-AiwReviewedMsixPlanDigest $sorted) -cne $savedBuild.planSha256) { throw 'Reordering JSON keys changed the approved plan pin.' }
    $sorted.extra='unknown'
    Expect-Refusal { Get-AiwReviewedMsixPlanDigest $sorted } 'Unexpected or missing'
    $sorted.Remove('extra')
    $sorted.fullTrust='true'
    Expect-Refusal { Get-AiwReviewedMsixPlanDigest $sorted } 'Invalid Boolean'
    $sorted.fullTrust=$false
    $offlinePin=Get-AiwReviewedMsixPlanDigest $sorted
    $sorted.schema='aiw.dev/portable-msix-candidate/v2'
    $sorted.internetClient=$true
    $internetPin=Get-AiwReviewedMsixPlanDigest $sorted
    if($internetPin -ceq $offlinePin){throw 'Explicit Internet client policy did not change plan digest.'}
    $roundtrip=$sorted|ConvertTo-Json -Depth 12|ConvertFrom-Json
    if((Get-AiwReviewedMsixPlanDigest $roundtrip) -cne $internetPin){throw 'Retained V2 canonical pin drifted.'}
    $sorted.fullTrust=$true
    Expect-Refusal {Get-AiwReviewedMsixPlanDigest $sorted} 'restricted-only'
    $sorted.fullTrust=$false
    $sorted.internetClient=$false
    Expect-Refusal {Get-AiwReviewedMsixPlanDigest $sorted} 'restricted-only'
    $sorted.internetClient=$true
    $sorted.schema='aiw.dev/portable-msix-candidate/v1'
    Expect-Refusal {Get-AiwReviewedMsixPlanDigest $sorted} 'inconsistent'
    $sorted.schema='aiw.dev/portable-msix-candidate/v2'
    $sorted.Remove('internetClient')
    Expect-Refusal {Get-AiwReviewedMsixPlanDigest $sorted} 'inconsistent'
    $a=[IO.File]::OpenRead($Receipt.path); $b=[IO.File]::OpenRead($signed)
    try { Assert-AiwSignedCopyMembers $a $b } finally { $b.Dispose(); $a.Dispose() }
    $sig=Get-AuthenticodeSignature -LiteralPath $signed
    if (-not $sig.SignerCertificate -or $sig.SignerCertificate.Subject -cne $Review.plan.publisher -or $sig.TimeStamperCertificate) {
        throw 'Unexpected native development signature evidence.'
    }
    Expect-Refusal { & $entry $savedReview $savedBuild $signed } 'Windows did not validate|no trusted timestamp'
    Expect-Refusal { Assert-AiwMsixSigningPolicy $sig 'CN=Not the signing identity' } 'complete reviewed manifest Publisher'
    Expect-Refusal { & $entry $Review $Receipt $signed -Unsigned $AlternateUnsigned } 'Unsigned file differs'
    $changed=$Receipt | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $changed.planSha256='0'*64
    Expect-Refusal { & $entry $Review $changed $signed } 'matching trusted Review'
    $changedReview=$Review | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $changedReview.plan.makeAppxSha256='0'*64
    Expect-Refusal { & $entry $changedReview $Receipt $signed } 'Review plan no longer'
    $tamper=Join-Path $Root 'changed-after-signing.msix'
    Copy-Item -LiteralPath $signed -Destination $tamper
    $z=[IO.Compression.ZipFile]::Open($tamper,'Update')
    try {
        $z.GetEntry('App/data.txt').Delete()
        $w=[IO.StreamWriter]::new($z.CreateEntry('App/data.txt').Open())
        try { $w.Write('changed') } finally { $w.Dispose() }
    } finally { $z.Dispose() }
    Expect-Refusal { & $entry $Review $Receipt $tamper } 'contents differ'
    # Content type XML can change formatting when signed, not application semantics.
    foreach ($kind in 'changed-mime','new-member') {
        $malformed=Join-Path $Root ($kind+'.msix')
        # Copy and mutate on the same handle. SDK/antivirus can briefly hold a new
        # path for inspection between Copy-Item and an exclusive ZipFile.Open.
        $out=[IO.File]::Open($malformed,'CreateNew','ReadWrite','Read')
        try {
            $inputStream=[IO.File]::OpenRead($signed)
            try { $inputStream.CopyTo($out) } finally { $inputStream.Dispose() }
            $out.Position=0
            $z=[IO.Compression.ZipArchive]::new($out,'Update',$true)
            try {
            if ($kind -ceq 'new-member') {
                $w=$z.CreateEntry('extra.txt').Open(); $w.Dispose()
            } else {
                $metadata=$z.GetEntry('[Content_Types].xml')
                $r=[IO.StreamReader]::new($metadata.Open())
                try { $xmlText=$r.ReadToEnd() } finally { $r.Dispose() }
                if (-not $xmlText.Contains('application/vnd.ms-appx.manifest+xml')) { throw 'Missing fixture manifest MIME type.' }
                $metadata.Delete()
                $w=[IO.StreamWriter]::new($z.CreateEntry('[Content_Types].xml').Open())
                try { $w.Write($xmlText.Replace('application/vnd.ms-appx.manifest+xml','text/plain')) } finally { $w.Dispose() }
            }
            } finally { $z.Dispose() }
        } finally { $out.Dispose() }
        Expect-Refusal { & $entry $Review $Receipt $malformed } 'changed an approved content type|Unexpected or duplicate'
    }
    # Exercise policy edge cases independently of this intentionally untrusted native control.
    $policy=[pscustomobject]@{SignerCertificate=$sig.SignerCertificate;SignatureType='Authenticode';Status='Valid';TimeStamperCertificate=$null}
    Expect-Refusal { Assert-AiwMsixSigningPolicy $policy $Review.plan.publisher } 'no trusted timestamp'
    $policy.TimeStamperCertificate=$sig.SignerCertificate # presence only, synthetic policy input
    Assert-AiwMsixSigningPolicy $policy $Review.plan.publisher
    $policy.SignatureType='Catalog'
    Expect-Refusal { Assert-AiwMsixSigningPolicy $policy $Review.plan.publisher } 'embedded Authenticode'
    Write-Host "Signed copy controls: native signer $($sig.SignerCertificate.Subject); status $($sig.Status), timestamp absent; unsigned, wrong pin, publisher and changed payload refused."
}
