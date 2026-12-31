#Requires -Version 7.6
#Requires -PSEdition Core
# Reuse the original closed-roster validator on the pinned, unchanged unsigned bytes.
# A signed copy can have new signing metadata, but not new application content.
function Get-AiwSignedCopyPath([string]$InputPath) {
    $file = Get-Item -LiteralPath $InputPath -Force -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Extension -ine '.msix' -or
        $file.Attributes -band [IO.FileAttributes]::ReparsePoint -or $file.FullName.Substring(2).Contains(':')) {
        throw 'Select an ordinary local MSIX file.'
    }
    Assert-AiwBuildLocalDirectory $file.DirectoryName
    $file.FullName
}

function Get-AiwSignedCopyTypes($Entry) {
    # A signed archive can add a MIME mapping for its signature, not reclassify
    # the manifest, block map or payload. Compare mappings, not XML formatting.
    $stream=$Entry.Open()
    try {
        $settings=[Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing='Prohibit'; $settings.XmlResolver=$null
        $settings.MaxCharactersInDocument=524288
        $reader=[Xml.XmlReader]::Create($stream,$settings)
        try { $xml=[xml]::new(); $xml.XmlResolver=$null; $xml.Load($reader) } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    $ns='http://schemas.openxmlformats.org/package/2006/content-types'
    $root=$xml.DocumentElement
    if ($root.LocalName -cne 'Types' -or $root.NamespaceURI -cne $ns -or
        $root.Attributes.Count -ne 1 -or $root.GetAttribute('xmlns') -cne $ns) { throw 'Unexpected package content types.' }
    $types=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach ($node in $root.ChildNodes) {
        if ($node.NodeType -ne 'Element' -or $node.NamespaceURI -cne $ns -or
            $node.LocalName -cnotin @('Default','Override') -or $node.Attributes.Count -ne 2 -or $node.HasChildNodes) {
            throw 'Unsupported package content type mapping.'
        }
        $keyName=if ($node.LocalName -ceq 'Default') {'Extension'} else {'PartName'}
        $key=$node.GetAttribute($keyName); $mime=$node.GetAttribute('ContentType')
        if (-not $key -or -not $mime) { throw 'Incomplete package content type mapping.' }
        $types.Add($node.LocalName+':'+$key,$mime)
    }
    return ,$types
}

function Assert-AiwSignedCopyTypes($Original,$Signed,[bool]$WithCatalog) {
    $before=Get-AiwSignedCopyTypes $Original
    $after=Get-AiwSignedCopyTypes $Signed
    foreach ($k in $before.Keys) {
        if (-not $after.ContainsKey($k) -or $after[$k] -cne $before[$k]) { throw 'Signing changed an approved content type.' }
        $null=$after.Remove($k)
    }
    $allowed=@{'Override:/AppxSignature.p7x'='application/vnd.ms-appx.signature'}
    if ($WithCatalog) { $allowed['Override:/AppxMetadata/CodeIntegrity.cat']='application/vnd.ms-pkiseccat' }
    if ($after.Count -ne $allowed.Count) { throw 'Missing or extra signing content type.' }
    foreach ($k in $allowed.Keys) {
        if (-not $after.ContainsKey($k) -or $after[$k] -cne $allowed[$k]) { throw 'Unexpected signing content type.' }
    }
}

function Assert-AiwSignedCopyMembers([IO.Stream]$Original, [IO.Stream]$Signed) {
    $Original.Position=0; $Signed.Position=0
    $source = [IO.Compression.ZipArchive]::new($Original,'Read',$true)
    try {
        $copy = [IO.Compression.ZipArchive]::new($Signed,'Read',$true)
        try {
            # Exact archive member spelling is significant. Do not extract or reinterpret any path.
            $remaining = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
            foreach ($entry in $source.Entries) { $remaining.Add($entry.FullName,$entry) }
            $signatureSeen=$false; $catalogSeen=$false
            foreach ($entry in $copy.Entries) {
                if ($entry.FullName -ceq 'AppxSignature.p7x') {
                    if ($signatureSeen -or $entry.Length -eq 0) { throw 'Duplicate or empty package signature.' }
                    $signatureSeen=$true; continue
                }
                if ($entry.FullName -ceq 'AppxMetadata/CodeIntegrity.cat') {
                    if ($catalogSeen -or $entry.Length -eq 0) { throw 'Duplicate or empty signing catalog.' }
                    $catalogSeen=$true; continue
                }
                if (-not $remaining.ContainsKey($entry.FullName)) { throw 'Unexpected or duplicate signed package member.' }
                $before=$remaining[$entry.FullName]; $null=$remaining.Remove($entry.FullName)
                # Signing adds the OPC content type for the signature part.
                if ($entry.FullName -ceq '[Content_Types].xml') { continue }
                if ($before.Length -ne $entry.Length) { throw 'Signed package contents differ from the approved unsigned package.' }
                $a=$before.Open()
                try { $expected=[Security.Cryptography.SHA256]::HashData($a) } finally { $a.Dispose() }
                $b=$entry.Open()
                try { $actual=[Security.Cryptography.SHA256]::HashData($b) } finally { $b.Dispose() }
                if (-not [Security.Cryptography.CryptographicOperations]::FixedTimeEquals($expected,$actual)) {
                    throw 'Signed package contents differ from the approved unsigned package.'
                }
            }
            if ($remaining.Count) { throw 'Signed package is missing approved contents.' }
            if (-not $signatureSeen) { throw 'The copy does not contain an embedded MSIX signature.' }
            Assert-AiwSignedCopyTypes ($source.GetEntry('[Content_Types].xml')) ($copy.GetEntry('[Content_Types].xml')) $catalogSeen
            $block=$source.GetEntry('AppxBlockMap.xml').Open()
            try {
                $settings=[Xml.XmlReaderSettings]::new(); $settings.DtdProcessing='Prohibit'; $settings.XmlResolver=$null
                $reader=[Xml.XmlReader]::Create($block,$settings)
                try {
                    $null=$reader.MoveToContent()
                    if ($reader.LocalName -cne 'BlockMap' -or $reader.NamespaceURI -cne 'http://schemas.microsoft.com/appx/2010/blockmap' -or
                        $reader.GetAttribute('HashMethod') -cne 'http://www.w3.org/2001/04/xmlenc#sha256') { throw 'Expected a SHA-256 MSIX block map.' }
                } finally { $reader.Dispose() }
            } finally { $block.Dispose() }
        } finally { $copy.Dispose() }
    } finally { $source.Dispose() }
}

function Assert-AiwMsixSigningPolicy($Signature,[string]$Publisher) {
    $cert=$Signature.SignerCertificate
    if (-not $cert -or $cert.Subject -cne $Publisher) { throw 'Signer does not match the complete reviewed manifest Publisher.' }
    if ([string]$Signature.SignatureType -cne 'Authenticode') { throw 'Windows did not identify an embedded Authenticode signature.' }
    if ([string]$Signature.Status -cne 'Valid') {
        $timestamp=if ($Signature.TimeStamperCertificate) {'present but not qualified'} else {'absent'}
        throw "Windows did not validate the embedded signature: $($Signature.Status); timestamp $timestamp. No verified receipt."
    }
    if (-not $Signature.TimeStamperCertificate) { throw 'Windows verified the signer but no trusted timestamp was reported. No verified receipt.' }
}

function Get-AiwSignedCopySignTool([string]$SdkRoot = (Get-AiwMachineSdkRoot)) {
    # Independent verifier: no historical MakeAppx need and no tool from the receipt.
    (Get-AiwMachineSdkTool SignTool $SdkRoot).path
}

function Get-AiwMsixSignToolEvidence([string]$Package) {
    $tool=Get-AiwSignedCopySignTool
    $held=[IO.File]::OpenRead($tool)
    try {
        $trust=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $tool -ErrorAction Stop
        if ($trust.Status -ne 'Valid' -or $trust.SignerCertificate.Subject -cnotmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') { throw 'The installed SDK SignTool is not trusted as signed by Microsoft.' }
        $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($held)).ToLowerInvariant()
        # /tw makes missing timestamps a warning; accept only exit 0, not warning 2.
        $PSNativeCommandUseErrorActionPreference=$false
        $null=& $tool verify /pa /all /tw $Package 2>&1
        [pscustomobject]@{ exitCode=$LASTEXITCODE; toolSha256=$digest }
    } finally { $held.Dispose() }
}

# V1 plan pins use the builder's declared field order, not JSON object order.
function ConvertTo-AiwOrderedMsixRecord($Record,[Collections.IDictionary]$Schema) {
    $keys=if ($Record -is [Collections.IDictionary]) { @($Record.Keys) } else { @($Record.PSObject.Properties.Name) }
    if (@($keys).Count -ne $Schema.Count) { throw 'Unexpected or missing V1 plan fields.' }
    $ordered=[ordered]@{}
    foreach ($k in $Schema.Keys) {
        if ($keys -cnotcontains $k) { throw 'Unexpected or missing V1 plan fields.' }
        $v=$Record.$k
        switch ($Schema[$k]) {
            'string' { if ($v -isnot [string]) { throw 'Invalid string field in V1 plan.' } }
            'int'    { if (($v -isnot [int] -and $v -isnot [long]) -or $v -lt 0) { throw 'Invalid size field in V1 plan.' } }
            'bool'   { if ($v -isnot [bool]) { throw 'Invalid Boolean field in V1 plan.' } }
            'files'  {
                if ($v -isnot [array]) { throw 'Invalid payload in V1 plan.' }
                $fileSchema=[ordered]@{source='string';destination='string';size='int';sha256='string'}
                $v=@(foreach ($file in $v) { ConvertTo-AiwOrderedMsixRecord $file $fileSchema })
            }
        }
        $ordered[$k]=$v
    }
    return $ordered
}

function Get-AiwReviewedMsixPlanDigest($Plan) {
    $schema=[ordered]@{schema='string';sourcePackage='string';sourcePackageSha256='string';name='string'
        publisher='string';version='string';architecture='string';fullTrust='bool';executable='string'
        payload='files';manifestSha256='string';logoSha256='string';verificationEngine='string'
        verificationEngineSha256='string';makeAppxSha256='string';output='string'}
    $internet=Get-AiwPortableMsixInternetClient $Plan
    if($Plan.schema -ceq 'aiw.dev/portable-msix-candidate/v2' -and $internet){
        $schema.Insert(8,'internetClient','bool')
    }elseif($Plan.schema -cne 'aiw.dev/portable-msix-candidate/v1' -or $internet){
        throw 'Unsupported or inconsistent reviewed package capability policy.'
    }
    $ordered=ConvertTo-AiwOrderedMsixRecord $Plan $schema
    Get-AiwMsixDigest ([Text.Encoding]::UTF8.GetBytes(($ordered | ConvertTo-Json -Depth 8 -Compress)))
}

function Test-AiwSignedCopy($Review,$BuildReceipt,[string]$Unsigned,[string]$SignedCopy) {
    if ($Review.status -cne 'review' -or $BuildReceipt.status -cne 'pre-sign candidate' -or
        $BuildReceipt.signed -isnot [bool] -or $BuildReceipt.signed -or
        $Review.plan.schema -cnotin @('aiw.dev/portable-msix-candidate/v1','aiw.dev/portable-msix-candidate/v2') -or
        $Review.planSha256 -cnotmatch '\A[a-f0-9]{64}\z' -or $Review.planSha256 -cne $BuildReceipt.planSha256 -or
        $BuildReceipt.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or $BuildReceipt.contentSha256 -cnotmatch '\A[a-f0-9]{64}\z') {
        throw 'Use the matching trusted Review and pre-sign Build receipts.'
    }
    $planPin=Get-AiwReviewedMsixPlanDigest $Review.plan
    $internet=Get-AiwPortableMsixInternetClient $Review.plan
    $buildKeys=if($BuildReceipt -is [Collections.IDictionary]){@($BuildReceipt.Keys)}else{@($BuildReceipt.PSObject.Properties.Name)}
    if(($buildKeys -ccontains 'internetClient') -ne $internet -or
        ($internet -and ($BuildReceipt.internetClient -isnot [bool] -or !$BuildReceipt.internetClient))){
        throw 'Build receipt capability differs from the reviewed package.'
    }
    if ($planPin -cne $Review.planSha256) { throw 'Review plan no longer matches its trusted digest.' }
    if ($Review.plan.architecture -cnotin @('x64','x86')) { throw 'Unsupported reviewed package architecture.' }
    $u=Get-AiwSignedCopyPath $Unsigned
    $s=Get-AiwSignedCopyPath $SignedCopy
    if ($u -ieq $s) { throw 'Keep the original unsigned package and select a separately signed copy.' }
    $original=[IO.File]::OpenRead($u)
    try {
        $originalHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($original)).ToLowerInvariant()
        if ($originalHash -cne $BuildReceipt.sha256) { throw 'Unsigned file differs from the trusted Build receipt.' }
        $original.Position=0
        $content=Test-AiwPortableMsixArchive $original $Review.plan
        if ($content -cne $BuildReceipt.contentSha256) { throw 'Unsigned contents differ from the trusted Build receipt.' }
        $signed=[IO.File]::OpenRead($s)
        try {
            Assert-AiwSignedCopyMembers $original $signed
            $signed.Position=0
            $signedHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($signed)).ToLowerInvariant()
            $sig=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $s -ErrorAction Stop
            $native=Get-AiwMsixSignToolEvidence $s
            Assert-AiwMsixSigningPolicy $sig $Review.plan.publisher
            if ($native.exitCode -ne 0) { throw "SignTool could not verify all signatures and timestamps (exit $($native.exitCode)). No verified receipt." }
            Assert-AiwPublishedMsixDigest $s $signedHash
            $proof=[ordered]@{
                status='verified signed candidate'; verified=$true; planSha256=$BuildReceipt.planSha256
                unsignedSha256=$originalHash; signedSha256=$signedHash; contentSha256=$content
                packageName=$Review.plan.name; version=$Review.plan.version; publisher=$sig.SignerCertificate.Subject
                signerCertificateSha256=(Get-AiwMsixDigest $sig.SignerCertificate.RawData)
                timestampCertificateSha256=(Get-AiwMsixDigest $sig.TimeStamperCertificate.RawData)
                originalMakeAppxSha256=$Review.plan.makeAppxSha256; verifierSignToolSha256=$native.toolSha256
                signatureStatus=[string]$sig.Status; timestampPresent=$true; blockMapDigest='SHA256'
                installationTested=$false; isolationTested=$false
            }
            if($internet){$proof.Add('internetClient',$true)}
            [pscustomobject]$proof
        } finally { $signed.Dispose() }
    } finally { $original.Dispose() }
}
