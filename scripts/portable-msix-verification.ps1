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
