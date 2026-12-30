#Requires -Version 7.6
#Requires -PSEdition Core
# Local, inert path-policy fixture. No SDK tools are launched or installed.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'powershell-runtime.ps1')
$null=Assert-AiwPowerShellRuntime
. (Join-Path $PSScriptRoot 'local-directory.ps1')
. (Join-Path $PSScriptRoot 'machine-sdk.ps1')
. (Join-Path $PSScriptRoot 'portable-msix-verification.ps1')
. (Join-Path $PSScriptRoot 'signed-portable-msix-verification.ps1')
function Expect-Refusal([scriptblock]$Action,[string]$Reason) {
    try { & $Action | Out-Null } catch { if ($_.Exception.Message -notmatch $Reason) { throw }; return }
    throw "Expected refusal: $Reason"
}
$root=Join-Path ([IO.Path]::GetTempPath()) ('aiw-machine-sdk-test-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($root)
try {
    foreach ($name in 'MakeAppx','SignTool') {
        $fixture=Join-Path $root $name
        $old=Join-Path $fixture ('bin\10.0.26100.0\x64\'+$name.ToLowerInvariant()+'.exe')
        $latest=Join-Path $fixture ('bin\10.0.28000.0\x64\'+$name.ToLowerInvariant()+'.exe')
        Expect-Refusal { Get-AiwMachineSdkTool $name $fixture } 'Pinned .+ is missing'
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($old))
        [IO.File]::WriteAllText($old,'inert older pathname fixture')
        $selected=Get-AiwMachineSdkTool $name $fixture
        if ($selected.path -cne $old -or $selected.version -cne '10.0.26100.7705') { throw 'Missing latest did not select reviewed older path.' }
        $latestParent=[IO.Path]::GetDirectoryName($latest)
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($latestParent))
        $target=Join-Path $fixture 'owned-junction-target'
        $null=[IO.Directory]::CreateDirectory($target)
        $null=New-Item -ItemType Junction -Path $latestParent -Target $target
        try { Expect-Refusal { Get-AiwMachineSdkTool $name $fixture } 'redirect or non-directory' }
        finally { [IO.Directory]::Delete($latestParent) }
        if (-not [IO.Directory]::Exists($target)) { throw 'Owned junction target unexpectedly removed.' }
        $null=[IO.Directory]::CreateDirectory($latest)
        Expect-Refusal { Get-AiwMachineSdkTool $name $fixture } 'cannot be a redirect or directory'
        [IO.Directory]::Delete($latest)
        [IO.File]::WriteAllText($latest,'inert latest pathname fixture')
        $selected=Get-AiwMachineSdkTool $name $fixture
        if ($selected.path -cne $latest -or $selected.version -cne '10.0.28000.3231') { throw 'Latest did not take precedence over older.' }
        $restrictedFile=$latest
        $acl=Get-Acl -LiteralPath $restrictedFile
        $deny=Get-Acl -LiteralPath $restrictedFile
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::ReadAndExecute,[Security.AccessControl.AccessControlType]::Deny)
        $deny.AddAccessRule($rule)
        try {
            Set-Acl -LiteralPath $restrictedFile -AclObject $deny
            Expect-Refusal { Get-AiwMachineSdkTool $name $fixture } 'denied|access|permission'
        } finally {
            # Reset only this newly-created fixture file to inherited permissions.
            & icacls.exe $restrictedFile /reset | Out-Null
            if ($LASTEXITCODE) { throw 'Could not restore owned fixture ACL.' }
        }
        if ($name -eq 'MakeAppx') {
            Expect-Refusal { Get-AiwPortableMsixTool $fixture } 'not the reviewed x64 10.0.28000.3231 binary'
        } else {
            if ((Get-AiwSignedCopySignTool $fixture) -cne $latest) { throw 'SignTool wrapper differs from common selection.' }
            # The caller refuses non-Microsoft bytes before any tool invocation.
            & {
                function Get-AiwSignedCopySignTool { $latest }
                Expect-Refusal { Get-AiwMsixSignToolEvidence 'not-a-package.msix' } 'not trusted as signed by Microsoft'
            }
        }
    }
    Expect-Refusal { Get-AiwMachineSdkTool 'unregistered' $root } 'ValidateSet'
    $make=Get-AiwPortableMsixTool
    $sign=Get-AiwSignedCopySignTool
    $signature=Get-AuthenticodeSignature -LiteralPath $sign
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -cnotmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
        throw 'Actual installed SignTool signature was not valid Microsoft Authenticode.'
    }
    [pscustomobject]@{passed=$true;makeAppxVersion=$make.version;makeAppxSha256=$make.sha256;signToolVersion=(Get-Item -LiteralPath $sign).VersionInfo.ProductVersion;signToolSha256=(Get-FileHash -LiteralPath $sign).Hash.ToLowerInvariant();signToolSignature=[string]$signature.Status}
} finally {
    if ([IO.Path]::GetDirectoryName($root).TrimEnd('\') -ceq [IO.Path]::GetTempPath().TrimEnd('\') -and
        [IO.Path]::GetFileName($root) -cmatch '^aiw-machine-sdk-test-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $root -Force -Recurse
    }
}