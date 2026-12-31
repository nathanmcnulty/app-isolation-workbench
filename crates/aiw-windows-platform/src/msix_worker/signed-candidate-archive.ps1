#Requires -Version 7.6
#Requires -PSEdition Core
# Use the same exact requested manifest identity/mode before and after install.
function Assert-AiwLifecycleManifest([xml]$Xml,$Request) {
 Assert-AiwPortableMsixManifest $Xml $Request.packageName $Request.publisher $Request.version $Request.architecture $Request.executable $Request.fullTrust (Get-AiwPortableMsixInternetClient $Request)
}
# Read the signed archive independently of host verification, reusing the
# canonical logical roster and manifest domain checks.
function Assert-AiwReviewedSignedArchive([string]$Path,$Request) {
 $plan=[ordered]@{name=$Request.packageName;publisher=$Request.publisher;version=$Request.version;
   architecture=$Request.architecture;executable=$Request.executable;fullTrust=$Request.fullTrust;
   payload=$Request.payload;manifestSha256=$Request.manifestSha256;logoSha256=$Request.logoSha256}
 if(Get-AiwPortableMsixInternetClient $Request){$plan.internetClient=$true}
 $stream=[IO.File]::OpenRead($Path)
 try {$content=Test-AiwPortableMsixLogicalArchive $stream $plan $true}finally{$stream.Dispose()}
 if($content -cne $Request.contentSha256){throw 'Signed logical content digest differs from reviewed receipt.'}
}
