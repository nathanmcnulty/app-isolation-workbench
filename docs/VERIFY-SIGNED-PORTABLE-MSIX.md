# Verify a separately signed MSIX

Keep the unsigned candidate and the Review and Build receipts from [portable MSIX assembly](PORTABLE-MSIX-CANDIDATE.md). If you need a signed Windows package, sign **a copy** using your organization's code-signing process. Install the Windows SDK x64 signing tools on the verification machine; the verifier looks for the supported x64 28000 SignTool under the machine’s Windows Kits root, then 26100 only if the first executable is absent. An untrusted tool is refused, not bypassed. The receipt records the original MakeAppx digest as provenance; that original SDK need not still be installed. This verifier never requests a signing identity or changes a certificate store. It does not sign, install, launch or publish anything.

This first version consumes **CLI-captured** assembly receipts. Workbench does not yet provide both receipts for this command. In the trusted x64 PowerShell session used for [CLI assembly](PORTABLE-MSIX-CANDIDATE.md):

```powershell
$review = .\scripts\New-AiwPortableMsix.ps1 @candidate
# Review the displayed plan before approving it.
$built = .\scripts\New-AiwPortableMsix.ps1 @candidate -ApprovePlanSha256 $review.planSha256
# Have your signing process sign a copy of $built.path, not the original.
$verified = .\scripts\Test-AiwSignedPortableMsix.ps1 -Review $review -BuildReceipt $built -SignedCopy C:\Packages\Signed\Editor.msix
$verified | Format-List
```

Use the actual Build result in `$built` and its matching Review result in `$review`, not files supplied with the signed copy. If you retained them as JSON, reopen each with `Get-Content -Raw -LiteralPath ... | ConvertFrom-Json`. The default unsigned path is the Build receipt's path; pass `-Unsigned` if you moved the unchanged original. Use local directories writable only by trusted operators.

Success means that on **this Windows machine**, the embedded package signature is valid, its complete signer subject matches the approved manifest Publisher, the installed Microsoft-signed Windows SDK SignTool verified all signatures without a missing-timestamp warning, a timestamp certificate is present, and the approved application files, logo and manifest are unchanged. The receipt lists the exact original and signed archive hashes, the unchanged logical content hash and the approved plan hash. Unsigned or untrusted copies, a missing timestamp, a different publisher and changed or extra contents are refused. A self-signed lab package that Windows does not trust cannot produce a verified receipt.

This does not establish installability, runtime behavior, isolation or a public release. See [Microsoft's MSIX signing guidance](https://learn.microsoft.com/windows/msix/package/signing-known-issues) for the full Publisher match and signing digest requirements.

**Developer check:** add `-SignedCopyControl` to the documented native portable packaging test. It uses a short-lived certificate for the project-owned control, signs a fresh copy without a timestamp, and expects verification to refuse it. It does not install a certificate, contact a timestamp service, or exercise a production signing identity.
