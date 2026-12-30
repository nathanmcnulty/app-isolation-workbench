# Verify a separately signed MSIX

Keep the unsigned candidate and the Review and Build receipts from [portable MSIX assembly](PORTABLE-MSIX-CANDIDATE.md). If you need a signed Windows package, sign **a copy** using your organization's code-signing process. Install the Windows SDK x64 signing tools on the verification machine; the verifier looks for the supported x64 28000 SignTool under the machine’s Windows Kits root, then 26100 only if the first executable is absent. An untrusted tool is refused, not bypassed. The receipt records the original MakeAppx digest as provenance; that original SDK need not still be installed. This verifier never requests a signing identity or changes a certificate store. It does not sign, install, launch or publish anything.

**From Workbench:** after building an unsigned candidate, select **Save review and build receipts** and choose a new local JSON file. Workbench retains the exact Review and Build objects together, including any SDK version information shown during review; saving is explicit and never overwrites an existing file. Keep the JSON in a trusted folder, not with an untrusted signed copy. In **Verify a separately signed MSIX**, the current receipt pair is available immediately, or select **Open trusted receipt pair** to resume in another session. The original unsigned filename is filled automatically; choose the moved original if necessary, then choose the separately signed copy and select **Verify signed copy**. Loading receipts does not establish verification. The native desktop calls the same embedded verifier as the CLI; it has no signing or execution route.

If you use [CLI assembly](PORTABLE-MSIX-CANDIDATE.md), the same verifier consumes the actual Review and Build results directly. In the trusted x64 PowerShell session:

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

**Developer check:** add `-SignedCopyControl` to the documented native portable packaging test. It uses a short-lived certificate for the project-owned control, signs a fresh copy without a timestamp, and expects verification to refuse it. It does not install a certificate, contact a timestamp service, or exercise a production signing identity. Combine it with the documented `-WorkbenchNativeControl` option to reuse that same inert signed-copy fixture against the actual native Review/Build receipt pair and Workbench verification route. The native check must reach signature/timestamp policy, not fail on a filesystem or file-sharing error.

For a verified candidate's next standalone development test (not an isolation claim), see [Test a signed MSIX in the disposable worker](SIGNED-MSIX-LIFECYCLE.md).
