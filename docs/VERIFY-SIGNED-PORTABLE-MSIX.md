# Verify a separately signed MSIX

Keep the unsigned candidate and the Review and Build receipts from [portable MSIX assembly](PORTABLE-MSIX-CANDIDATE.md). If you need a signed Windows package, sign **a copy** using your organization's code-signing process. Install the Windows SDK x64 signing tools on the verification machine; the verifier looks for the supported x64 28000 SignTool under the machine’s Windows Kits root, then 26100 only if the first executable is absent. An untrusted tool is refused, not bypassed. The receipt records the original MakeAppx digest as provenance; that original SDK need not still be installed. The reviewed x64 or x86 architecture, execution mode and capability declaration (no added capabilities by default, or the one explicitly approved restricted Internet client permission) remain bound to the original manifest. The verifier checks the archived selected executable architecture against that same reviewed plan; x86 uses the same signature and timestamp policy. Signature verification does not measure the process token. This verifier never requests a signing identity or changes a certificate store. It does not sign, install, launch or publish anything.

**From Workbench:** after building an unsigned candidate, select **Save review and build receipts** and choose a new local JSON file. Workbench retains the exact Review and Build objects together, including any SDK version information shown during review; saving is explicit and never overwrites an existing file. Keep the JSON in a trusted folder, not with an untrusted signed copy. In **Verify a separately signed MSIX**, the current receipt pair is available immediately, or select **Open trusted receipt pair** to resume in another session. The original unsigned filename is filled automatically; choose the moved original if necessary, then choose the separately signed copy and select **Verify signed copy**. Loading receipts does not establish verification. Native V1 verification requires the exact pinned plan, including an explicit fullTrust Boolean. Reopening a partial historical receipt does not fill missing fields or create a new plan digest. The native desktop calls the same embedded verifier as the CLI; it has no signing or execution route.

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

## Verified signing control

On December 30, 2026, [run 52656827354](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/52656827354) built a first-party program that only returns zero, signed a **copy** of its MSIX with Azure Artifact Signing and an RFC 3161 SHA-256 timestamp, and verified it in a separate job without signing credentials. A second Windows machine independently verified the retained files. Both reported a valid signature for `CN=Nathan McNulty, O=Nathan McNulty, L=Soldotna, S=Alaska, C=US`, with identical manifest, payload, block map and logical content before and after signing.

| Evidence | SHA-256 |
| --- | --- |
| Original unsigned MSIX | `d1e8eae2928bbf71fbc79ee3f3b0205abde46140f90483120fbff573c2bbd827` |
| Signed copy | `4f8f071ba6063c481f56883571dc81a1c26bb3cbe2d0ff032e64f3cb7e4d9693` |
| Unchanged logical content | `2b33d293372c9442b36e3133fa3a91d93e7ba3898ca18301012bf0f7d4f1241c` |
| Approved plan | `90c6bedeeb5f27b0c65ead7c887e31e98f0766c491e333c294dc08bdbb652a6d` |

Source: `dbdde3df4bf799c91be8f0eae7625d733cccd9d3`. This was a signing verification, not an installation, isolation assessment or release. The one-time workflow was retired; normal verification needs no access to this signing identity.

For the next step, use Workbench's **Prepare test package** for either verified architecture or mode on a separate test PC, or see the [signed MSIX test workflow](SIGNED-MSIX-LIFECYCLE.md). Root-token observation is not a broad isolation claim.

### Restricted AppContainer control

[Run 52668794683](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/52668794683) at `ca291d06e244284573b3520c48397468c0157e43` built the fixed first-party `AIW.RestrictedLifecycleControl` and signed a copy. Its V1 plan has `fullTrust=false`; the signed manifest declares `windows.partialTrustApplication` and no capabilities. Both the credential-free hosted verifier and a second Windows machine verified the same full publisher above, valid signature, trusted RFC 3161 timestamp and unchanged payload.

| Evidence | SHA-256 |
| --- | --- |
| Original unsigned MSIX | `67a6d0855c8e0ca0d2a2f91d28d4728f3fee587c346a5f7b43e57b4f2d1f2fc7` |
| Signed copy | `55d89902215de764caa08980865d6e93de2006e3aaa747af57ca74a47eeac18c` |
| Unchanged logical content | `61028bee2575c6e55445c15327e76396ee1c791535c35b013c8de3d0dbd9f7fb` |
| Approved plan | `3a9fe56efb27190e6c8b04ee4bb693abfd33cb0ea388fdc2bb9e758fc636563c` |
| Manifest | `b4f4aeff0029d3d5cecb34b337c7df7ffc9af8a8d6e9d18cb796de9f14658dec` |

The one-time signing workflow was removed. This receipt covers the candidate and its declared mode only: no installation, activation, process-token observation or release occurred in the signing run.

### Restricted operator GUI signing control

[Run 52713096819](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/52713096819) at `bd38fea6125153b7ffb068df95a88f1a42760a45` assembled the fixed first-party `AIW.RestrictedOperatorControl` (x64, version 1.0.0.0, `fullTrust=false`, no declared capabilities). The [test-only source](../fixtures/msix-lifecycle/restricted-operator-control.rs) creates one visible editable field and waits for ordinary window close; it has no timer, file/network operations or automatic close. The [unsigned assembly helper](../scripts/one-shot-restricted-operator-msix.ps1) is retained for source-based reproduction; it does not acquire signing authority.

The non-credentialed build, a single signing operation on a copy, and separate non-credentialed verification all succeeded. A second Windows machine independently verified the same full publisher above, valid signature, RFC 3161 timestamp and unchanged logical content.

| Evidence | SHA-256 |
| --- | --- |
| Fixed GUI source | `c07ed8aea48d32b89c27e43846ad44fe699075266387f3865c4088bb81800965` |
| Hosted x64 executable | `8909deee9ea6bf252aa9d6142fda66891196fdcc077953be455f8df5d8afa5e6` |
| Original unsigned MSIX | `792e3b3b39997c0f370c405fdb5e83e96cfeda5aefef05b53494ce28a87cb04c` |
| Signed copy | `1077cc70ec2bf5f32545ad6b1f87575cdf26ea9d3c4db91b5bfb451637965d17` |
| Unchanged logical content | `73787487c540b59482df39f62cabca5a783b72b31dd4f96885353aa40406bb7a` |
| Approved plan | `cf5ee3406a8d17a0c6cd44d44b5fd1dec5b590fabae951480e2dbd30a644eeaa` |
| Manifest | `31f2b2002d48ec1cc1ec8a66c5e62bbdcef20297c4b3b2e41338bbc8f341b0fa` |

The verified test files and receipts were privately retained and the three transient workflow artifacts were deleted (artifact list verified empty). The one-shot signing workflow has been removed; the normal verification path remains non-credentialed. This was a signing/verification qualification for a synthetic test, not installation, operator task completion, effective isolation, or a release.

### Restricted measured-file GUI signing control

[Run 52759475749](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/52759475749) at `45a2e4c317eba2f33338ca2a02b9f85a00843ca7` assembled the fixed first-party `AIW.RestrictedFileOperatorControl` (x64, version 1.0.0.0, `fullTrust=false`, no declared capabilities). Its [test-only source at that revision](https://github.com/nathanmcnulty/app-isolation-workbench/blob/45a2e4c317eba2f33338ca2a02b9f85a00843ca7/fixtures/msix-lifecycle/packaged-file-operator-control.rs) exposes explicit Open and Save buttons, a manually editable field and ordinary window close, with only fixed input/output leaves in the package's own LocalState test folder. It does not automatically edit or save a file.

The non-credentialed build, one signing operation on a copy, and separate non-credentialed verification succeeded. An independent Windows machine verified the same full publisher above, valid signature, RFC 3161 timestamp, reviewed restricted manifest and unchanged logical content.

| Evidence | SHA-256 |
| --- | --- |
| Fixed GUI source | `46a6537d02875713056b30d7e4bd070b62103a9ba646430bb03680f192c48a54` |
| Hosted x64 executable | `b590fc8396c9dcb4df5472247d17a6318593335082974375ead75527a6602d86` |
| Original unsigned MSIX | `288d6e08558dcc6ffbfac66c98e5b5b942d1950fc67ca183bc425fbffc20ea82` |
| Signed copy | `7fa643083c8de91c230077969a4ea4b44e3e8866ca66087b31459935b15b2ebf` |
| Unchanged logical content | `6e96e32a30396d40216995381b4cbf10fe6d150f36aa8e6d69abf840952e1a02` |
| Approved plan | `30e9c115022664251330eacc355fceb703a0e1392f4adaca4beeabfa702372d6` |

The six verified files were privately retained. The three transient workflow artifacts were deleted and the run's artifact inventory was confirmed empty. This one-shot signing workflow, assembly helper and qualification fixture were removed; normal verification needs no signing authority. These are signature and unchanged-content facts, not proof of installation, application use, saved output, isolation or public release.
