# Dependency notices for the neutral desktop distribution

The flat `aiw.dev/desktop-package/v0alpha4` distribution has an existing
`THIRD-PARTY-NOTICES.txt` entry. `scripts/build-desktop-package.ps1` now
generates a candidate notice inventory in that entry before calculating the
receipt. It does not change signing, publication, or the package schema.
An unavailable inventory leaves the explicitly incomplete development notice
in place. Public publication remains paused pending review.

## Reproduce the inventory

After the normal locked Windows release builds, from a clean checkout with
the usual Cargo registry sources already available:

```powershell
$revision = (git rev-parse HEAD).Trim()
$notice = .\scripts\build-third-party-notices.ps1 -RepositoryRoot $PWD -SourceRevision $revision
$notice.unresolved
$notice.text
```

This is read-only with respect to the source and does not compile, install
a Cargo extension, or fetch dependencies. It uses the existing release
target, build selections and defaults: root CLI + MSIX worker with stable
Cargo, root guest agent with the selected Cargo toolchain, and the separate
GUI manifest with stable Cargo; all request x64 Windows MSVC and static CRT
during their regular release builds. Target-filtered metadata locates the
registry package files, while locked trees select their release dependency
and feature rosters. The normal, non-proc-macro graph contributes license
texts; the separate normal+build inventory excludes dev dependencies and
identifies build-only/proc-macro candidates. This is **not** a link map;
generated code, embedded assets and native libraries need independent review.
The output records exact lock checksums, resolved package versions, sources,
registry checksums, feature sets, source revision and Rust toolchain, and
deduplicates the actual license/copyright/notice texts by SHA-256.

The small reviewed overrides cover known omissions in registry packages:
the two WebView2 Rust bindings' MIT notice, alloc-stdlib's upstream BSD
notice, Microsoft's versioned WebView2 SDK loader license, and the bundled
Tauri JS API/plugin assets (including conservative tslib helper attribution).
They identify exact source releases and local asset hashes. The WebView2
Runtime itself is not shipped. Review changed source versions or content
instead of treating an old override as reusable clearance.

The desktop resolves `option-ext 0.2.0` under MPL-2.0. The notice records
the immutable upstream source revision and the exact registry source archive
URL/checksum; make sure recipients can actually obtain that source under
MPL-2.0 (see [Mozilla's explanation](https://www.mozilla.org/en-US/MPL/2.0/FAQ/)).
The local cached archive can be measured offline; this is not evidence of a
fresh download or future public availability. Do not silently change those
links or assert that AIW relicenses dependency code.

## What remains before shipping

The Rust standard library copyright inventory is included from the actual
toolchain (original HTML is retained as text), with supplementary installed
license texts. Those toolchain notices are conservative reference material,
not an assertion that every listed dependency is linked. The Cargo graph also
does not establish which static MSVC/UCRT/SDK libraries the linker selected or
the applicable redistribution terms for the build tools. Capture actual
toolset/link evidence and review the corresponding [Microsoft toolset
terms](https://visualstudio.microsoft.com/license-terms/) and
[redistribution guidance](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files)
before publication. Review the exact dependency-specific notices and any
source or attribution obligations; a candidate inventory, signed executable,
or vulnerability scan does not itself establish legal clearance.

No additional release process is implied for an unsigned local development
build. A completed reviewed notice file belongs in the existing package, not
in another package format.
