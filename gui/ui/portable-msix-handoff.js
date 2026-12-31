(function (root) {
  "use strict";
  const pathPattern = /^[a-z]:\\(?:[^<>:"/\\|?*\x00-\x1f]+\\)*[^<>:"/\\|?*\x00-\x1f]*$/i;
  const unsafe = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u;
  function local(value) {
    if (typeof value !== "string" || unsafe.test(value) || !pathPattern.test(value) ||
        value.slice(3).split("\\").some(s => /[. ]$/.test(s))) {
      throw new Error("Use an absolute local Windows path without ambiguous characters.");
    }
    return value;
  }
  function choices(steps) {
    return Array.from(new Set((steps || []).filter(s => s.type === "launch" && s.argumentCount === 0 &&
      typeof s.relativePath === "string" && s.relativePath.split("/").every(p => /^[a-z0-9_+(). -]+$/i.test(p) && !/[. ]$/.test(p)) &&
      /\.exe$/i.test(s.relativePath)).map(s => s.relativePath)));
  }
  function command(review, input) {
    if (!review || !/^[a-f0-9]{64}$/.test(review.manifestSha256) || !choices(review.steps).includes(input.executable)) {
      throw new Error("Verify a portable replay with a matching no-argument executable first.");
    }
    const Package = local(review.path), Aiw = local(input.cli), checkout = local(input.checkout), Output = local(input.output);
    const underPackage = path => (path.toLowerCase() + "\\").startsWith(Package.replace(/\\+$/, "").toLowerCase() + "\\");
    if ([checkout, Aiw, Output].some(underPackage) || !/\\aiw\.exe$/i.test(Aiw) || !/\.msix$/i.test(Output)) {
      throw new Error("Choose your trusted AIW checkout and aiw.exe outside the replay, and a new .msix output outside it.");
    }
    if (!/^[a-z0-9][a-z0-9.-]{2,49}$/i.test(input.name) || unsafe.test(input.name) ||
        !/^CN=[a-z0-9][a-z0-9 .-]{0,62}(, ?(?:O|OU|L|S|ST|C)=[a-z0-9][a-z0-9 .-]{0,62})*$/i.test(input.publisher) ||
        unsafe.test(input.publisher) || !/^\d+(\.\d+){3}$/.test(input.version) || unsafe.test(input.version) ||
        +input.version.split(".")[0] < 1 || input.version.split(".").some(n => +n > 65535)) {
      throw new Error("Enter a package name, publisher beginning CN=, and four-part numeric version.");
    }
    const PackageMode = input.packageMode ?? "FullTrust";
    if (!["FullTrust", "AppContainer", "AppContainerInternetClient"].includes(PackageMode)) throw new Error("Choose a supported execution mode.");
    const parameters = { PackageMode, Aiw, Package, PackageSha256: review.manifestSha256, Executable: input.executable,
      Name: input.name, Publisher: input.publisher, Version: input.version, Output };
    // Paths and identity fields are data, never interpolated PowerShell syntax.
    // Both invocations use an identical argument map; the second revalidates the plan.
    return [
      "& {", "  if ($args.Count) { throw 'Unexpected handoff arguments.' }", "  $ErrorActionPreference = 'Stop'",
      "  $request = ConvertFrom-Json -AsHashtable -InputObject @'",
      JSON.stringify({checkout, parameters}, null, 2), "'@",
      "  $entry = Join-Path $request.checkout 'scripts/New-AiwPortableMsix.ps1'",
      "  $params = $request.parameters", "  $review = & $entry @params",
      "  $review.plan | ConvertTo-Json -Depth 8 | Out-Host",
      "  Write-Host ('Reviewed MakeAppx: ' + $review.makeAppxVersion)",
      "  Write-Host ('Reviewed plan SHA-256: ' + $review.planSha256)",
      "  if ((Read-Host 'Type BUILD to create this reviewed unsigned MSIX; Enter cancels') -cne 'BUILD') { return }",
      "  & $entry @params -ApprovePlanSha256 $review.planSha256", "}",
    ].join("\n");
  }
  const api = { choices, command };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.AiwPortableMsix = api;
}(globalThis));
