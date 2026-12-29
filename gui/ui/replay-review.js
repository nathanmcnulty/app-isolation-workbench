(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const invoke = window.__TAURI__?.core?.invoke;
  const clean = window.AiwDisplay.clean;
  const changeLabels = {
    manifestBytes: "manifest bytes",
    project: "project",
    compiledPlan: "compiled plan",
    portablePayload: "portable payload",
    inputs: "inputs",
    steps: "workflow steps",
    expectedOutputs: "expected outputs",
    requestedRunConditions: "requested run conditions",
  };
  const chooseCandidate = $("chooseReplayCandidate");
  const chooseAgent = $("chooseReplayAgent");
  const chooseEvidence = $("chooseReplayEvidence");
  const chooseBaseline = $("chooseReplayBaseline");
  const clearBaseline = $("clearReplayBaseline");
  const reviewButton = $("reviewReplay");
  const candidate = $("replayCandidate");
  const baseline = $("replayBaseline");
  const packageType = $("replayType");
  const expectedHash = $("replayExpectedHash");
  const isMsi = () => packageType.value === "msi";
  const manifestPin = () => expectedHash.value.trim().toLowerCase();
  const installer = $("replayMsiInstaller");
  const entryPoint = $("replayMsiEntryPoint");
  const result = $("replayReviewResult");
  const status = $("replayReviewStatus");
  const pin = $("replayReviewPin");
  const changes = $("replayReviewChanges");
  const preparePortable = $("preparePortableReplay");
  const generateCommand = $("generateReplayCommand");
  const handoffCommand = $("replayHandoffCommand");
  const handoffStatus = $("replayHandoffStatus");
  const handoffFields = {
    cli: $("replayHandoffCli"),
    guestAgent: $("replayHandoffGuestAgent"),
    guestAgentSha256: $("replayHandoffAgentSha256"),
    evidenceParent: $("replayHandoffEvidence"),
    operator: $("replayHandoffOperator"),
  };
  let busy = false;
  let reviewedCandidate = null;
  let msixReview = null;
  const msixInputs = { executable: $("msixExecutable"), name: $("msixName"), publisher: $("msixPublisher"),
    version: $("msixVersion"), checkout: $("msixCheckout"), cli: $("msixCli"), output: $("msixOutput") };
  function clearMsixCommand() {
    $("msixCommand").value = "";
    $("msixCommandField").classList.toggle("hidden", true);
    $("msixStatus").textContent = "";
  }
  function setMsixReview(review) {
    clearMsixCommand();
    msixReview = null;
    $("msixBridge").open = false;
    $("msixBridge").classList.toggle("hidden", true);
    for (const field of ["name", "publisher", "output"]) msixInputs[field].value = "";
    msixInputs.version.value = "1.0.0.0";
    const paths = review ? window.AiwPortableMsix.choices(review.steps) : [];
    msixInputs.executable.replaceChildren(...paths.map(path => {
      const option = document.createElement("option");
      option.value = option.textContent = path;
      return option;
    }));
    if (paths.length) {
      msixReview = review;
      $("msixBridge").classList.toggle("hidden", false);
    }
  }

  function clearCommand() {
    handoffCommand.value = "";
    $("replayHandoffOutput").classList.toggle("hidden", true);
    handoffStatus.textContent = "";
  }

  function portableInputs() {
    return {
      guestAgent: handoffFields.guestAgent.value.trim(),
      guestAgentSha256: handoffFields.guestAgentSha256.value.trim().toLowerCase(),
      evidenceParent: handoffFields.evidenceParent.value.trim(),
      operator: handoffFields.operator.value.trim(),
    };
  }

  function canPreparePortable() {
    const { guestAgent, guestAgentSha256, evidenceParent, operator } = portableInputs();
    return !!invoke && !busy && reviewedCandidate &&
      /^[a-f0-9]{64}$/.test(reviewedCandidate.manifestSha256) &&
      /^(?!0{64}$)[a-f0-9]{64}$/.test(guestAgentSha256) &&
      !!guestAgent && !!evidenceParent && !!operator;
  }

  function updateControls() {
    const msi = isMsi();
    for (const el of [...Object.values(msixInputs), $("generateMsixHandoff"), $("chooseMsixCheckout"), $("chooseMsixCli"), $("chooseMsixOutput")]) el.disabled = !msixReview || busy || !invoke;
    packageType.disabled = expectedHash.disabled = busy || !invoke;
    $("replayExpectedHashField").classList.toggle("hidden", !msi);
    $("replayBaselineField").classList.toggle("hidden", msi);
    $("replayHandoffOperatorField").classList.toggle("hidden", false);
    $("replayHandoffCliField").classList.toggle("hidden", !msi);
    $("replayPortableHelp").classList.toggle("hidden", msi);
    $("replayMsiHelp").classList.toggle("hidden", !msi);
    preparePortable.classList.toggle("hidden", false);
    generateCommand.classList.toggle("hidden", !msi);
    for (const field of Object.values(handoffFields)) field.disabled = busy || !invoke;
    clearBaseline.classList.toggle("hidden", msi);
    chooseCandidate.disabled = chooseBaseline.disabled = busy || !invoke;
    chooseAgent.disabled = chooseEvidence.disabled = busy || !invoke;
    chooseBaseline.disabled ||= msi;
    clearBaseline.disabled = busy || msi || !baseline.value;
    reviewButton.disabled = busy || !invoke || !candidate.value || (msi && !/^[a-f0-9]{64}$/.test(manifestPin()));
    preparePortable.disabled = !canPreparePortable();
    generateCommand.disabled = busy || !msi || !reviewedCandidate;
  }

  function clearReview(message) {
    setMsixReview(null);
    reviewedCandidate = null;
    clearCommand();
    result.classList.toggle("hidden", true);
    changes.classList.toggle("hidden", true);
    changes.textContent = "";
    $("replayReviewMode").textContent = "";
    $("replayReviewDetails").textContent = "";
    for (const field of [installer, entryPoint]) {
      field.textContent = "";
      field.classList.toggle("hidden", true);
    }
    pin.value = "";
    status.textContent = message;
  }

  async function withBusy(work) {
    if (busy || !invoke) return;
    busy = true;
    updateControls();
    try {
      await work();
    } catch (error) {
      clearReview(clean(error?.message || error));
    } finally {
      busy = false;
      updateControls();
    }
  }

  function selectionChanged() {
    clearReview(candidate.value ? "Ready to verify the selected packages." : "Choose a candidate package to begin.");
    updateControls();
  }

  function choose(input, kind = "workspace", onChange = selectionChanged) {
    return withBusy(async () => {
      const selected = await invoke("choose_input", { kind });
      if (selected != null) {
        input.value = selected;
        onChange();
      }
    });
  }

  window.AiwOpenExportedMsi = (path, digest) => {
    if (busy || !invoke) return;
    packageType.value = "msi";
    candidate.value = path;
    expectedHash.value = digest;
    selectionChanged();
    $("workflowView").click();
    reviewButton.focus();
    reviewButton.click();
  };

  chooseCandidate.addEventListener("click", () => choose(candidate));
  for (const field of Object.values(msixInputs)) {
    field.addEventListener("input", clearMsixCommand);
    field.addEventListener("change", clearMsixCommand);
  }
  for (const [id, field, kind] of [["chooseMsixCheckout","checkout","workspace"],["chooseMsixCli","cli","msix-cli"],["chooseMsixOutput","output","msix-output"]]) {
    $(id).addEventListener("click", () => { if (msixReview) return choose(msixInputs[field], kind, clearMsixCommand); });
  }
  $("generateMsixHandoff").addEventListener("click", () => {
    clearMsixCommand();
    if (!msixReview || busy) return;
    try {
      const inputs = Object.fromEntries(Object.entries(msixInputs).map(([key, el]) => [key, el.value]));
      $("msixCommand").value = window.AiwPortableMsix.command(msixReview, inputs);
      $("msixCommandField").classList.toggle("hidden", false);
    } catch (error) { $("msixStatus").textContent = clean(error.message); }
  });
  chooseAgent.addEventListener("click", () => choose(handoffFields.guestAgent, "assessment-agent", clearCommand));
  chooseEvidence.addEventListener("click", () => choose(handoffFields.evidenceParent, "workspace", clearCommand));
  packageType.addEventListener("change", selectionChanged);
  expectedHash.addEventListener("input", selectionChanged);
  chooseBaseline.addEventListener("click", () => choose(baseline));
  clearBaseline.addEventListener("click", () => {
    if (busy) return;
    baseline.value = "";
    selectionChanged();
  });
  Object.values(handoffFields).forEach((field) => field.addEventListener("input", () => {
    clearCommand();
    updateControls();
  }));
  preparePortable.addEventListener("click", () => {
    if (!canPreparePortable()) return;
    const args = {
      ...portableInputs(),
      package: reviewedCandidate.path,
      expectedManifestSha256: reviewedCandidate.manifestSha256,
    };
    return withBusy(async () => {
      await invoke(isMsi() ? "prepare_msi_replay" : "prepare_portable_replay", args);
      // The existing desktop workflow owns the new plan, approval and Start.
      // Require a fresh package review before submitting another preparation.
      clearReview("Preparation requested. Follow the desktop workflow to review the fresh plan.");
    });
  });
  generateCommand.addEventListener("click", () => {
    if (generateCommand.disabled) return;
    clearCommand();
    try {
      const inputs = Object.fromEntries(Object.entries(handoffFields).map(([name, field]) => [name, field.value]));
      handoffCommand.value = window.AiwReplayHandoff.buildCommand(reviewedCandidate, inputs);
      $("replayHandoffOutput").classList.toggle("hidden", false);
      handoffStatus.textContent = "Preparation command ready for manual review.";
    } catch (error) {
      handoffStatus.textContent = clean(error.message);
    }
  });

  reviewButton.addEventListener("click", () => {
    if (reviewButton.disabled) return;
    return withBusy(async () => {
      clearReview("Verifying the selected packages…");
      if (isMsi()) {
        const review = await invoke("review_msi_replay_package", {
          candidate: candidate.value, expectedManifestSha256: manifestPin(),
        });
        const manifest = review.manifest;
        const selection = manifest.originalSelection;
        reviewedCandidate = { type: "msi", path: candidate.value, manifestSha256: review.manifestSha256 };
        $("replayReviewMode").textContent = clean("Install-only preparation · Scenario: " + manifest.installScenario);
        installer.textContent = clean(`Installer: app.msi · ${manifest.installerSizeBytes} bytes · SHA-256 ${selection.installerSha256}`);
        entryPoint.textContent = clean(`Reviewed entry point: ${selection.candidate.relativePath} · SHA-256 ${selection.candidate.sha256}`);
        installer.classList.toggle("hidden", false);
        entryPoint.classList.toggle("hidden", false);
        pin.value = review.manifestSha256;
        $("replayReviewDetails").textContent = clean(JSON.stringify(review, null, 2));
        status.textContent = "MSI package verified. A fresh install must match the reviewed entry point before launch.";
        result.classList.toggle("hidden", false);
        return;
      }
      const selection = { candidate: candidate.value, baseline: baseline.value || null };
      const response = await invoke("review_replay_packages", selection);
      const review = response.candidateReview || response;
      reviewedCandidate = { path: selection.candidate, manifestSha256: review.packageManifestSha256 };
      setMsixReview({ ...reviewedCandidate, steps: review.steps });
      const mode = { ordinary: "Ordinary user", classicAppContainer: "Classic AppContainer" }[review.mode] || review.mode;
      $("replayReviewMode").textContent = clean("Requested mode: " + mode + " · Scenario: " + review.scenarioId);
      if (response.changes) {
        const labels = Object.keys(changeLabels).filter((key) => response.changes[key]).map((key) => changeLabels[key]);
        changes.textContent = labels.length ? "Changed: " + labels.join(", ") : "The verified package declarations are identical.";
        changes.classList.toggle("hidden", false);
      }
      pin.value = review.packageManifestSha256;
      $("replayReviewDetails").textContent = clean(JSON.stringify(review, null, 2));
      status.textContent = baseline.value ? "Both packages verified." : "Candidate package verified.";
      result.classList.toggle("hidden", false);
    });
  });
  if (!invoke) status.textContent = "Open the Workbench desktop app to verify a package.";
  updateControls();
}());
