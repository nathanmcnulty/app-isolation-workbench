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
  let busy = false, sessionFields;
  let lastGuestAgent = handoffFields.guestAgent.value.trim();
  let reviewedCandidate = null;
  let msixReview = null;
  let msixPlan = null;
  let receiptPair = null;
  const receiptSchema = "aiw.dev/portable-msix-receipts/v1";
  const packagingOnly = () => reviewedCandidate?.packagingOnly === true;
  const x86Receipt = () => receiptPair?.review?.plan?.architecture === "x86";
  const packageModes = ["FullTrust", "AppContainer", "AppContainerInternetClient"];
  const explicitInternetClient = mode => mode === "AppContainerInternetClient";
  const internetPolicy = value => value?.internetClient === true;
  // V1 plans and earlier worker requests omit the policy. V2/V4 carry the
  // one explicit opt-in. Never infer a grant from restricted mode alone.
  const validInternetPolicy = value => !!value && (value.internetClient === undefined || (value.internetClient === true && value.fullTrust === false));
  const sameInternetPolicy = (value, expected) => expected ? value?.internetClient === true : value?.internetClient === undefined;
  const policyText = value => value.fullTrust ? "Full-trust MSIX" : internetPolicy(value) ? "AppContainer; Internet client (outbound) declared" : "AppContainer; no declared capabilities";
  const supportedPlanPolicy = plan => validInternetPolicy(plan) && (internetPolicy(plan) ? plan.schema === "aiw.dev/portable-msix-candidate/v2" : plan.schema !== "aiw.dev/portable-msix-candidate/v2");
  function internetCapabilityMeasured(evidence, token) {
    return evidence?.rosterObserved === true && evidence.expectedInternetClientCapabilitySid === "S-1-15-3-1" &&
      evidence.internetClientCapabilityCount === 1 && evidence.additionalCapabilityCount === 0 && evidence.matches === true &&
      (evidence.intrinsicPackageCapabilityCount === 0 || evidence.intrinsicPackageCapabilityCount === 1) &&
      evidence.rawCapabilityCount === 1 + evidence.intrinsicPackageCapabilityCount && Array.isArray(token?.Capabilities) &&
      token.Capabilities.length === evidence.rawCapabilityCount && token.Capabilities.every(capability => capability?.Attributes === 4 &&
        (capability.Sid === evidence.expectedInternetClientCapabilitySid || capability.Sid === evidence.expectedPackageCapabilitySid)) &&
      token.Capabilities.filter(capability => capability.Sid === evidence.expectedInternetClientCapabilitySid).length === 1 &&
      token.Capabilities.filter(capability => capability.Sid === evidence.expectedPackageCapabilitySid && capability.Sid !== evidence.expectedInternetClientCapabilitySid).length === evidence.intrinsicPackageCapabilityCount;
  }
  // Presence of the requested SID and an exact approved restricted roster are
  // distinct observations. A real mismatching token may contain Internet client.
  function internetCapabilityText(evidence, token) {
    const raw = Array.isArray(token?.Capabilities) ? token.Capabilities : null;
    if (!raw) return "unverified or unobserved";
    if (internetCapabilityMeasured(evidence, token)) return "observed (exact approved roster)";
    const requiredCount = raw.filter(capability => capability?.Sid === "S-1-15-3-1" && capability.Attributes === 4).length;
    const required = requiredCount === 1 ? "observed (required enabled SID S-1-15-3-1)" :
      requiredCount > 1 ? "observed more than once (unexpected duplicate enabled SID S-1-15-3-1)" : "required enabled SID not observed";
    const count = evidence?.rosterObserved === true && evidence.rawCapabilityCount === raw.length &&
      Number.isSafeInteger(evidence.additionalCapabilityCount) && evidence.additionalCapabilityCount >= 0 &&
      evidence.additionalCapabilityCount <= raw.length ? evidence.additionalCapabilityCount : null;
    const additional = count === null ? "additional capabilities: unverified" : "additional capabilities: " + count + " unexpected";
    const profile = evidence?.rosterObserved === true && evidence.matches === false ? "restricted profile did not match the approved roster" : "restricted profile unverified";
    return required + "; " + additional + "; " + profile;
  }
  const originalUnsigned = $("originalUnsignedMsix");
  const signedCopy = $("signedMsixCopy");
  const signedStatus = $("signedMsixStatus");
  const workerId = $("msixTestWorkerId");
  const msixTestMode = $("msixTestMode");
  const msixTestOperatorSeconds = $("msixTestOperatorSeconds");
  const msixTestOperatorTask = $("msixTestOperatorTask");
  const reuseRetainedTask = $("msixReuseRetainedTask");
  let retainedTaskSource = null;
  const digest = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
  const validArtifactFile = file => typeof file?.leaf === "string" && !!file.leaf && digest(file.sha256) &&
    Number.isSafeInteger(file.sizeBytes) && file.sizeBytes >= 0 && file.sizeBytes <= 16*1024*1024-1;
  const sameArtifactFile = (left,right) => left == null ? right == null :
    validArtifactFile(left) && validArtifactFile(right) && left.leaf===right.leaf && left.sha256===right.sha256 && left.sizeBytes===right.sizeBytes;
  function retainedTaskPreview(preview) {
    const loc = preview?.locator, use = preview?.operatorUse, artifact = preview?.artifact;
    if (!loc || typeof loc.workspace !== "string" || !loc.workspace || typeof loc.runId !== "string" || !loc.runId ||
        ![loc.receiptSha256,loc.evidenceRootHash,preview.sourceManifestSha256].every(digest) ||
        !Number.isSafeInteger(preview.priorWindowWaitSeconds) || preview.priorWindowWaitSeconds < 1 || preview.priorWindowWaitSeconds > 60 ||
        !Number.isSafeInteger(use?.timeoutSeconds) || use.timeoutSeconds < 30 || use.timeoutSeconds > 600 ||
        typeof use?.task !== "string" || !use.task || use.task.trim()!==use.task || [...use.task].length>256 || /[\u0000-\u001f\u007f-\u009f]/u.test(use.task) ||
        !validArtifactFile(artifact?.output) || (artifact.input!=null && !validArtifactFile(artifact.input))) return null;
    // These are display-only facts, not caller-selected file paths or hashes.
    return {locator:{workspace:loc.workspace,runId:loc.runId,receiptSha256:loc.receiptSha256,evidenceRootHash:loc.evidenceRootHash},
      operatorUse:{task:use.task,timeoutSeconds:use.timeoutSeconds},artifact:{input:artifact.input??null,output:artifact.output},
      sourceManifestSha256:preview.sourceManifestSha256,priorWindowWaitSeconds:preview.priorWindowWaitSeconds};
  }
  function clearRetainedTaskSource() {
    retainedTaskSource = null;
    reuseRetainedTask.checked = false;
  }
  function availableRetainedTask() {
    return signedProof && retainedTaskSource && digest(retainedTaskSource.receiptPlanSha256) &&
      signedProof.planSha256===retainedTaskSource.receiptPlanSha256 && receiptPair?.review?.plan?.sourcePackageSha256===retainedTaskSource.packagingPin ? retainedTaskSource.preview : null;
  }
  function retainedTaskText(task) {
    const file = (label,value) => label+" "+value.leaf+" ("+value.sizeBytes+" bytes, SHA-256 "+value.sha256+")";
    return "Prior run: "+task.locator.runId+". Task (not independently measured): "+task.operatorUse.task+". Use time: "+task.operatorUse.timeoutSeconds+
      " seconds. Prior window wait: "+task.priorWindowWaitSeconds+"s; signed worker window wait: 30s. "+
      (task.artifact.input?file("Reviewed input:",task.artifact.input)+". ":"No input file. ")+file("Expected output:",task.artifact.output)+
      ". Same task only; the selected signed package's source lineage is independently rechecked during preparation.";
  }
  const artifactForm = window.AiwOperatorArtifactForm("msixTestArtifact", {
    get:$, clean,
    pick:(_button, apply) => withBusy(async () => {
      try { apply(await invoke("choose_input", {kind:"assessment-input"})); }
      catch (error) { $("msixTestPackageStatus").textContent = clean(error?.message || error); }
    }),
    changed:() => testSelectionChanged()
  });
  function requestedMsixOperatorUse() {
    if (msixTestMode.value !== "operator") return null;
    const timeoutSeconds = Number(msixTestOperatorSeconds.value);
    const task = msixTestOperatorTask.value.trim();
    if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 30 || timeoutSeconds > 600 ||
        !task || [...task].length > 256 || /[\u0000-\u001f\u007f-\u009f]/u.test(task)) return undefined;
    return {timeoutSeconds, task};
  }
  const packageStateEnabled=$("msixPackageStateEnabled"), packageStatePath=$("msixPackageStatePath");
  function requestedPackageState(active) {
    if (!active || !packageStateEnabled.checked) return null;
    const path=packageStatePath.value;
    const parts=path.split("/");
    if(!path || path.length>256 || parts.length>8 || !parts.every(part=>part.length<=255 && /^[A-Za-z0-9_+(). -]+$/.test(part) && !part.startsWith(" ") && !/[. ]$/.test(part) && !/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i.test(part.split(".")[0].trimEnd()))) return undefined;
    return {relativePath:path};
  }
  let signedProof = null;
  const testFolder = $("msixTestFolder");
  const testResult = $("msixTestResult");
  function clearTestHandoff() {
    $("msixTestPackageHandoff").classList.toggle("hidden", true);
    $("msixTestPackageSummary").textContent = "";
    $("msixTestPackageTask").textContent = "";
    $("msixTestPackageCommand").value = "";
    $("msixTestPackageStatus").textContent = "";
  }
  function clearTestReport() {
    $("msixTestResultView").classList.toggle("hidden", true);
    for (const id of ["msixTestResultSummary", "msixTestResultMode", "msixTestResultExit", "msixTestResultTask", "msixTestResultState", "msixTestResultCleanup", "msixTestResultNote", "msixTestResultDetails", "msixTestResultStatus"]) $(id).textContent = "";
  }
  function clearSignedProof() {
    signedProof = null;
    reuseRetainedTask.checked = false;
    artifactForm.reset();
    packageStateEnabled.checked=false;
    packageStatePath.value="";
    clearTestHandoff();
    $("signedMsixProof").classList.toggle("hidden", true);
    $("signedMsixProofSummary").textContent = "";
    $("signedMsixProofDetails").textContent = "";
  }
  function setReceiptPair(pair, source = "") {
    receiptPair = pair;
    if (!pair || !retainedTaskSource || pair.review?.plan?.sourcePackageSha256!==retainedTaskSource.packagingPin) clearRetainedTaskSource();
    else retainedTaskSource.receiptPlanSha256=pair.buildReceipt.planSha256;
    clearSignedProof();
    $("signedMsixInputs").classList.toggle("hidden", !pair);
    $("signedMsixPairSummary").textContent = pair ? clean(pair.review.plan.name + " · " + pair.review.plan.version + " · " + pair.review.plan.publisher + (internetPolicy(pair.review.plan)?" · Internet client (outbound) declared":"") + (x86Receipt()?" · x86":"") + " · Original SHA-256 " + pair.buildReceipt.sha256) : "";
    $("signedMsixPairDetails").textContent = pair ? clean(JSON.stringify(pair, null, 2)) : "";
    $("savedMsixReceiptsPath").textContent = source ? clean("Receipts: " + source) : "";
    originalUnsigned.value = pair?.buildReceipt.path || "";
    signedCopy.value = "";
    signedStatus.textContent = pair ? x86Receipt()?"x86 receipts ready. Choose a separately signed copy. No signature or packaged runtime has been verified.":"Receipts ready. Choose a separately signed copy. No signature has been verified." : "Build an unsigned candidate or open its saved receipts to begin.";
    $("saveBuiltMsixReceipts").classList.toggle("hidden", true);
    updateControls();
  }
  function saveReceipts(fromBuild = false) {
    if (!receiptPair || busy || !invoke) return;
    const pair = receiptPair;
    return withBusy(async () => {
      try {
        const saved = await invoke("save_portable_msix_receipts", {receipts: pair});
        if (saved) {
          $("savedMsixReceiptsPath").textContent = clean("Receipts saved: " + saved);
          if (fromBuild) $("msixStatus").textContent = clean("Review and Build receipts saved: " + saved + ". Keep the original unsigned file.");
        }
      } catch (error) {
        signedStatus.textContent = clean(error?.message || error);
        if (fromBuild) $("msixStatus").textContent = signedStatus.textContent;
      }
    });
  }
  const msixInputs = { packageMode: $("msixPackageMode"), executable: $("msixExecutable"), name: $("msixName"), publisher: $("msixPublisher"),
    version: $("msixVersion"), checkout: $("msixCheckout"), cli: $("msixCli"), output: $("msixOutput") };
  function clearMsixCommand() {
    $("msixCommand").value = "";
    $("msixCommandField").classList.toggle("hidden", true);
    $("msixStatus").textContent = "";
  }
  function clearMsixPlan() {
    msixPlan = null;
    $("msixPlanField").classList.toggle("hidden", true);
    $("msixPlan").textContent = "";
    $("msixPlanSummary").textContent = "";
    $("msixReceipt").textContent = "";
    $("msixReceipt").classList.toggle("hidden", true);
    $("saveBuiltMsixReceipts").classList.toggle("hidden", true);
    updateControls();
  }
  function updateMsixFields() {
    clearMsixCommand();
    clearMsixPlan();
  }
  function setMsixReview(review, openMsix = false) {
    clearMsixCommand();
    msixReview = null;
    clearMsixPlan();
    $("msixBridge").open = false;
    $("msixArchitecture").textContent = "";
    $("msixBridge").classList.toggle("hidden", true);
    for (const field of ["name", "publisher", "output"]) msixInputs[field].value = "";
    // A Results packaging handoff suggests the mode from the independently
    // verified new replay, never from the locator. It is still editable and
    // requires the native package-plan review and explicit Build.
    msixInputs.packageMode.value = openMsix && review?.mode === "classicAppContainer" ? "AppContainer" : "FullTrust";
    msixInputs.version.value = "1.0.0.0";
    const paths = review ? window.AiwPortableMsix.choices(review.steps) : [];
    msixInputs.executable.replaceChildren(...paths.map(path => {
      const option = document.createElement("option");
      option.value = option.textContent = path;
      return option;
    }));
    if (paths.length) {
      msixReview = review;
      $("msixArchitecture").textContent = review.packagingOnly ? "Measured "+review.architecture+" executable. This source is for packaging only, not executable replay. Verify a separately signed copy and test it on a disposable x64 Windows PC later."  : "";
      $("msixBridge").classList.toggle("hidden", false);
      $("msixBridge").open = openMsix;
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
    return !!invoke && !busy && reviewedCandidate && !packagingOnly() &&
      /^[a-f0-9]{64}$/.test(reviewedCandidate.manifestSha256) &&
      /^(?!0{64}$)[a-f0-9]{64}$/.test(guestAgentSha256) &&
      !!guestAgent && !!evidenceParent && !!operator;
  }

  function updateControls() {
    const msi = isMsi();
    for (const el of [...Object.values(msixInputs), $("generateMsixHandoff"), $("chooseMsixCheckout"), $("chooseMsixCli"), $("chooseMsixOutput")]) el.disabled = !msixReview || busy || !invoke;
    $("reviewMsix").disabled = !msixReview || busy || !invoke ||
      ["executable", "name", "publisher", "version", "output"].some(key => !msixInputs[key].value.trim());
    $("buildMsix").disabled = $("cancelMsix").disabled = !msixPlan || busy || !invoke;
    $("loadMsixReceipts").disabled = busy || !invoke;
    for (const id of ["saveBuiltMsixReceipts", "saveRetainedMsixReceipts"]) $(id).disabled = !receiptPair || busy || !invoke;
    for (const id of ["chooseOriginalUnsignedMsix", "chooseSignedMsixCopy"]) $(id).disabled = !receiptPair || busy || !invoke;
    $("verifySignedMsix").disabled = !receiptPair || busy || !invoke || !originalUnsigned.value || !signedCopy.value;
    workerId.disabled = !signedProof || busy || !invoke;
    const retained=availableRetainedTask();
    if (!retained) reuseRetainedTask.checked=false;
    const reuse=!!retained && reuseRetainedTask.checked;
    $("msixRetainedTaskPanel").classList.toggle("hidden", !retained);
    $("msixRetainedTaskPreview").textContent = retained ? clean(retainedTaskText(retained)) : "";
    reuseRetainedTask.disabled = workerId.disabled || !retained;
    msixTestMode.disabled = workerId.disabled || reuse;
    const operatorMode = !reuse && msixTestMode.value === "operator";
    $("msixTestOperatorFields").classList.toggle("hidden", !operatorMode);
    msixTestOperatorSeconds.disabled = msixTestOperatorTask.disabled = workerId.disabled || !operatorMode;
    artifactForm.update(operatorMode, workerId.disabled || reuse);
    const stateActive=operatorMode||reuse;
    $("msixPackageStatePanel").classList.toggle("hidden",!stateActive);
    $("msixPackageStatePathField").classList.toggle("hidden",!stateActive||!packageStateEnabled.checked);
    packageStateEnabled.disabled=workerId.disabled||!stateActive;
    packageStatePath.disabled=packageStateEnabled.disabled||!packageStateEnabled.checked;
    $("prepareMsixTestPackage").disabled = !signedProof || busy || !invoke ||
      !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(workerId.value.trim()) ||
      (!reuse && (requestedMsixOperatorUse() === undefined || !artifactForm.ready())) ||
      requestedPackageState(stateActive)===undefined;
    $("chooseMsixTestFolder").disabled = $("chooseMsixTestResult").disabled = busy || !invoke;
    $("openMsixTestResult").disabled = busy || !invoke || !testFolder.value || !testResult.value;
    packageType.disabled = expectedHash.disabled = busy || !invoke;
    // Both replay kinds can be checked against a known digest; MSI requires one.
    expectedHash.placeholder = msi ? "Required from trusted record" : "Optional, or from your export";
    $("replayBaselineField").classList.toggle("hidden", msi);
    $("replayHandoffOperatorField").classList.toggle("hidden", false);
    $("replayHandoffCliField").classList.toggle("hidden", !msi);
    $("replayPortableHelp").classList.toggle("hidden", msi);
    $("replayMsiHelp").classList.toggle("hidden", !msi);
    $("prepareReplayPanel").classList.toggle("hidden", packagingOnly());
    preparePortable.classList.toggle("hidden", packagingOnly());
    generateCommand.classList.toggle("hidden", !msi);
    for (const field of Object.values(handoffFields)) field.disabled = busy || !invoke || packagingOnly();
    clearBaseline.classList.toggle("hidden", msi);
    chooseCandidate.disabled = chooseBaseline.disabled = busy || !invoke;
    chooseAgent.disabled = chooseEvidence.disabled = busy || !invoke || packagingOnly();
    sessionFields?.update();
    chooseBaseline.disabled ||= msi;
    clearBaseline.disabled = busy || msi || !baseline.value;
    reviewButton.disabled = busy || !invoke || !candidate.value ||
        ((msi || !!manifestPin()) && !/^[a-f0-9]{64}$/.test(manifestPin()));
    preparePortable.disabled = !canPreparePortable();
    generateCommand.disabled = busy || !msi || !reviewedCandidate || packagingOnly();
  }

  function clearReview(message) {
    clearRetainedTaskSource();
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

  // A typed export locator is only a pre-filled review selection, not authority to build or run.
  window.AiwOpenExportedPackage = (locator) => {
    if (busy || !invoke || !["msi", "portable"].includes(locator?.type) ||
      typeof locator.path !== "string" || !locator.path || !/^[a-f0-9]{64}$/.test(locator.manifestSha256)) return;
    packageType.value = locator.type;
    candidate.value = locator.path;
    baseline.value = "";
    expectedHash.value = locator.manifestSha256;
    selectionChanged();
    $("workflowView").click();
    reviewButton.focus();
    return verifySelection(locator.type === "portable" && locator.openMsix === true, locator.expectedPackagingOnly??null,locator.type==="portable"?retainedTaskPreview(locator.retainedTask):null);
  };

  chooseCandidate.addEventListener("click", () => choose(candidate, "workspace", () => {
    expectedHash.value = "";
    selectionChanged();
  }));
  for (const field of Object.values(msixInputs)) {
    field.addEventListener("input", updateMsixFields);
    field.addEventListener("change", updateMsixFields);
  }
  for (const [id, field, kind] of [["chooseMsixCheckout","checkout","workspace"],["chooseMsixCli","cli","msix-cli"],["chooseMsixOutput","output","msix-output"]]) {
    $(id).addEventListener("click", () => { if (msixReview) return choose(msixInputs[field], kind, updateMsixFields); });
  }
  $("reviewMsix").addEventListener("click", () => {
    if ($("reviewMsix").disabled || !msixReview || busy || !invoke) return;
    const request = {package: msixReview.path, manifestSha256: msixReview.manifestSha256};
    for (const field of ["packageMode", "executable", "name", "publisher", "version", "output"]) request[field] = msixInputs[field].value;
    return withBusy(async () => {
      updateMsixFields();
      try {
        $("msixStatus").textContent = "Verifying the replay and package tools…";
        const review = await invoke("review_portable_msix", {request});
        if (review.status !== "review" || !/^[a-f0-9]{64}$/.test(review.planSha256) || !review.plan) throw new Error("No valid review was returned.");
        if (!packageModes.includes(request.packageMode) || review.plan.fullTrust !== (request.packageMode === "FullTrust")) throw new Error("Returned package mode does not match your selection.");
        if (!supportedPlanPolicy(review.plan) || !sameInternetPolicy(review.plan, explicitInternetClient(request.packageMode))) throw new Error("Returned Internet client policy does not match your selection.");
        if ((review.plan.architecture??"x64") !== (msixReview.architecture??"x64")) throw new Error("Returned package architecture does not match the verified source.");
        msixPlan = {request, approval: review.planSha256, review};
        const p = review.plan;
        $("msixPlanSummary").textContent = clean(p.name + " · " + p.version + " · " + p.publisher + " · " + p.executable + (msixReview.packagingOnly?" · "+(p.architecture??"x64")+" packaging only":"") + " · " + p.payload.length + " files · Output: " + p.output + " · MakeAppx " + review.makeAppxVersion + (p.fullTrust ? " · Full trust; unsigned" : internetPolicy(p) ? " · AppContainer requested; Internet client (outbound) declared; unsigned" : " · AppContainer requested; no capabilities; unsigned"));
        $("msixPlan").textContent = clean(JSON.stringify(review, null, 2));
        $("msixPlanField").classList.toggle("hidden", false);
        $("msixStatus").textContent = "Review ready. No package written.";
      } catch (error) {
        clearMsixPlan();
        $("msixStatus").textContent = clean(error?.message || error);
      }
    });
  });
  $("cancelMsix").addEventListener("click", () => {
    if (!busy) { clearMsixPlan(); $("msixStatus").textContent = "Review cancelled. No package written."; }
  });
  $("buildMsix").addEventListener("click", () => {
    if (!msixPlan || busy || !invoke) return;
    const approved = msixPlan;
    return withBusy(async () => {
      clearMsixPlan();
      try {
        $("msixStatus").textContent = "Building and verifying unsigned candidate…";
        const receipt = await invoke("build_portable_msix", {request: approved.request, approval: approved.approval});
        if (receipt.status !== "pre-sign candidate" || receipt.planSha256 !== approved.approval || receipt.signed !== false ||
            receipt.path !== approved.review.plan.output || !sameInternetPolicy(receipt,internetPolicy(approved.review.plan)) || !/^[a-f0-9]{64}$/.test(receipt.sha256) || !/^[a-f0-9]{64}$/.test(receipt.contentSha256)) throw new Error("No matching unsigned package receipt was returned. Inspect the output.");
        setReceiptPair({schema: receiptSchema, review: approved.review, buildReceipt: receipt});
        $("msixReceipt").textContent = clean(JSON.stringify(receipt, null, 2));
        $("msixReceipt").classList.toggle("hidden", false);
        $("saveBuiltMsixReceipts").classList.toggle("hidden", false);
        $("msixStatus").textContent = (approved.review.plan.fullTrust ? "Unsigned full-trust candidate created." : internetPolicy(approved.review.plan) ? "Unsigned AppContainer candidate created (Internet client declared, outbound only)." : "Unsigned AppContainer candidate created (no capabilities requested).") + " Save both receipts and keep the original unsigned file." + (approved.review.plan.architecture==="x86"?" x86 unsigned candidate; signature, installation and runtime are not yet verified.":" Installation and isolation are not tested.");
      } catch (error) { $("msixStatus").textContent = clean(error?.message || error); }
    });
  });
  $("saveBuiltMsixReceipts").addEventListener("click", () => saveReceipts(true));
  $("saveRetainedMsixReceipts").addEventListener("click", () => saveReceipts());
  $("loadMsixReceipts").addEventListener("click", () => {
    if (busy || !invoke) return;
    return withBusy(async () => {
      try {
        const path = await invoke("choose_input", {kind: "msix-receipts"});
        if (!path) return;
        setReceiptPair(null);
        const pair = await invoke("load_portable_msix_receipts", {path});
        if (pair.schema !== receiptSchema) throw new Error("No valid receipt pair was returned.");
        setReceiptPair(pair, path);
      } catch (error) { signedStatus.textContent = clean(error?.message || error); }
    });
  });
  for (const [id, field] of [["chooseOriginalUnsignedMsix", originalUnsigned], ["chooseSignedMsixCopy", signedCopy]]) {
    $(id).addEventListener("click", () => {
      if (!receiptPair || busy || !invoke) return;
      return withBusy(async () => {
        try {
          const path = await invoke("choose_input", {kind: "msix-file"});
          if (!path) return;
          clearSignedProof();
          field.value = path;
          signedStatus.textContent = "File selected. Verify the signed copy to check the retained receipts and both files.";
        } catch (error) { signedStatus.textContent = clean(error?.message || error); }
      });
    });
  }
  $("verifySignedMsix").addEventListener("click", () => {
    if ($("verifySignedMsix").disabled || !receiptPair || busy || !invoke) return;
    const request = {receipts: receiptPair, unsigned: originalUnsigned.value, signedCopy: signedCopy.value};
    return withBusy(async () => {
      clearSignedProof();
      try {
        signedStatus.textContent = "Verifying the original and signed copy on this machine…";
        const proof = await invoke("verify_signed_portable_msix", {request});
        if (proof.status !== "verified signed candidate" || proof.verified !== true || proof.planSha256 !== receiptPair.buildReceipt.planSha256 ||
            proof.unsignedSha256 !== receiptPair.buildReceipt.sha256 || proof.contentSha256 !== receiptPair.buildReceipt.contentSha256 || !sameInternetPolicy(proof,internetPolicy(receiptPair.review.plan)) || !/^[a-f0-9]{64}$/.test(proof.signedSha256)) {
          throw new Error("No matching signed package proof was returned.");
        }
        signedProof = proof;
        $("signedMsixProofSummary").textContent = clean(proof.packageName + " · " + proof.version + " · Publisher: " + proof.publisher + (x86Receipt()?" · Reviewed architecture: x86":"") + " · Requested: " + policyText(receiptPair.review.plan) + " · Signed SHA-256 " + proof.signedSha256);
        $("signedMsixProofDetails").textContent = clean(JSON.stringify(proof, null, 2));
        $("signedMsixProof").classList.toggle("hidden", false);
        signedStatus.textContent = "Signed candidate verified on this machine. Approved content unchanged; signature and timestamp validated. Installation and isolation are not tested.";
      } catch (error) {
        clearSignedProof();
        signedStatus.textContent = clean(error?.message || error);
      }
    });
  });
  const testSelectionChanged = () => { clearTestHandoff(); updateControls(); };
  workerId.addEventListener("input", testSelectionChanged);
  reuseRetainedTask.addEventListener("input", testSelectionChanged);
  msixTestMode.addEventListener("change", testSelectionChanged);
  msixTestOperatorSeconds.addEventListener("input", testSelectionChanged);
  msixTestOperatorTask.addEventListener("input", testSelectionChanged);
  packageStateEnabled.addEventListener("change",testSelectionChanged);
  packageStatePath.addEventListener("input",testSelectionChanged);
  $("prepareMsixTestPackage").addEventListener("click", () => {
    if ($("prepareMsixTestPackage").disabled || !signedProof || !receiptPair || busy || !invoke) return;
    const request = {receipts: receiptPair, unsigned: originalUnsigned.value, signedCopy: signedCopy.value};
    const target = workerId.value.trim().toLowerCase();
    const expectedSignedSha256 = signedProof.signedSha256;
    const retained = reuseRetainedTask.checked ? availableRetainedTask() : null;
    if (reuseRetainedTask.checked && !retained) {
      reuseRetainedTask.checked=false;
      clearTestHandoff();
      $("msixTestPackageStatus").textContent="The retained task no longer matches the selected signed package. Review it again or explicitly choose a manual test.";
      updateControls();return;
    }
    const operatorUse = retained ? null : requestedMsixOperatorUse();
    if (operatorUse === undefined) return;
    const artifact = retained ? null : artifactForm.selection();
    const packageStateScope=requestedPackageState(!!retained||operatorUse!==null);
    if(packageStateScope===undefined)return;
    return withBusy(async () => {
      try {
        const handoff = await invoke("export_signed_msix_test", {request, workerId: target, expectedSignedSha256, operatorUse, ...(artifact ? {artifact} : {}), ...(retained ? {retainedTask:retained.locator} : {}),...(packageStateScope?{packageStateScope}:{})});
        if (!handoff) return; // A cancelled output picker changes nothing.
        clearTestHandoff();
        const actualOperator = handoff.operatorUse ?? null;
        const checkedFile = handoff.operatorArtifact ?? null;
        const expectedOperator=retained?retained.operatorUse:operatorUse;
        const sourceTask=handoff.retainedTask??null;
        const matchingTask=retained ? sourceTask?.runId===retained.locator.runId &&
          sourceTask.receiptSha256===retained.locator.receiptSha256 && sourceTask.evidenceRootHash===retained.locator.evidenceRootHash &&
          sourceTask.sourceManifestSha256===retained.sourceManifestSha256 && sourceTask.priorWindowWaitSeconds===retained.priorWindowWaitSeconds &&
          sameArtifactFile(retained.artifact.input,checkedFile?.input) && sameArtifactFile(retained.artifact.output,checkedFile?.output) &&
          handoff.operatorArtifactDataSubpath==="LocalState\\AIW\\Scenario" : sourceTask===null;
        const matchingManualArtifact = retained || (artifact === null ? checkedFile === null :
          checkedFile?.output?.leaf === artifact.outputLeaf && !!checkedFile.input === !!artifact.input &&
          handoff.operatorArtifactDataSubpath === "LocalState\\AIW\\Scenario");
        if ((expectedOperator === null ? actualOperator !== null :
            actualOperator?.timeoutSeconds !== expectedOperator.timeoutSeconds || actualOperator?.task !== expectedOperator.task) ||
            !matchingTask || !matchingManualArtifact ||
            (packageStateScope?.relativePath??null)!==(handoff.packageStateScope?.relativePath??null) ||
            handoff.workerId !== target || handoff.signedSha256 !== expectedSignedSha256 ||
            handoff.fullTrust !== request.receipts.review.plan.fullTrust || !sameInternetPolicy(handoff,internetPolicy(request.receipts.review.plan)) || (handoff.architecture??"x64") !== (request.receipts.review.plan.architecture??"x64") || !handoff.folder || !/^[a-f0-9]{64}$/.test(handoff.requestSha256)) {
          throw new Error("No matching test package receipt returned. Inspect the selected output.");
        }
        $("msixTestPackageSummary").textContent = clean(handoff.packageName + " · " + policyText(handoff) + (handoff.architecture==="x86"?" · Requested architecture: x86":"") + " · Test PC: " + handoff.workerId + " · " + handoff.folder + " · Request SHA-256 " + handoff.requestSha256);
        $("msixTestPackageTask").textContent = actualOperator ? clean("Use it myself: " + actualOperator.timeoutSeconds + " seconds from observed window. Requested task (not independently measured): " + actualOperator.task + ". Close normally.") : "Basic open and close.";
        if (retained) $("msixTestPackageTask").textContent += clean(" Reused exact reviewed saved-file task from run " + sourceTask.runId + "; verified matching application source lineage. Prior window wait: " + sourceTask.priorWindowWaitSeconds + "s; signed worker: 30s. Different execution context; no compatibility or isolation equivalence is inferred.");
        if (checkedFile) {
          const input = checkedFile.input ? "Open " + checkedFile.input.leaf + ". " : "";
          $("msixTestPackageTask").textContent += clean(" In the app's own %LOCALAPPDATA%\\Packages\\ folder (package family starting with " + handoff.packageName + "_), open LocalState\\AIW\\Scenario: " + input +
            "Save " + checkedFile.output.leaf + " (expected " + checkedFile.output.sizeBytes + " bytes, SHA-256 " + checkedFile.output.sha256 + "). Return the report and operator-output.bin together if the file check passes.");
        }
        if(packageStateScope)$("msixTestPackageTask").textContent+=clean(" Observe one LocalState folder: "+packageStateScope.relativePath+". Metadata only before use and after natural close; other package processes are not measured.");
        $("msixTestPackageCommand").value = ".\\aiw-msix-worker.exe candidate-lifecycle (Join-Path $PWD 'request.json') " + handoff.requestSha256 + " (Join-Path $PWD 'signed.msix')";
        $("msixTestPackageHandoff").classList.toggle("hidden", false);
        $("msixTestPackageStatus").textContent = "Test package prepared. No installation or execution has occurred.";
        testFolder.value = handoff.folder;
        testResult.value = "";
        clearTestReport();
      } catch (error) {
        clearTestHandoff();
        $("msixTestPackageStatus").textContent = clean(error?.message || error);
      }
    });
  });
  for (const [id, field, kind] of [["chooseMsixTestFolder", testFolder, "workspace"], ["chooseMsixTestResult", testResult, "msix-test-result"]]) {
    $(id).addEventListener("click", () => {
      if (busy || !invoke) return;
      return withBusy(async () => {
        try {
          const path = await invoke("choose_input", {kind});
          if (!path) return;
          field.value = path;
          clearTestReport();
        } catch (error) { $("msixTestResultStatus").textContent = clean(error?.message || error); }
      });
    });
  }
  $("openMsixTestResult").addEventListener("click", () => {
    if ($("openMsixTestResult").disabled || busy || !invoke) return;
    const folders = {folder: testFolder.value, result: testResult.value};
    return withBusy(async () => {
      clearTestReport();
      try {
        const report = await invoke("open_signed_msix_test_report", folders);
        const request = report.request, result = report.result;
        if (!request || !result || result.requestSha256 !== report.requestSha256 ||
            result.planSha256 !== request.planSha256 || result.signedSha256 !== request.signedSha256 ||
            !["passed", "failed", "inconclusive", "incomplete"].includes(result.status)) throw new Error("No matching retained report returned.");
        const architecture=request.architecture??"x64";
        if (!["x64","x86"].includes(architecture)) throw new Error("Retained package architecture is unsupported.");
        const wow64=result.activation?.observation?.wow64Architecture;
        const windowWow64=result.activation?.windowWow64Architecture;
        const expectedWow64=pair=>pair?.processMachine===332&&pair?.nativeMachine===34404;
        if (architecture==="x86" && result.status==="passed" && (!expectedWow64(wow64) || (request.operatorUse && !expectedWow64(windowWow64))))
          throw new Error("Passed x86 report lacks matching measured WOW64 root evidence.");
        if (architecture==="x64" && (wow64!=null || windowWow64!=null)) throw new Error("x64 report carries an unexpected WOW64 observation.");
        const wow64Text=pair=>expectedWow64(pair)?"x86 on AMD64 (WOW64)":pair?"Unexpected machine pair":"Unobserved";
        const architectureText=architecture==="x86"?
          " · Requested architecture: x86 · Observed root architecture: "+wow64Text(wow64)+(request.operatorUse?" · At visible window: "+wow64Text(windowWow64):""):"";
        const status = {passed:"Passed",failed:"Failed",inconclusive:"Inconclusive",incomplete:"Incomplete"}[result.status];
        if (!validInternetPolicy(request) || (internetPolicy(request) &&
            (request.schema !== "aiw.dev/signed-msix-lifecycle/v4" || result.schema !== "aiw.dev/signed-msix-lifecycle-result/v4" || !sameInternetPolicy(result,true))))
          throw new Error("Retained package Internet client policy differs from its reviewed request.");
        if (!internetPolicy(request) && (result.internetClient !== undefined || request.schema === "aiw.dev/signed-msix-lifecycle/v4" || result.schema === "aiw.dev/signed-msix-lifecycle-result/v4"))
          throw new Error("Retained no-added-capabilities package carries an unexpected Internet client profile.");
        const rootInternetMeasured = internetCapabilityMeasured(result.activation?.restrictedCapabilityEvidence,result.activation?.observation?.token);
        const windowInternetMeasured = internetCapabilityMeasured(result.activation?.windowRestrictedCapabilityEvidence,result.activation?.windowToken);
        if (internetPolicy(request) && result.status === "passed" && (!rootInternetMeasured || (request.operatorUse && !windowInternetMeasured)))
          throw new Error("Passed Internet client report lacks matching measured token capability evidence.");
        const intended = policyText(request);
        const internetText = internetPolicy(request) ?
          " · Internet client capability at activation: " + internetCapabilityText(result.activation?.restrictedCapabilityEvidence,result.activation?.observation?.token) +
          (request.operatorUse ? " · At visible window: " + internetCapabilityText(result.activation?.windowRestrictedCapabilityEvidence,result.activation?.windowToken) : "") +
          " · Network reachability not tested." : "";
        const observed = report.legacyRootModeFromToken ? "Non-AppContainer (recorded legacy token)" :
          {appContainer:"AppContainer",nonAppContainer:"Non-AppContainer"}[result.activation?.observedRootTokenMode] || "Unobserved";
        $("msixTestResultSummary").textContent = clean(request.packageName + " · Recorded test: " + status);
        $("msixTestResultMode").textContent = clean("Requested: " + intended + architectureText + internetText + " · Root token: " + observed + " · Test PC: " +
          (result.observedWorkerUuid || (report.legacyWorkerIdUnobserved ? "Legacy fixed worker; not separately observed" : "Not separately observed")));
        $("msixTestResultExit").textContent = clean("Installation: " + (result.installation?.status || "Unobserved") + " · Activation: " + (result.activation?.status || "Unobserved") + " · Exit: " +
          (result.activation?.exitCode ?? "Unobserved") + " · " + (result.activation?.deadlineExceeded === true ? "Timed out" : result.activation?.deadlineExceeded === false ? "Within recorded deadline" : "Deadline unobserved"));
        if (request.operatorUse) {
          const a = result.activation;
          const window = a?.operatorWindowObserved === true ? "Visible owned window observed" :
            a?.operatorWindowObserved === false ? "Visible owned window not observed" : "Window observation unavailable";
          const close = a?.processExitObserved === true && a?.closeRequested === false &&
            a?.forcedTermination === false && a?.deadlineExceeded === false ? "Natural exit observed" : "Natural close unverified";
          $("msixTestResultTask").textContent = clean("Requested operator task (not independently measured): " + request.operatorUse.task +
            " | Limit: " + request.operatorUse.timeoutSeconds + "s | " + window + " | " + close);
        } else {
          $("msixTestResultTask").textContent = "Basic open and close.";
        }
        if (request.operatorArtifact) {
          const output = result.status === "passed" ? result.verifiedArtifact?.output : null;
          $("msixTestResultTask").textContent += clean(output ?
            " | Saved file matched: " + output.leaf + " (" + output.sizeBytes + " bytes; SHA-256 " + output.sha256 + ")." :
            " | No verified saved file was accepted.");
          if (result.installation?.packageFamilyName) $("msixTestResultTask").textContent += clean(" | Recorded package family: " + result.installation.packageFamilyName);
        }
        if(request.packageStateScope){
          const state=report.packageStateChanges;
          const scope=request.packageStateScope.relativePath;
          const phase=value=>({complete:"Present and measured",absent:"Absent",unavailable:"Unavailable"})[value]||"Not observed";
          const summary="LocalState/"+scope+": before "+phase(state?.before)+", after "+phase(state?.after)+". ";
          $("msixTestResultState").textContent=clean(summary+(state?.comparable===true?
            ["Added: "+state.added.length,"Removed: "+state.removed.length,"Changed: "+state.changed.length,...["added","removed","changed"].flatMap(kind=>state[kind].map(file=>kind+" "+file.relativePath+" ("+file.sizeBytes+" bytes, SHA-256 "+file.sha256+")"))].join("; "):
            "Changes unknown; no unchanged-state claim.")+" Other package processes and settings outside this folder are not measured.");
        }
        $("msixTestResultCleanup").textContent = clean("Registration cleanup: " + (result.cleanup?.registrationAbsent === true ? "Removed" :
          result.cleanup?.registrationAbsent === false ? "Still present" : "Unverified") + ". Broader isolation was not tested.");
        $("msixTestResultNote").textContent = result.status === "passed" ? "" :
          clean("Stage: " + (result.stage || "Unobserved") + " · " + (result.error || result.activation?.error || result.cleanup?.error || "No further error was recorded."));
        $("msixTestResultDetails").textContent = clean(JSON.stringify(report, null, 2));
        $("msixTestResultView").classList.toggle("hidden", false);
        $("msixTestResultStatus").textContent = "Report matches the retained request and signed package. These are recorded worker observations, not an independent attestation.";
      } catch (error) { $("msixTestResultStatus").textContent = clean(error?.message || error); }
    });
  });
  $("generateMsixHandoff").addEventListener("click", () => {
    clearMsixCommand();
    if (!msixReview || busy) return;
    try {
      const inputs = Object.fromEntries(Object.entries(msixInputs).map(([key, el]) => [key, el.value]));
      $("msixCommand").value = window.AiwPortableMsix.command(msixReview, inputs);
      $("msixCommandField").classList.toggle("hidden", false);
    } catch (error) { $("msixStatus").textContent = clean(error.message); }
  });
  function editReplayAgentPath(){
    const path=handoffFields.guestAgent.value.trim();
    if(path!==lastGuestAgent){handoffFields.guestAgentSha256.value="";lastGuestAgent=path;sessionFields?.edited("agent");}
    clearCommand();
  }
  chooseAgent.addEventListener("click", () => choose(handoffFields.guestAgent, "assessment-agent", editReplayAgentPath));
  chooseEvidence.addEventListener("click", () => choose(handoffFields.evidenceParent, "workspace", ()=>{sessionFields?.edited("evidence");clearCommand();}));
  packageType.addEventListener("change", () => {
    expectedHash.value = "";
    selectionChanged();
  });
  expectedHash.addEventListener("input", selectionChanged);
  chooseBaseline.addEventListener("click", () => choose(baseline));
  clearBaseline.addEventListener("click", () => {
    if (busy) return;
    baseline.value = "";
    selectionChanged();
  });
  Object.entries(handoffFields).forEach(([key,field]) => field.addEventListener("input", () => {
    if(key==="guestAgent")editReplayAgentPath();
    else if(key==="guestAgentSha256")sessionFields?.edited("agent");
    else if(key==="evidenceParent")sessionFields?.edited("evidence");
    else if(key==="operator")sessionFields?.edited("operator");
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

  function verifySelection(openMsix = false, expectedPackagingOnly=null, retainedTask=null) {
    if (reviewButton.disabled) return;
    return withBusy(async () => {
      clearReview("Verifying the selected packages…");
      if (isMsi()) {
        const review = await invoke("review_msi_replay_package", {
          candidate: candidate.value, expectedManifestSha256: manifestPin(),
        });
        if (review.manifestSha256 !== manifestPin()) throw new Error("The MSI package no longer matches the expected manifest SHA-256.");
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
      if (!/^[a-f0-9]{64}$/.test(review.packageManifestSha256) ||
        (manifestPin() && review.packageManifestSha256 !== manifestPin())) {
        throw new Error("The portable package does not match the expected manifest SHA-256. Review the original export.");
      }
      const architecture=review.architecture??"x64";
      if (!["x86","x64"].includes(architecture) || (architecture==="x86" && review.packagingOnly!==true) || (review.packagingOnly===true && review.architecture!==architecture) || (review.packagingOnly!=null&&typeof review.packagingOnly!=="boolean"))
        throw new Error("The verified package architecture and purpose do not match.");
      if(expectedPackagingOnly&&(review.packagingOnly!==true||review.architecture!==expectedPackagingOnly.architecture||review.mode!==expectedPackagingOnly.mode))
        throw new Error("The verified package source does not match the selected architecture, purpose or mode.");
      reviewedCandidate = { path: selection.candidate, manifestSha256: review.packageManifestSha256, architecture, packagingOnly:review.packagingOnly===true };
      if (openMsix && !["ordinary", "classicAppContainer"].includes(review.mode)) {
        throw new Error("The verified replay has no supported packaging mode.");
      }
      setMsixReview({ ...reviewedCandidate, steps: review.steps, mode: review.mode }, openMsix);
      if(retainedTask) retainedTaskSource={preview:retainedTask,packagingPin:review.packageManifestSha256,receiptPlanSha256:null};
      const mode = { ordinary: "Ordinary user", classicAppContainer: "Classic AppContainer" }[review.mode] || review.mode;
      $("replayReviewMode").textContent = clean(packagingOnly()?"Measured "+architecture+" · Unsigned MSIX packaging only · Requested package mode: "+mode:"Requested mode: " + mode + " · Scenario: " + review.scenarioId);
      if (response.changes) {
        const labels = Object.keys(changeLabels).filter((key) => response.changes[key]).map((key) => changeLabels[key]);
        changes.textContent = labels.length ? "Changed: " + labels.join(", ") : "The verified package declarations are identical.";
        changes.classList.toggle("hidden", false);
      }
      pin.value = review.packageManifestSha256;
      $("replayReviewDetails").textContent = clean(JSON.stringify(review, null, 2));
      status.textContent = packagingOnly()?"Packaging source verified. No executable replay is supported. Signed-copy verification and runtime testing are separate operations on the assembled package.":baseline.value ? "Both packages verified." : "Candidate package verified.";
      result.classList.toggle("hidden", false);
    });
  }
  reviewButton.addEventListener("click", () => verifySelection());
  sessionFields=window.AiwAssessmentSessionSetup?.register(
    portableInputs,
    next=>{
      for(const key of ["guestAgent","guestAgentSha256","evidenceParent","operator"])handoffFields[key].value=next[key];
      lastGuestAgent=next.guestAgent;clearCommand();updateControls();
    },()=>!busy
  );
  if (!invoke) status.textContent = "Open the Workbench desktop app to verify a package.";
  updateControls();
}());
