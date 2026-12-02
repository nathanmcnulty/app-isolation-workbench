(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
  const state = { current: null, polling: false, pollPromise: null, epoch: 0, timer: null, startedAt: null, reviewChallenge: null, busy: false, localError: null, analysis: null, analyzedPath: null, packageResult: null, retainedSelection: null };
  let renderedAssessment = { report: null, runId: null };
  const clean = window.AiwDisplay.clean;
  const text = (id, value) => { $(id).textContent = clean(value); };
  const show = (id, visible) => $(id).classList.toggle("hidden", !visible);
  const value = (id) => $(id).value.trim();
  const kind = () => document.querySelector("input[name=workflowKind]:checked").value;
  const phaseLabel = (phase) => ({ idle: "Ready", preparing: "Preparing", review: "Review required", approved: "Approved · Start required", running: "Running", completed: "Completed", cancelled: "Cancelled", failed: "Needs attention", exporting: "Exporting", analyzing: "Analyzing installer", packaging: "Creating package" }[phase] || "Loading state");

  function errorText(error) {
    if (!error) return "The backend did not provide an error.";
    if (typeof error === "string") return error;
    if (error.message) return error.message;
    try { return JSON.stringify(error); } catch (_) { return "The backend returned an unreadable error."; }
  }

  async function call(name, args) {
    if (!invoke) throw new Error("The desktop backend is unavailable. Open this page from the packaged application.");
    try { return await invoke(name, args); } catch (error) { throw new Error(errorText(error)); }
  }

  function setupAssessmentPreview() {
    const paths = { project: "", settings: "", source: "" };
    const choices = [
      ["chooseAssessmentProject", "assessment-project", "project", "assessmentProject"],
      ["chooseAssessmentSettings", "assessment-settings", "settings", "assessmentSettings"],
      ["chooseAssessmentFolder", "workspace", "source", "assessmentSource"],
      ["chooseAssessmentExe", "assessment-exe", "source", "assessmentSource"],
    ];
    let busy = false;
    const ready = () => Object.values(paths).every(Boolean);
    const updateControls = () => {
      for (const [button] of choices) $(button).disabled = busy || !invoke;
      $("previewAssessment").disabled = busy || !invoke || !ready();
    };
    const setList = (id, values) => $(id).replaceChildren(...values.map(value => {
      const item = document.createElement("li");
      item.textContent = clean(value);
      return item;
    }));
    const reset = () => {
      show("assessmentPreviewResult", false);
      setList("assessmentPreviewSteps", []);
      setList("assessmentPreviewBlockers", []);
    };
    const stepText = step => {
      switch (step.type) {
        case "stagePortable": return "Stage portable app";
        case "stageExe": return "Stage standalone executable";
        case "launch": return `Launch ${step.path}${step.arguments?.length ? ` with arguments ${JSON.stringify(step.arguments)}` : ""}`;
        case "expectExitCode": return `Check for exit code ${step.value}`;
        case "observeFile": return `Check output file ${step.path}`;
        default: return "Review the original project for this operation.";
      }
    };
    const withControls = async operation => {
      if (busy || !invoke) return;
      busy = true;
      updateControls();
      try { await operation(); }
      catch (error) { text("assessmentPreviewStatus", errorText(error)); }
      finally { busy = false; updateControls(); }
    };
    for (const [button, kind, key, input] of choices) {
      $(button).addEventListener("click", () => withControls(async () => {
        const selected = await call("choose_input", { kind });
        if (!selected || selected === paths[key]) return;
        paths[key] = selected;
        $(input).value = clean(selected);
        reset();
        text("assessmentPreviewStatus", ready() ? "Inputs selected. Preview the assessment." : "Choose the remaining inputs.");
      }));
    }
    $("previewAssessment").addEventListener("click", () => withControls(async () => {
      if (!ready()) return;
      reset();
      text("assessmentPreviewStatus", "Checking the assessment inputs…");
      const preview = await call("preview_application_assessment", { ...paths });
      const blockers = (preview?.blockers ?? []).map(blocker => `${blocker.field} · ${blocker.message}`);
      const plan = blockers.length ? null : preview?.compiled;
      if (!plan && !blockers.length) throw new Error("The planner did not return a plan or a blocker. Check the selected inputs and try again.");
      text("assessmentPreviewName", preview.applicationDisplayName);
      if (plan) {
        const mode = plan.mode === "classicAppContainer" ? "Classic AppContainer" : plan.mode === "ordinary" ? "Ordinary" : "Review the requested mode in the project";
        const user = plan.userContext === "standardUser" ? "Standard user" : "Review the requested user in the project";
        const network = plan.networkBlocked ? "Blocked networking requested" : "Networking allowed by plan";
        text("assessmentPreviewConditions", `${mode} · ${user} · ${network} · ${plan.totalTimeoutSeconds}s total · ${plan.processTimeoutSeconds}s per process`);
        setList("assessmentPreviewSteps", plan.steps.map(stepText));
      }
      setList("assessmentPreviewBlockers", blockers);
      show("assessmentPreviewConditions", !!plan);
      show("assessmentPreviewPlan", !!plan);
      show("assessmentPreviewBlockerList", blockers.length > 0);
      show("assessmentPreviewResult", true);
      text("assessmentPreviewStatus", plan ? "Preview ready. Use the AIW CLI to prepare this assessment." : "This assessment cannot be prepared with the selected inputs.");
    }));
    if (!invoke) text("assessmentPreviewStatus", "Open the desktop application to preview an assessment.");
    updateControls();
  }

  function setupAssessmentComparison() {
    const workspaces = { baseline: "", candidate: "" };
    const inputs = [
      ["baseline", "chooseComparisonBaseline", "comparisonBaselineWorkspace", "comparisonBaselineRunId"],
      ["candidate", "chooseComparisonCandidate", "comparisonCandidateWorkspace", "comparisonCandidateRunId"],
    ];
    let busy = false;
    const ready = () => inputs.every(([role, , , runId]) => workspaces[role] && value(runId));
    const updateControls = () => {
      for (const [, button, , runId] of inputs) {
        $(button).disabled = busy || !invoke;
        $(runId).disabled = busy || !invoke;
      }
      $("compareAssessments").disabled = busy || !invoke || !ready();
    };
    const reset = () => {
      show("assessmentComparisonResult", false);
      $("assessmentComparisonRuns").replaceChildren();
      $("assessmentComparisonGaps").replaceChildren();
    };
    const edit = () => {
      reset();
      text("assessmentComparisonStatus", ready() ? "The selected runs are ready to compare." : "Choose both workspaces and enter their run IDs.");
      updateControls();
    };
    const withControls = async (button, operation) => {
      if (busy || !invoke) return;
      busy = true;
      updateControls();
      try { await operation(); }
      catch (error) { text("assessmentComparisonStatus", errorText(error)); }
      finally {
        busy = false;
        updateControls();
        if (document.activeElement === document.body && $("resultsView").getAttribute("aria-pressed") === "true") button.focus();
      }
    };
    const element = (tag, content) => {
      const node = document.createElement(tag);
      node.textContent = clean(content);
      return node;
    };
    const row = (role, run) => {
      const mode = run.mode === "ordinary" ? "Ordinary" : run.mode === "classicAppContainer" ? "Classic AppContainer" : "Unknown";
      const workflow = { passed: "Passed", failed: "Failed", notRun: "Not run", unmeasured: "Unmeasured" };
      const cleanup = run.cleanupVerified === true ? "Verified" : run.cleanupVerified === false ? "Unverified" : "Unmeasured";
      const title = element("th", role);
      title.scope = "row";
      const result = document.createElement("tr");
      result.replaceChildren(title, element("td", run.runId), element("td", mode),
        element("td", Object.hasOwn(workflow, run.workflowStatus) ? workflow[run.workflowStatus] : "Unmeasured"), element("td", cleanup));
      return result;
    };
    for (const [role, button, workspaceId, runId] of inputs) {
      $(button).addEventListener("click", () => withControls($(button), async () => {
        const selected = await call("choose_input", { kind: "workspace" });
        if (!selected || selected === workspaces[role]) return;
        workspaces[role] = selected;
        $(workspaceId).value = clean(selected);
        edit();
      }));
      $(runId).addEventListener("input", edit);
    }
    $("compareAssessments").addEventListener("click", () => withControls($("compareAssessments"), async () => {
      if (!ready()) return;
      reset();
      text("assessmentComparisonStatus", "Verifying the retained runs…");
      const comparison = await call("compare_retained_assessments", {
        baselineWorkspace: workspaces.baseline,
        baselineRunId: value("comparisonBaselineRunId"),
        candidateWorkspace: workspaces.candidate,
        candidateRunId: value("comparisonCandidateRunId"),
      });
      $("assessmentComparisonRuns").replaceChildren(row("Baseline", comparison.baseline), row("Candidate", comparison.candidate));
      $("assessmentComparisonGaps").replaceChildren(...comparison.gaps.map(gap => element("li", gap)));
      show("assessmentComparisonResult", true);
      text("assessmentComparisonStatus", comparison.comparable === true ? "Comparable for the recorded workflow and root-token observations." : "Inconclusive. Review the comparison gaps below.");
    }));
    if (!invoke) text("assessmentComparisonStatus", "Open the desktop application to compare retained runs.");
    updateControls();
  }

  async function choose(target, inputId) {
    try {
      const selected = await call("choose_input", { kind: target });
      state.localError = null;
      renderError(state.current && state.current.error);
      if (selected != null) text(inputId, selected), $(inputId).value = clean(selected);
      if (selected != null && inputId === "packageInstaller") {
        state.analysis = null; state.analyzedPath = null; state.packageResult = null;
        text("packageStatus", "Installer changed. Analyze before selecting a recipe.");
        renderPackage();
      }
      applyControls(state.current, state.busy);
    } catch (error) { displayLocalError(error); }
  }

  function renderMode() {
    const bambu = kind() === "bambu";
    const msix = kind() === "msix";
    const paired = ["paired", "sevenzip"].includes(kind());
    show("installerField", !paired);
    show("pairedGuestWindowsField", paired);
    text("pairedGuestWindowsRequirement", kind() === "sevenzip" ? "required" : "optional");
    show("documentField", kind() === "interactive");
    text("installerLabel", msix ? "Supported signed Notepad++ MSIX" : bambu ? "Supported Bambu Studio installer" : "Supported Notepad++ installer");
    text("chooseInstaller", msix ? "Choose MSIX" : bambu ? "Choose EXE" : "Choose MSI");
    $("installer").placeholder = msix ? "Choose the exact signed Notepad++ 8.9.8 MSIX" : bambu ? "Choose the exact supported EXE" : "Choose the exact supported MSI";
    text("setupHint", kind() === "sevenzip" ? "Uses the bundled, pinned official 7-Zip 26.05 installer. Automates create/test/extract/content verification as a standard user and zero-capability AppContainer. Enter the exact guest Windows version, then review and separately approve/Start. GUI/shell and broader isolation remain unmeasured." : paired ? "Uses only AIW's enrolled fixed control agent. No installer or application input is accepted. Review exact file/registry/child scope and separate approval/Start. No general compatibility or isolation verdict." : msix ? "Uses enrolled VM107 with lab-network access. Creates a temporary standard session, requires console editing, then collects evidence and cold restores. Broader isolation remains unmeasured." : bambu
      ? "Select the exact supported Bambu Studio EXE and identify the operator before preparing. The fixed STL input is package supplied."
      : "Select the exact supported MSI and identify the operator before preparing.");
    $("installer").value = "";
  }

  function displayLocalError(error) {
    const newlyVisible = state.localError == null;
    state.localError = error;
    text("errorSummary", "The desktop action could not be completed");
    text("errorRemediation", errorText(error));
    text("errorDetail", "");
    text("errorLocation", "Check the current workflow state and retained evidence before retrying.");
    show("errorCard", true);
    if (newlyVisible) { $("errorCard").scrollIntoView({ block: "nearest" }); $("errorCard").focus?.({ preventScroll: true }); }
  }

  function setBusy(busy) {
    ["prepare", "approve", "start", "cancel", "chooseInstaller", "chooseDocument", "chooseEvidence", "chooseDestination", "chooseWorkspace", "operatorIdentity", "pairedGuestWindows", "export", "loadRetained", "recoverPaired"].forEach((id) => { if ($(id)) $(id).disabled = busy; });
    document.querySelectorAll("input[name=workflowKind]").forEach((radio) => { radio.disabled = busy; });
  }

  function applyControls(snapshot, busy) {
    const phase = snapshot ? snapshot.phase : "idle";
    const editable = ["idle", "cancelled", "failed", "completed"].includes(phase);
    const pending = ["preparing", "review", "approved"].includes(phase);
    const locked = busy || !!snapshot?.pairedRecoveryRequired || ["preparing", "running", "exporting", "analyzing", "packaging"].includes(phase);
    ["chooseInstaller", "chooseDocument", "chooseEvidence", "operatorIdentity", "pairedGuestWindows", "prepare"].forEach((id) => { $(id).disabled = locked || !editable; });
    $("chooseWorkspace").disabled = !!busy;
    $("loadRetained").disabled = !!busy;
    $("recoverMsix").disabled = locked || !editable || value("retainedKind") !== "msix";
    document.querySelectorAll("input[name=workflowKind]").forEach((radio) => { radio.disabled = locked || !editable; });
    $("approve").disabled = busy || phase !== "review";
    $("start").disabled = busy || phase !== "approved";
    const liveCancel = phase === "running" && !!snapshot?.pairedCancelAvailable;
    $("cancel").disabled = busy || (!pending && !liveCancel);
    show("cancel", pending || liveCancel || !!snapshot?.pairedCancelRequested);
    text("cancel", snapshot?.pairedCancelRequested ? "Cancellation requested; waiting for cleanup" : liveCancel ? "Cancel owned run" : "Cancel pending workflow");
    $("recoverPaired").disabled = !!busy || phase === "running" || !snapshot?.pairedRecoveryRequired;
    show("recoverPaired", !!snapshot?.pairedRecoveryRequired && phase !== "running");
    show("pairedRecoveryHint", !!snapshot?.pairedRecoveryRequired && phase !== "running");
    $("export").disabled = busy || phase !== "completed" || !(snapshot && snapshot.result && snapshot.result.canExportDocument);
    $("chooseDestination").disabled = busy || phase !== "completed" || !(snapshot && snapshot.result && snapshot.result.canExportDocument);
    ["choosePackageInstaller", "choosePackageOutput", "choosePackageDocument", "packageProduct", "packageProfile", "packageIsolation"].forEach((id) => { $(id).disabled = locked || !editable; });
    $("analyzePackage").disabled = locked || !editable || !value("packageInstaller");
    $("createPackage").disabled = locked || !editable || !selectedPackageOption() || !value("packageOutput");
    $("validatePackage").disabled = locked || !editable || !state.packageResult;
  }

  function selectedPackageOption() {
    return state.analysis && state.analyzedPath === value("packageInstaller") &&
      state.analysis.options.find((option) => option.profile === value("packageProfile") && option.isolationPreset === value("packageIsolation"));
  }

  function renderPackage() {
    const options = state.analysis ? state.analysis.options : [];
    show("packageSelection", options.length > 0);
    show("packageAdvanced", !!state.analysis || !!state.packageResult);
    show("packageResult", !!state.packageResult);
    show("packageDocumentField", !!state.packageResult && state.packageResult.profile === "interactiveDocument");
    text("packageDescription", (selectedPackageOption() || {}).description || "");
    text("packageLimits", state.analysis ? state.analysis.limitations.join("\n\n") : "");
    text("packageAnalysisJson", state.analysis ? JSON.stringify(state.analysis, null, 2) : "");
    text("packageResultJson", state.packageResult ? JSON.stringify(state.packageResult, null, 2) : "");
    if (state.packageResult) {
      text("packageResultSummary", state.packageResult.next);
      text("packageResultPath", "Workflow: " + state.packageResult.profile + "\n" + state.packageResult.bundle.bundlePath);
      text("packageResultHash", "Manifest SHA-256: " + state.packageResult.bundle.manifestSha256);
    }
  }

  async function packageAction(create) {
    if (state.busy) return;
    const option = selectedPackageOption();
    if (create && !option) return;
    state.busy = true; setBusy(true); applyControls(state.current, true); state.localError = null;
    text("packageStatus", create ? "Creating and verifying a fresh package. No Sandbox is started." : "Analyzing installer identity. No installer is executed.");
    try {
      if (create) {
        state.packageResult = null; renderPackage();
        state.packageResult = await call("create_package", { request: {
          installer: state.analyzedPath, profile: option.profile, isolationPreset: option.isolationPreset,
          analyzedInstallerSha256: state.analysis.installer.sha256, analyzedProjectSha256: option.projectSha256,
          evidenceParent: value("evidence"), outputParent: value("packageOutput"),
        } });
        text("packageStatus", "Package created. Compatibility still requires an approved disposable-worker trial.");
      } else {
        const path = value("packageInstaller");
        state.analysis = null; state.packageResult = null; state.analyzedPath = null; renderPackage();
        const analysis = await call("analyze_package", { installer: path, product: value("packageProduct") || "notepad" });
        state.analysis = analysis; state.analyzedPath = path;
        if (analysis.options.length) $("packageProfile").value = analysis.options[0].profile;
        $("packageAssessmentOption").disabled = !analysis.options.some((option) => option.profile === "localSettingsAssessment");
        $("packageInteractiveOption").disabled = !analysis.options.some((option) => option.profile === "interactiveDocument");
        $("packageBambuOption").disabled = !analysis.options.some((option) => option.profile === "bambuStudioExport");
        text("packageStatus", analysis.options.length ? "Supported installer identity. Choose an isolation preset and workflow." : "These installer bytes have no supported package recipe. Analysis is not a compatibility verdict.");
      }
      renderPackage(); await poll();
      $(create ? "packageResult" : "packageSelection").scrollIntoView({ block: "nearest" });
    } catch (error) { text("packageStatus", "Packaging action stopped. Read the error and preserve retained evidence before retrying."); displayLocalError(error); }
    finally { state.busy = false; applyControls(state.current, false); }
  }

  function renderReview(review) {
    show("reviewCard", !!review);
    if (!review) { state.reviewChallenge = null; return; }
    const newReview = state.reviewChallenge !== review.challengeId;
    if (newReview) { $("confirmation").value = ""; state.reviewChallenge = review.challengeId; }
    const summary = window.AiwDisplay.reviewSummary(review.recipeJson);
    show("reviewSummary", !!summary);
    show("reviewSummaryUnavailable", !summary);
    text("reviewExecution", summary ? summary.execution : "");
    text("reviewChanges", summary ? summary.changes : "");
    text("reviewLifetime", summary ? summary.lifetime : "");
    if (newReview || !summary) $("reviewDetails").open = !summary;
    text("reviewWorkflow", review.workflowName);
    text("reviewOperator", review.operatorIdentity);
    text("reviewEvidence", review.evidenceRoot);
    text("reviewWorkspace", review.workspace);
    text("reviewPlanHash", review.planHash);
    text("reviewChallenge", review.challengeId);
    text("exactConfirmation", review.exactConfirmation);
    text("recipeJson", pretty(review.recipeJson)); text("planJson", pretty(review.planJson)); text("approvalJson", pretty(review.approvalJson));
  }

  function pretty(input) {
    if (input == null) return "(not provided)";
    if (typeof input === "string") { try { return clean(JSON.stringify(JSON.parse(input), null, 2)); } catch (_) { return clean(input); } }
    try { return clean(JSON.stringify(input, null, 2)); } catch (_) { return "(unavailable)"; }
  }

  function renderRetainedAssessment(result, workflowId) {
    const selection = state.retainedSelection;
    const matches = selection && result && workflowId && workflowId !== selection.previousWorkflowId &&
      result.workspace === selection.workspace && result.runId === selection.runId;
    const report = matches ? result.reportMarkdown : null;
    const runId = matches ? result.runId : null;
    if (report === renderedAssessment.report && runId === renderedAssessment.runId) return;
    renderedAssessment = { report, runId };
    const overview = report ? window.AiwDisplay.retainedAssessmentSummary(report, runId) : null;
    show("retainedAssessmentOverview", !!overview);
    text("retainedAssessmentEvidence", overview?.evidence);
    text("retainedAssessmentCleanup", overview?.cleanup);
    text("retainedAssessmentNextStep", overview?.nextStep);
    show("retainedAssessmentWorkflow", !!overview?.workflow);
    text("retainedAssessmentWorkflowStatus", overview?.workflow);
    for (const [sectionId, listId, values] of [
      ["retainedAssessmentCoverage", "retainedAssessmentGaps", overview?.gaps ?? []],
      ["retainedAssessmentSteps", "retainedAssessmentStepList", overview?.steps ?? []],
    ]) {
      const items = values.map(value => {
        const item = document.createElement("li");
        item.textContent = clean(value);
        return item;
      });
      show(sectionId, items.length > 0);
      $(listId).replaceChildren(...items);
    }
  }

  function renderResult(result, workflowId) {
    show("resultCard", !!result);
    renderRetainedAssessment(result, workflowId);
    if (!result) return;
    const verified = result.outcome === "verified";
    text("resultEyebrow", verified ? "Verified workflow result" : "Retained workflow state");
    text("result-title", verified ? "Supported workflow verified" : result.outcome === "notRun" ? "Worker was not started" : "Workflow not fully verified");
    text("resultBadge", verified ? "Verified" : result.outcome === "notRun" ? "Not run" : "Needs review");
    $("resultBadge").classList.toggle("success", verified);
    text("resultRun", result.runId); text("resultWorkspace", result.workspace); text("resultEvidence", result.evidenceRoot); text("resultSummary", result.summary); text("reportMarkdown", result.reportMarkdown || "(report not included in this state)");
    $("export").disabled = !result.canExportDocument;
  }

  function renderError(error) {
    if (!error && state.localError) { displayLocalError(state.localError); return; }
    show("errorCard", !!error);
    if (!error) return;
    text("errorSummary", error.summary || "The workflow needs attention"); text("errorRemediation", error.remediation || "Inspect the retained evidence before taking another action."); text("errorDetail", error.detail || "No technical details were retained."); text("errorLocation", error.runId ? "Retained run: " + error.runId : "");
  }

  function renderProgress(snapshot) {
    const active = ["preparing", "review", "approved", "running", "exporting"].includes(snapshot.phase);
    show("progressCard", active || ["completed", "cancelled", "failed"].includes(snapshot.phase));
    show("progressTrack", ["preparing", "running", "exporting"].includes(snapshot.phase));
    const messages = { preparing: "Preparing or recording the reviewed plan.", review: "Review the exact plan and type the literal confirmation.", approved: "Approval recorded. Worker execution has not started; press Start when ready.", running: "Start accepted. The backend is validating and executing the workflow. Wait for the retained result and cleanup.", exporting: "Exporting the last verified document to the selected new file.", completed: "The workflow finished; inspect its retained result below.", cancelled: "The workflow was cancelled; inspect the retained state before retrying.", failed: "The workflow failed; inspect the retained diagnostic and remediation." };
    text("progressSummary", (["preparing", "running"].includes(snapshot.phase) && snapshot.progress) || messages[snapshot.phase] || "Ready.");
    const editing = snapshot.phase === "running" && snapshot.review && snapshot.review.workflowName === "Interactive Notepad++ document transfer";
    show("editingInstructions", editing);
    const running = snapshot.phase === "running";
    if (running && !state.startedAt) state.startedAt = Date.now();
    if (!running) state.startedAt = null;
    show("reviewCard", !!snapshot.review || ["approved"].includes(snapshot.phase));
    show("startBox", snapshot.phase === "approved");
    show("closeWarning", !!snapshot.closeRefused);
    if (snapshot.defaults && snapshot.defaults.evidence) {
      if (!value("evidence")) $("evidence").value = clean(snapshot.defaults.evidence);
      if (!value("packageOutput")) $("packageOutput").value = clean(snapshot.defaults.evidence);
    }
    if (snapshot.review) renderReview(snapshot.review);
  }

  function render(snapshot) {
    if (!snapshot) return;
    const previousPhase = state.current && state.current.phase;
    const previousCloseRefused = state.current && state.current.closeRefused;
    if (!state.current || state.current.workflowId !== snapshot.workflowId) {
      state.startedAt = null;
      text("elapsed", "Elapsed 00:00");
    }
    state.current = snapshot; text("phaseBadge", phaseLabel(snapshot.phase)); renderProgress(snapshot); renderResult(snapshot.result, snapshot.workflowId); renderError(snapshot.error);
    applyControls(snapshot, state.busy);
    if (previousPhase !== snapshot.phase && ![previousPhase, snapshot.phase].some((phase) => ["analyzing", "packaging"].includes(phase))) {
      const target = snapshot.error ? "errorCard" : snapshot.phase === "review" ? "reviewCard" : snapshot.phase === "approved" ? "startBox" : ["running", "exporting"].includes(snapshot.phase) ? "progressCard" : snapshot.result ? "resultCard" : null;
      if (target) { $(target).scrollIntoView({ block: "start" }); $(target).focus?.({ preventScroll: true }); }
    }
    if (snapshot.closeRefused && !previousCloseRefused) { $("closeWarning").scrollIntoView({ block: "start" }); $("closeWarning").focus?.({ preventScroll: true }); }
  }

  async function poll() {
    if (state.polling) return state.pollPromise;
    state.polling = true;
    const epoch = state.epoch;
    state.pollPromise = (async () => {
      try { const snapshot = await call("get_state"); if (epoch === state.epoch) render(snapshot); }
      catch (error) { if (epoch === state.epoch) displayLocalError(error); }
      finally { state.polling = false; }
    })();
    return state.pollPromise;
  }

  async function action(name, args) {
    if (state.busy) return;
    const loadsRetained = name === "load_retained_report";
    const retainedSelection = loadsRetained && args.kind === "genericAssessment"
      ? { workspace: args.workspace, runId: args.runId, previousWorkflowId: state.current?.workflowId }
      : null;
    if (loadsRetained) {
      state.retainedSelection = null;
      renderRetainedAssessment(null);
    }
    state.epoch += 1;
    state.localError = null; state.busy = true; setBusy(true);
    try {
      await call(name, args);
      if (state.polling) await state.pollPromise;
      if (retainedSelection) state.retainedSelection = retainedSelection;
      await poll();
    }
    catch (error) { displayLocalError(error); }
    finally { state.busy = false; applyControls(state.current, false); }
  }

  function elapsed() { if (state.startedAt) { const seconds = Math.floor((Date.now() - state.startedAt) / 1000); text("elapsed", "Elapsed " + String(Math.floor(seconds / 60)).padStart(2, "0") + ":" + String(seconds % 60).padStart(2, "0")); } }

  $("chooseInstaller").addEventListener("click", () => choose(kind() === "msix" ? "msix" : kind() === "bambu" ? "bambu-installer" : "installer", "installer"));
  $("chooseDocument").addEventListener("click", () => choose("document", "documentInput"));
  $("chooseEvidence").addEventListener("click", () => choose("evidence", "evidence"));
  $("chooseDestination").addEventListener("click", () => choose("destination", "destination"));
  $("chooseWorkspace").addEventListener("click", () => choose("workspace", "retainedWorkspace"));
  $("prepare").addEventListener("click", () => action("prepare_workflow", { kind: kind(), installer: ["paired", "sevenzip"].includes(kind()) ? "" : value("installer"), documentInput: ["paired", "sevenzip"].includes(kind()) ? null : value("documentInput") || null, evidence: value("evidence"), operatorIdentity: value("operatorIdentity"), pairedGuestWindows: ["paired", "sevenzip"].includes(kind()) ? value("pairedGuestWindows") || null : null }));
  $("approve").addEventListener("click", () => { const review = state.current && state.current.review; if (review) action("submit_approval", { workflowId: state.current.workflowId, challengeId: review.challengeId, confirmation: value("confirmation") }); });
  $("start").addEventListener("click", () => { const snapshot = state.current; if (snapshot) action("start_approved_workflow", { workflowId: snapshot.workflowId, challengeId: snapshot.startChallengeId }); });
  $("cancel").addEventListener("click", () => { const snapshot = state.current; if (!snapshot || state.busy) return; if (["preparing", "review", "approved"].includes(snapshot.phase)) action("cancel_pending", { workflowId: snapshot.workflowId }); else if (snapshot.phase === "running" && snapshot.pairedCancelAvailable) action("cancel_paired_workflow", { workflowId: snapshot.workflowId }); });
  $("recoverPaired").addEventListener("click", () => { const snapshot=state.current; if (snapshot?.pairedRecoveryRequired && snapshot.phase!=="running" && !state.busy) action("recover_paired_workflow", {workflowId:snapshot.workflowId}); });
  $("export").addEventListener("click", () => action("export_document", { destination: value("destination") }));
  $("recoverMsix").addEventListener("click", () => action("recover_msix_worker", { workspace: value("retainedWorkspace"), runId: value("retainedRunId") }));
  $("loadRetained").addEventListener("click", () => action("load_retained_report", { kind: value("retainedKind"), workspace: value("retainedWorkspace"), runId: value("retainedRunId") }));
  $("choosePackageInstaller").addEventListener("click", () => choose(value("packageProduct") === "bambu" ? "bambu-installer" : "installer", "packageInstaller"));
  $("packageProduct").addEventListener("change", () => {
    if (state.busy || $("packageProduct").disabled) return;
    $("packageInstaller").value = "";
    state.analysis = null; state.analyzedPath = null; state.packageResult = null;
    renderPackage(); applyControls(state.current, false);
    text("packageStatus", "Choose the supported installer for this application and analyze again.");
  });
  $("choosePackageOutput").addEventListener("click", () => choose("package-output", "packageOutput"));
  $("choosePackageDocument").addEventListener("click", () => choose("document", "packageDocumentInput"));
  $("analyzePackage").addEventListener("click", () => packageAction(false));
  $("createPackage").addEventListener("click", () => packageAction(true));
  $("validatePackage").addEventListener("click", () => {
    const result = state.packageResult;
    if (!result || state.busy) return;
    return action("prepare_workflow", { kind: result.profile === "bambuStudioExport" ? "bambu" : result.profile === "interactiveDocument" ? "interactive" : "assessment", installer: "",
      documentInput: result.profile === "interactiveDocument" ? value("packageDocumentInput") : null,
      evidence: value("evidence"), operatorIdentity: value("operatorIdentity"),
      package: { bundleRoot: result.bundle.bundlePath, manifestSha256: result.bundle.manifestSha256 } });
  });
  ["packageProfile", "packageIsolation"].forEach((id) => $(id).addEventListener("change", () => { renderPackage(); applyControls(state.current, state.busy); }));
  document.querySelectorAll("input[name=workflowKind]").forEach((radio) => radio.addEventListener("change", renderMode));
  renderMode();
  setupAssessmentPreview();
  setupAssessmentComparison();
  setInterval(poll, 1000); setInterval(elapsed, 1000); poll();
}());
