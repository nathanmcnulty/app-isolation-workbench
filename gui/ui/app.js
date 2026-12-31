(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
  const state = { current: null, polling: false, pollPromise: null, epoch: 0, timer: null, startedAt: null, reviewChallenge: null, busy: false, localError: null, stateReadError: null, analysis: null, analyzedPath: null, packageResult: null, retainedSelection: null };
  let renderedAssessment = { report: null, runId: null, visible: false };
  let pickedRetainedWorkspace = null, autoInstallerSelection = null;
  let exportingAssessmentReport = false;
  const clean = window.AiwDisplay.clean;
  const text = (id, value) => { $(id).textContent = clean(value); };
  const show = (id, visible) => $(id).classList.toggle("hidden", !visible);
  const value = (id) => $(id).value.trim();
  const retainedWorkspace = () => pickedRetainedWorkspace ?? value("retainedWorkspace");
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

  // An explicit, in-memory convenience only: reuse admin-supplied inputs or
  // independently pinned distribution verification; never trust adjacent bytes
  // alone or create execution authority. Each preparation still
  // independently holds and validates these inputs at its existing backend.
  function setupAssessmentSession() {
    const groups = {agent:["guestAgent","guestAgentSha256"],evidence:["evidenceParent"],operator:["operator"]};
    const blank = {guestAgent:"",guestAgentSha256:"",evidenceParent:"",operator:""};
    const draft = {...blank};
    let active = {...blank}, picking = false;
    const adapters = [];
    const locked = (ignoreOwnPicker=false) => (!ignoreOwnPicker&&picking) || !invoke || state.busy || state.stateReadError || state.current?.pairedRecoveryRequired ||
      !["idle","completed","cancelled","failed"].includes(state.current?.phase ?? "idle") || adapters.some(adapter => !adapter.editable());
    const same = (a,b,keys) => keys.every(key => (a[key]??"")===(b[key]??""));
    function update() {
      const disabled=!!locked();
      for(const id of ["chooseSessionGuestAgent","sessionGuestAgentSha256","chooseSessionEvidenceParent","sessionOperator","sessionDistributionReceiptSha256"]) $(id).disabled=disabled;
      $("useBundledGuestAgent").disabled=disabled||!/^(?!0{64}$)[a-f0-9]{64}$/i.test(value("sessionDistributionReceiptSha256"));
      $("applyAssessmentSessionSetup").disabled=disabled||!draft.guestAgent||!/^(?!0{64}$)[a-f0-9]{64}$/i.test(value("sessionGuestAgentSha256"))||!draft.evidenceParent||!value("sessionOperator");
      $("clearAssessmentSessionSetup").disabled=disabled||!(Object.values(draft).some(Boolean)||value("sessionGuestAgentSha256")||value("sessionOperator")||value("sessionDistributionReceiptSha256")||Object.values(active).some(Boolean));
    }
    function distribute(next, selected=Object.keys(groups), fillBlanks=true, targets=adapters) {
      for (const adapter of targets) {
        const current=adapter.read(), result={...current};
        for(const group of selected){
          if(!adapter.groups.has(group))continue;
          const keys=groups[group];
          const inherited=adapter.inherited.has(group)&&same(current,active,keys);
          if(!inherited)adapter.inherited.delete(group);
          // A locally chosen agent and its pin are atomic: no filling a pin
          // from another agent, even if the local path or pin alone is blank.
          if(!inherited&&!(fillBlanks&&keys.every(key=>!(current[key]??""))))continue;
          for(const key of keys)result[key]=next[key];
          if(keys.some(key=>!!next[key]))adapter.inherited.add(group);else adapter.inherited.delete(group);
        }
        if(!same(current,result,Object.keys(blank)))adapter.write(result);
      }
      active={...next};
      update();
    }
    function invalidateAgent() {
      $("sessionGuestAgentSha256").value="";
      draft.guestAgentSha256="";
      if(active.guestAgent||active.guestAgentSha256)distribute({...active,guestAgent:"",guestAgentSha256:""},["agent"],false);
    }
    async function pick(key, kind, input) {
      if(locked())return;
      picking=true;update();
      try {
        const selected=await call("choose_input",{kind});
        if(!selected||selected===draft[key]||locked(true))return;
        draft[key]=selected;$(input).value=clean(selected);
        if(key==="guestAgent")invalidateAgent();
        text("assessmentSessionSetupStatus",key==="guestAgent"?"Agent changed. Enter its independently recorded pin, then use this setup.":"Evidence parent changed. Use this setup to apply the draft.");
      }catch(error){text("assessmentSessionSetupStatus",errorText(error));}
      finally{picking=false;update();}
    }
    $("sessionDistributionReceiptSha256").addEventListener("input",update);
    $("useBundledGuestAgent").addEventListener("click",async()=>{
      update();if($("useBundledGuestAgent").disabled)return;
      const receiptSha256=value("sessionDistributionReceiptSha256").toLowerCase();
      const previous={...draft}, previousActive={...active}, workflowId=state.current?.workflowId;
      picking=true;update();
      try {
        const verified=await call("verify_bundled_guest_agent",{receiptSha256});
        if(locked(true)||state.current?.workflowId!==workflowId||
          value("sessionDistributionReceiptSha256").toLowerCase()!==receiptSha256||
          !same(previous,draft,Object.keys(blank))||!same(previousActive,active,Object.keys(blank)))return;
        if(!verified||verified.receiptSha256!==receiptSha256||typeof verified.guestAgent!=="string"||!verified.guestAgent||
          !/^(?!0{64}$)[a-f0-9]{64}$/.test(verified.guestAgentSha256)||
          !/^(?!0{40}$)[a-f0-9]{40}$/.test(verified.sourceRevision)||
          !Number.isSafeInteger(verified.guestAgentSizeBytes)||verified.guestAgentSizeBytes<=0)
          throw new Error("The verified bundled-agent response did not match the selected distribution.");
        draft.guestAgent=verified.guestAgent;draft.guestAgentSha256=verified.guestAgentSha256;
        $("sessionGuestAgent").value=clean(draft.guestAgent);
        $("sessionGuestAgentSha256").value=draft.guestAgentSha256;
        distribute({...active,guestAgent:draft.guestAgent,guestAgentSha256:draft.guestAgentSha256},["agent"]);
        text("assessmentSessionSetupStatus","Bundled guest agent verified from source "+verified.sourceRevision+". Blank and unchanged setup-derived agent fields are filled. Independent choices, evidence folder and operator are unchanged. Nothing was prepared or started.");
      }catch(error){
        if(!locked(true)&&state.current?.workflowId===workflowId&&value("sessionDistributionReceiptSha256").toLowerCase()===receiptSha256)
          text("assessmentSessionSetupStatus",errorText(error));
      }finally{picking=false;update();}
    });
    $("chooseSessionGuestAgent").addEventListener("click",()=>pick("guestAgent","assessment-agent","sessionGuestAgent"));
    $("chooseSessionEvidenceParent").addEventListener("click",()=>pick("evidenceParent","workspace","sessionEvidenceParent"));
    $("sessionGuestAgentSha256").addEventListener("input",()=>{
      if(locked())return;
      const pin=value("sessionGuestAgentSha256").toLowerCase();
      if(active.guestAgentSha256&&pin!==active.guestAgentSha256)distribute({...active,guestAgent:"",guestAgentSha256:""},["agent"],false);
      draft.guestAgentSha256=pin;update();
    });
    $("sessionOperator").addEventListener("input",()=>{draft.operator=value("sessionOperator");update();});
    $("applyAssessmentSessionSetup").addEventListener("click",()=>{
      update();if($("applyAssessmentSessionSetup").disabled)return;
      draft.guestAgentSha256=value("sessionGuestAgentSha256").toLowerCase();draft.operator=value("sessionOperator");
      distribute(draft);
      text("assessmentSessionSetupStatus","Setup selected for this session. Blank fields and unchanged setup-derived inputs are filled; your per-workflow choices are preserved. Nothing was prepared or started.");
    });
    $("clearAssessmentSessionSetup").addEventListener("click",()=>{
      if(locked())return;
      distribute(blank,Object.keys(groups),false);
      Object.assign(draft,blank);
      for(const id of ["sessionGuestAgent","sessionGuestAgentSha256","sessionEvidenceParent","sessionOperator","sessionDistributionReceiptSha256"])$(id).value="";
      text("assessmentSessionSetupStatus","Session setup cleared. Independent per-workflow choices and retained results are unchanged.");
      update();
    });
    function register(read, write, editable=()=>true, selected=Object.keys(groups)) {
      const adapter={read,write,editable,groups:new Set(selected),inherited:new Set()};adapters.push(adapter);
      // Registering the replay module after app.js should use the same setup
      // if one was already explicitly selected, without touching local fields.
      if(Object.values(active).some(Boolean))distribute(active,selected,true,[adapter]);
      update();
      return { edited: group => {adapter.inherited.delete(group);update();}, update };
    }
    function registerOperator(input, refresh, editable) {
      return register(()=>({operator:input.value.trim()}),next=>{input.value=next.operator;refresh();},editable,["operator"]);
    }
    update();return {register,registerOperator,update};
  }
  const assessmentSession=setupAssessmentSession();
  window.AiwAssessmentSessionSetup=assessmentSession;
  function assessmentStep(step) {
    switch (step.type) {
      case "stagePortable": return "Stage portable app";
      case "stageExe": return "Stage standalone executable";
      case "launch": return `Launch ${step.path}${step.arguments?.length ? ` with arguments ${JSON.stringify(step.arguments)}` : ""}`;
      case "expectExitCode": return `Check for exit code ${step.value}`;
      case "observeFile": return `Check output file ${step.path}`;
      default: return "Review the full plan for this operation.";
    }
  }

  function assessmentConditions(plan) {
    const mode = plan.mode === "classicAppContainer" ? "Classic AppContainer" : plan.mode === "ordinary" ? "Ordinary" : "Review the requested mode in the project";
    const user = plan.userContext === "standardUser" ? "Standard user" : "Review the requested user in the project";
    const network = plan.networkBlocked ? "Blocked networking requested" : "Networking allowed by plan";
    return `${mode} · ${user} · ${network} · ${plan.totalTimeoutSeconds ?? plan.settings?.totalTimeoutSeconds}s total · ${plan.processTimeoutSeconds ?? plan.settings?.processTimeoutSeconds}s per process`;
  }

  function renderExpectedOutputs(containerId, assertions) {
    const rows = (assertions ?? []).map(({ id, target, expectedSizeBytes, expectedSha256 }) => {
      let label;
      switch (target.type) {
        case "workFile": label = `Work/${target.path}`; break;
        case "stdout":
        case "stderr": label = `${target.type} from launch step ${target.launchStep + 1}`; break;
        default: label = "See the full plan for this output target.";
      }
      const parts = [id, label];
      if (expectedSizeBytes != null) parts.push(`${expectedSizeBytes} ${expectedSizeBytes === 1 ? "byte" : "bytes"}`);
      if (expectedSha256 != null) parts.push(`SHA-256 ${expectedSha256}`);
      const row = document.createElement("p");
      row.textContent = clean(parts.join(" · "));
      return row;
    });
    $(containerId).replaceChildren(...rows);
    show(containerId + "Section", rows.length > 0);
  }

  function setupAssessmentPreview() {
    const paths = { project: "", settings: "", source: "" };
    const preparation = { guestAgent: "", evidenceParent: "" };
    let sessionFields;
    const choices = [
      ["chooseAssessmentProject", "assessment-project", "project", "assessmentProject"],
      ["chooseAssessmentSettings", "assessment-settings", "settings", "assessmentSettings"],
      ["chooseAssessmentFolder", "workspace", "source", "assessmentSource"],
      ["chooseAssessmentExe", "assessment-exe", "source", "assessmentSource"],
    ];
    const preparationChoices = [
      ["chooseAssessmentAgent", "assessment-agent", "guestAgent", "assessmentAgent"],
      ["chooseAssessmentEvidence", "evidence", "evidenceParent", "assessmentEvidence"],
    ];
    let busy = false;
    const guided = () => value("assessmentIntakeMode") === "portable";
    const selectedArchitecture = () => observed?.architectures?.[value("portableEntry")]??null;
    const operatorMode = () => guided() && value("portableCheckKind") === "operator";
    const packageMode = () => guided() && value("portableCheckKind") === "package";
    const basicMode = () => guided() && !operatorMode() && !packageMode();
    let lastAssessmentPurpose = "basic";
    const operatorSelected = () => operatorMode() && !!observed?.executables.includes(value("portableEntry")) && ["x86","x64"].includes(selectedArchitecture());
    const artifactForm = window.AiwOperatorArtifactForm("portableArtifact", {
      get:$, clean,
      pick:(_button, apply) => withControls("assessmentPreparationStatus", async () => apply(await call("choose_input", {kind:"assessment-input"}))),
      changed:() => editPreparation()
    });
    const stateFields = ["portableStateEnabled","portableStateFileRoot","portableStateFilePath","portableStateRegistryPath"];
    const statePath = path => path.length>0 && path.length<=240 && /^[\x20-\x7e]+$/.test(path) &&
      path.split("\\").every(part=>part && part!=="." && part!==".." && !part.startsWith(" ") && !/[<>:"/|?*]/.test(part) &&
        !/[. ]$/.test(part) && !/^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part));
    const stateEnabled = () => operatorMode() && $("portableStateEnabled").checked===true;
    const stateScope = () => {
      if (!stateEnabled()) return null;
      const root=value("portableStateFileRoot"), file=value("portableStateFilePath"), registry=value("portableStateRegistryPath");
      if ((!root && !registry) || (root && (!["localAppData","roamingAppData"].includes(root) || !statePath(file))) || (registry && !statePath(registry))) return null;
      return {...(root?{filesystem:{root,relativePath:file}}:{}),...(registry?{registrySoftwareSubtree:registry}:{})};
    };
    const resetState = () => {
      $("portableStateEnabled").checked=false;
      for (const id of stateFields.slice(1)) $(id).value="";
    };
    const operatorReady = () => operatorSelected() &&
      /^\d+$/.test(value("portableOperatorSeconds")) && Number(value("portableOperatorSeconds")) >= 30 &&
      Number(value("portableOperatorSeconds")) <= 600 && artifactForm.ready() && (!stateEnabled() || !!stateScope());
    let observed = null;
    const directSelection = () => {
      const entry=value("portableEntry"), architecture=selectedArchitecture(), mode=value("portableMode"), packageId=value("directPackagingName");
      return packageMode()&&paths.source&&observed?.executables.includes(entry)&&["x86","x64"].includes(architecture)&&["ordinary","classicAppContainer"].includes(mode)&&/^[a-f0-9]{64}$/.test(observed.manifestSha256)&&packageId
        ?{source:paths.source,kind:portableSource?"folder":"exe",manifestSha256:observed.manifestSha256,entry,architecture,mode,packageId}:null;
    };
    const clearDirectPackaging = () => text("directPackagingStatus","");
    let previewReady = false;
    let previewVisible = false;
    let exported = null;
    const clearExport = () => {
      exported = null;
      text("assessmentPackageStatus", "");
      show("assessmentPackageReview", false);
    };
    let portableSource = false;
    let previewSemanticSha256 = "";
    let fixtures = [];
    let preparationStatus = null;
    const ready = () => Object.values(paths).every(Boolean);
    const locked = () => state.busy || !!state.current?.pairedRecoveryRequired ||
      !["idle", "completed", "cancelled", "failed"].includes(state.current?.phase ?? "idle");
    const exportReady = () => !packageMode() && previewReady && portableSource && /^[a-f0-9]{64}$/.test(previewSemanticSha256) && !!value("assessmentPackageId") && fixtures.every(fixture => fixture.path);
    const preparationReady = () => !packageMode() && (previewReady || operatorReady()) && !!preparation.guestAgent && !!preparation.evidenceParent &&
      /^(?!0{64}$)[a-f\d]{64}$/i.test(value("assessmentAgentSha256")) && !!value("assessmentOperator") &&
      fixtures.every(fixture => fixture.path);
    const readinessMessage = () => preparationReady() ? "Ready to prepare." : "Choose the required files and enter the operator identity.";
    const renderPreparationStatus = () => {
      const snapshot = state.current;
      if (!preparationStatus || !snapshot?.workflowId) return;
      if (snapshot.workflowId === preparationStatus.previousId) return;
      preparationStatus.workflowId ??= snapshot.workflowId;
      let message = "See Workflow status below.";
      if (snapshot.workflowId !== preparationStatus.workflowId) {
        preparationStatus = null;
        message = readinessMessage();
      } else if (snapshot.phase === "preparing") {
        message = snapshot.progress || "Preparing the assessment…";
      } else if (snapshot.phase === "review" && snapshot.review) {
        message = "Review the prepared plan below.";
      } else if (snapshot.error) {
        message = "See the workflow diagnostic below.";
      }
      const status = $("assessmentPreparationStatus");
      const rendered = clean(message);
      if (status.textContent !== rendered) status.textContent = rendered;
    };
    const updateControls = () => {
      renderPreparationStatus();
      const disabled = busy || !invoke || locked() || !!(preparationStatus && !preparationStatus.workflowId);
      $("assessmentIntakeMode").disabled = disabled;
      $("inspectPortable").disabled = disabled || !guided() || !paths.source;
      $("portableEntry").disabled = disabled || !observed;
      $("portableMode").disabled = disabled;
      const architecture=selectedArchitecture();
      const packaging=packageMode();
      if(architecture==="x86" && !packaging && !operatorMode()) {
        $("portableCheckKind").value="operator";
        lastAssessmentPurpose="operator";
      }
      $("portableCheckKind").disabled = disabled;
      $("portableBasicChoice").disabled = architecture==="x86";
      show("portableBasicHelp",basicMode());
      show("portablePackageHelp",packaging);
      text("portableEntryLabel",packaging?"Executable to package":"Executable to check");
      text("portableModeLabel",packaging?"Package intent":"Run as");
      text("portableModeOrdinary",packaging?"Full trust (ordinary desktop app)":"Standard user (baseline)");
      text("portableModeRestricted",packaging?"Restricted AppContainer (no added capabilities)":"Standard user in an AppContainer");
      text("portableArchitectureFact",observed&&value("portableEntry")?
        architecture==="x86"?packaging?"Measured x86 executable - package source only. No app runs. Signed-package runtime is measured separately.":"Measured x86 executable - Use it myself only for assessment. Runtime WOW64 evidence will be checked separately; Basic/unattended checks remain unavailable. Choose Build an MSIX without running for packaging instead.":
        architecture==="x64"?packaging?"Measured x64 executable - package source only. No app runs.":"Measured x64 executable.":"The selected file does not have a recognized x86 or x64 Windows executable header. No guided run or package is available.":"");
      const operator=operatorMode();
      $("portableOperatorSeconds").disabled = $("portableOperatorTask").disabled = disabled || !operator;
      const canPackage = packaging&&observed?.executables.includes(value("portableEntry"))&&["x86","x64"].includes(architecture);
      show("directPackagingPanel",packaging);
      $("directPackagingName").disabled=disabled||!canPackage;
      $("prepareDirectPackagingSource").disabled=disabled||!!state.stateReadError||!directSelection();
      $("savePortableCheck").disabled = disabled || !basicMode() || selectedArchitecture()!=="x64" || !observed?.executables.includes(value("portableEntry"));
      show("portableRunAs", true);
      show("portableOperatorFields", operator);
      artifactForm.update(operator, disabled || !operator);
      show("portableStateFields",stateEnabled());show("portableStateFilePathField",stateEnabled()&&!!value("portableStateFileRoot"));
      for(const id of stateFields) $(id).disabled=disabled||!operator;
      show("savePortableCheck", basicMode());
      show("assessmentPreviewResult",!packaging&&previewVisible);
      show("assessmentPreparation",!packaging&&(previewReady||operatorSelected()));
      show("assessmentEvidenceField",!packaging&&(previewReady||operatorSelected()||(basicMode()&&selectedArchitecture()==="x64")));
      text("savePortableCheck",preparation.evidenceParent?"Save check and preview":"Choose evidence folder, save check and preview.");
      for (const [button] of choices) $(button).disabled = disabled;
      for (const [button] of preparationChoices) $(button).disabled = disabled || packaging;
      for (const fixture of fixtures) fixture.button.disabled = disabled || packaging;
      $("assessmentAgentSha256").disabled = $("assessmentOperator").disabled = disabled || packaging;
      $("previewAssessment").disabled = disabled || packaging || !ready();
      $("prepareAssessment").disabled = disabled || !preparationReady();
      $("assessmentPackageId").disabled = disabled || packaging;
      $("exportAssessmentPackage").disabled = disabled || !exportReady();
      $("assessmentPackageReview").disabled = disabled || packaging || !exported;
      show("assessmentReplayExport",!packaging&&previewReady&&portableSource&&!operator);
      sessionFields?.update();
    };
    const setList = (id, values) => $(id).replaceChildren(...values.map(value => {
      const item = document.createElement("li");
      item.textContent = clean(value);
      return item;
    }));
    const reset = () => {
      preparationStatus = null;
      previewReady = false;
      previewVisible = false;
      previewSemanticSha256 = "";
      clearExport();
      fixtures = [];
      $("assessmentFixtureFields").replaceChildren();
      text("assessmentPreparationStatus", "Choose the required files and enter the operator identity.");
      show("assessmentPreparation", false);
      show("assessmentPreviewResult", false);
      renderExpectedOutputs("previewOutputs", []);
      setList("assessmentPreviewSteps", []);
      setList("assessmentPreviewBlockers", []);
    };
    const forgetInspection = () => {
      observed = null;
      clearDirectPackaging();
      const placeholder = document.createElement("option");
      placeholder.value = ""; placeholder.textContent = "Select an executable";
      $("portableEntry").replaceChildren(placeholder);
      $("portableEntry").value = "";
    };
    const forgetDraft = () => {
      paths.project = paths.settings = "";
      $("assessmentProject").value = $("assessmentSettings").value = "";
      reset();
    };
    const visibleIntake = () => {
      const source = value("assessmentIntakeMode");
      show("assessmentMsiForm", source === "msi" || source === "exeInstaller");
      show("assessmentPortableForm", source !== "msi" && source !== "exeInstaller");
      updateNewMsiControls();
      show("assessmentGuidedFields", guided());
      show("assessmentBasicAuthoring", guided());
      show("assessmentAuthoredFields", !guided());
      show("previewAssessment", !guided());
    };
    $("assessmentIntakeMode").addEventListener("change", () => {
      forgetDraft(); forgetInspection(); artifactForm.reset(); resetState();
      paths.source = ""; $("assessmentSource").value = "";
      visibleIntake(); updateControls();
      text("assessmentPreviewStatus", guided() ? "Choose a portable folder or standalone executable." : "Choose the project, settings, and application source.");
    });
    visibleIntake();
    const withControls = async (status, operation) => {
      if (busy || !invoke || locked()) return;
      busy = true;
      updateControls();
      try { await operation(); }
      catch (error) { text(status, errorText(error)); }
      finally { busy = false; updateControls(); }
    };
    const editPreparation = () => {
      preparationStatus = null;
      text("assessmentPreparationStatus", readinessMessage());
      updateControls();
    };
    const fixtureField = (input, index) => {
      const field = document.createElement("div");
      field.className = "field";
      const label = document.createElement("label");
      const selectedPath = document.createElement("input");
      selectedPath.id = `assessmentFixturePath${index}`;
      selectedPath.type = "text";
      selectedPath.readOnly = true;
      label.htmlFor = selectedPath.id;
      label.textContent = clean(`${input.id} · Work/${input.guestPath}`);
      const controls = document.createElement("div");
      controls.className = "input-action";
      const button = document.createElement("button");
      button.className = "secondary";
      button.type = "button";
      button.textContent = "Choose file";
      button.setAttribute("aria-label", clean(`Choose file for ${input.id}`));
      const fixture = { id: input.id, path: "", button };
      fixtures.push(fixture);
      button.addEventListener("click", () => withControls("assessmentPreparationStatus", async () => {
        const selected = await call("choose_input", { kind: "assessment-input" });
        if (!selected || selected === fixture.path) return;
        fixture.path = selected;
        selectedPath.value = clean(selected);
        clearExport();
        editPreparation();
      }));
      controls.replaceChildren(selectedPath, button);
      field.replaceChildren(label, controls);
      return field;
    };
    for (const [button, kind, key, input] of choices) {
      $(button).addEventListener("click", () => withControls("assessmentPreviewStatus", async () => {
        const selected = await call("choose_input", { kind });
        if (!selected || selected === paths[key]) return;
        paths[key] = selected;
        if (key === "source") {
          portableSource = kind === "workspace";
          if (guided()) { forgetInspection(); forgetDraft(); artifactForm.reset(); resetState(); }
        }
        $(input).value = clean(selected);
        reset();
        text("assessmentPreviewStatus", guided() ? "Find the executable choices in the selected source." : ready() ? "Inputs selected. Preview the assessment." : "Choose the remaining inputs.");
      }));
    }
    for (const [button, kind, key, input] of preparationChoices) {
      $(button).addEventListener("click", () => withControls("assessmentPreparationStatus", async () => {
        if(packageMode())return;
        const selected = await call("choose_input", { kind });
        if (!selected || selected === preparation[key]) return;
        preparation[key] = selected;
        $(input).value = clean(selected);
        if(key==="guestAgent") { $("assessmentAgentSha256").value="";sessionFields?.edited("agent"); }
        else sessionFields?.edited("evidence");
        editPreparation();
      }));
    }
    for (const id of ["assessmentAgentSha256", "assessmentOperator"]) $(id).addEventListener("input", () => {sessionFields?.edited(id==="assessmentAgentSha256"?"agent":"operator");editPreparation();});
    const previewCurrent = async () => {
      if (!ready() || packageMode()) return;
      reset();
      text("assessmentPreviewStatus", "Checking the assessment inputs…");
      const preview = await call("preview_application_assessment", { ...paths });
      const blockers = (preview?.blockers ?? []).map(blocker => `${blocker.field} · ${blocker.message}`);
      const plan = blockers.length ? null : preview?.compiled;
      if (!plan && !blockers.length) throw new Error("The planner did not return a plan or a blocker. Check the selected inputs and try again.");
      text("assessmentPreviewName", preview.applicationDisplayName);
      if (plan) {
        text("assessmentPreviewConditions", assessmentConditions(plan));
        setList("assessmentPreviewSteps", plan.steps.map(assessmentStep));
        renderExpectedOutputs("previewOutputs", plan.assertions);
        $("assessmentFixtureFields").replaceChildren(...(plan.inputs ?? []).map(fixtureField));
        previewReady = true;
        previewSemanticSha256 = plan.semanticSha256 ?? "";
      }
      setList("assessmentPreviewBlockers", blockers);
      show("assessmentPreviewConditions", !!plan);
      show("assessmentPreviewPlan", !!plan);
      show("assessmentPreviewBlockerList", blockers.length > 0);
      previewVisible = true;
      show("assessmentPreviewResult", true);
      show("assessmentPreparation", previewReady);
      text("assessmentPreviewStatus", plan ? "Preview ready. Select the preparation inputs below." : "This assessment cannot be prepared with the selected inputs.");
    };
    $("previewAssessment").addEventListener("click", () => withControls("assessmentPreviewStatus", previewCurrent));
    const inspectCurrent = async (expected = null) => {
      if (!guided() || !paths.source) return;
      forgetDraft(); forgetInspection();
      const result = await call("inspect_portable_executables", { source: paths.source, kind: portableSource ? "folder" : "exe" });
      if (!/^[a-f0-9]{64}$/.test(result.manifestSha256) || !Array.isArray(result.executables) || !result.architectures || typeof result.architectures!=="object") throw new Error("Incomplete source inspection.");
      if (expected && (result.manifestSha256 !== expected.manifestSha256 || !result.executables.includes(expected.entrypointRelativePath) || (expected.entrypointArchitecture!=null && result.architectures[expected.entrypointRelativePath]!==expected.entrypointArchitecture)))
        throw new Error("The exported folder differs from the verified capture. Reopen and export it again.");
      observed = result;
      const placeholder = $("portableEntry").children[0];
      $("portableEntry").replaceChildren(placeholder, ...observed.executables.map(path => {
        const option = document.createElement("option"); option.value = path;
        const architecture=result.architectures[path];
        option.textContent = (portableSource ? clean(path) : clean(paths.source) + " (staged as " + clean(path) + ")") + (architecture==="x86"?" (x86)":architecture==="x64"?" (x64)":" (architecture unrecognized)");
        return option;
      }));
      if (expected) $("portableEntry").value = expected.entrypointRelativePath;
      text("assessmentPreviewStatus", observed.executables.some(path=>["x86","x64"].includes(observed.architectures[path])) ? "Select the measured executable for your chosen purpose." : "No supported x86 or x64 executable was found. No check or package source was created.");
    };
    $("inspectPortable").addEventListener("click", () => withControls("assessmentPreviewStatus", inspectCurrent));
    window.AiwUseCapturedFolder = exported => withControls("assessmentPreviewStatus",async()=>{
      $("assessmentIntakeMode").value="portable";
      if(packageMode()) $("portableCheckKind").value=lastAssessmentPurpose;
      visibleIntake();
      forgetDraft(); forgetInspection(); artifactForm.reset(); resetState(); paths.source=exported.sourcePath; portableSource=true;
      $("assessmentSource").value=clean(paths.source);
      $("workflowView").click();
      await inspectCurrent(exported);
    });
    for (const id of ["portableEntry", "portableMode"]) $(id).addEventListener("change", () => {
      forgetDraft();
      clearDirectPackaging();
      text("assessmentPreviewStatus",packageMode()?"Select the measured executable and package intent. No run is needed.":operatorMode()?"Choose the measured executable and how long you want to use it; then prepare for review.":"Save and preview the selected check before preparing it.");
      updateControls();
    });
    $("portableCheckKind").addEventListener("change", () => {
      if (!packageMode()) {
        if (selectedArchitecture()==="x86"&&!operatorMode()) $("portableCheckKind").value="operator";
        const next=operatorMode()?"operator":"basic";
        if (next!==lastAssessmentPurpose) forgetDraft();
        lastAssessmentPurpose=next;
      }
      clearDirectPackaging();
      text("assessmentPreviewStatus",packageMode()?"Select the measured executable and package intent. No run is needed.":operatorMode()?"Choose the measured executable and how long you want to use it; then prepare for review.":"Save and preview the selected check before preparing it.");
      updateControls();
    });
    for (const id of ["portableOperatorSeconds","portableOperatorTask"]) $(id).addEventListener("input", updateControls);
    for (const id of stateFields) { $(id).addEventListener("input",editPreparation); $(id).addEventListener("change",editPreparation); }
    $("directPackagingName").addEventListener("input",()=>{clearDirectPackaging();updateControls();});
    $("prepareDirectPackagingSource").addEventListener("click",()=>{
      if($("prepareDirectPackagingSource").disabled)return;
      return withControls("directPackagingStatus",async()=>{
        const selection=directSelection();
        if(!selection||state.stateReadError)return;
        const same=()=>!locked()&&!state.stateReadError&&JSON.stringify(directSelection())===JSON.stringify(selection);
        const outputParent=await call("choose_input",{kind:"package-output"});
        if(!outputParent||!same())return;
        clearDirectPackaging();
        text("directPackagingStatus","Rechecking the selected application and copying only the reviewed files.");
        // Architecture is a display expectation from inspection, not a caller-supplied backend input.
        const {architecture,...request}=selection;
        const result=await call("export_direct_packaging_source",{...request,outputParent});
        if(typeof result?.package!=="string"||!result.package||!/^[a-f0-9]{64}$/.test(result.packageManifestSha256))
          throw new Error("The export did not return a usable package identity.");
        text("directPackagingStatus","Saved package source: "+result.package+". No app ran or MSIX was built.");
        if(same())await window.AiwOpenExportedPackage?.({type:"portable",path:result.package,manifestSha256:result.packageManifestSha256,openMsix:true,expectedPackagingOnly:{architecture,mode:selection.mode}});
      });
    });
    $("savePortableCheck").addEventListener("click", () => withControls("assessmentPreviewStatus", async () => {
      const entry = value("portableEntry");
      if (!basicMode() || selectedArchitecture()!=="x64" || !observed?.executables.includes(entry)) return;
      const destination = preparation.evidenceParent || await call("choose_input", { kind: "evidence" });
      if (!destination || locked() || state.stateReadError || !basicMode()) return;
      if (!preparation.evidenceParent) {
        // The fallback picker is an explicit local selection, not inherited
        // setup. Keep it for subsequent drafts even if this save fails.
        sessionFields?.edited("evidence");
        preparation.evidenceParent=destination; $("assessmentEvidence").value=clean(destination);
      }
      forgetDraft();
      const draft = await call("save_basic_portable_check", { source: paths.source, kind: portableSource ? "folder" : "exe",
        manifestSha256: observed.manifestSha256, entry, mode: value("portableMode"), destination });
      paths.project = draft.project; paths.settings = draft.settings;
      await previewCurrent();
      if (previewReady) text("assessmentPreviewStatus", "Saved the reusable check at " + clean(draft.project) + ". Preview ready; nothing has run.");
    }));
    $("assessmentPackageId").addEventListener("input", () => { clearExport(); updateControls(); });
    $("assessmentPackageReview").addEventListener("click", () => {
      if (exported && !$("assessmentPackageReview").disabled) window.AiwOpenExportedPackage?.(exported);
    });
    $("exportAssessmentPackage").addEventListener("click", () => withControls("assessmentPackageStatus", async () => {
      if (!exportReady()) return;
      const outputParent = await call("choose_input", { kind: "workspace" });
      if (!outputParent) return;
      clearExport();
      const result = await call("export_portable_replay", {
        ...paths, outputParent, packageId: value("assessmentPackageId"), expectedSemanticSha256: previewSemanticSha256,
        inputs: Object.fromEntries(fixtures.map(({ id, path }) => [id, path])),
      });
      if (typeof result.package !== "string" || !/^[a-f0-9]{64}$/.test(result.packageManifestSha256)) throw new Error("The export did not return a usable package identity.");
      exported = { type: "portable", path: result.package, manifestSha256: result.packageManifestSha256 };
      text("assessmentPackageStatus", `Saved package: ${result.package} · Manifest SHA-256: ${result.packageManifestSha256}. Review it before preparing or building.`);
      show("assessmentPackageReview", true);
    }));
    $("prepareAssessment").addEventListener("click", () => withControls("assessmentPreparationStatus", async () => {
      if (!preparationReady()) return;
      preparationStatus = null;
      const previousId = state.current?.workflowId;
      text("assessmentPreparationStatus", "Preparing the assessment…");
      const common = {...preparation, guestAgentSha256:value("assessmentAgentSha256").toLowerCase(),operator:value("assessmentOperator")};
      const artifact = artifactForm.selection();
      const accepted = operatorMode() ? await action("prepare_portable_operator_session", {
        ...common, source:paths.source, kind:portableSource?"folder":"exe", manifestSha256:observed.manifestSha256,entry:value("portableEntry"),
        seconds:Number(value("portableOperatorSeconds")),task:value("portableOperatorTask"),mode:value("portableMode"),
        ...(artifact ? {artifact} : {}), ...(stateScope() ? {stateScope:stateScope()} : {})
      }, "assessmentPreparationStatus") : await action("prepare_application_assessment", {
        ...paths, ...common, inputs:Object.fromEntries(fixtures.map(({ id,path })=>[id,path]))
      }, "assessmentPreparationStatus");
      if (accepted) {
        preparationStatus = { previousId, workflowId: null };
      }
    }));
    sessionFields=assessmentSession.register(
      ()=>({...preparation,guestAgentSha256:value("assessmentAgentSha256"),operator:value("assessmentOperator")}),
      next=>{
        preparation.guestAgent=next.guestAgent;preparation.evidenceParent=next.evidenceParent;
        $("assessmentAgent").value=clean(next.guestAgent);$("assessmentEvidence").value=clean(next.evidenceParent);
        $("assessmentAgentSha256").value=next.guestAgentSha256;$("assessmentOperator").value=next.operator;
        editPreparation();
      },()=>!busy&&!locked()
    );
    if (!invoke) text("assessmentPreviewStatus", "Open the desktop application to preview an assessment.");
    updateControls();
    return updateControls;
  }

  function validIntelMsiTemplate(template) {
    if(typeof template!=="string"||template.length>256||/[^\x00-\x7f]/.test(template))return false;
    const fields=template.split(";");
    if(fields.length!==2)return false;
    const [platform,languages]=fields;
    if(platform!==""&&platform.replace(/ +$/g,"")!=="Intel")return false;
    return languages===""||languages.split(",").every(lang=>/^[0-9]+$/.test(lang)&&Number(lang)<=65535&&String(Number(lang))===lang);
  }
  function setupNewMsi() {
    const paths = {};
    let selecting = false, previousMode=null, sessionFields;
    const exeMode = () => value("assessmentIntakeMode") === "exeInstaller";
    const fields = [["pickNewMsi","newMsiFile","installer","source"],
      ["pickNewMsiAgent","newMsiAgent","assessment-agent","guestAgent"],
      ["pickNewMsiEvidence","newMsiEvidence","workspace","evidenceParent"]];
    const extra = ["exeInstallerScope","exeInstallerRoot","exeInstallerArguments","exeInstallerTimeout","msiCurrentUserTask","msiCurrentUserRoot","msiMachineX86Root"];
    const scope = () => value("exeInstallerScope") || "machineProgramFiles";
    const discoverExe=()=>exeMode()&&scope()==="machineProgramFilesDiscovery";
    const msiUserX86Capture = () => !exeMode() && value("newMsiScope")==="currentUserX86Capture";
    const msiUserCapture = () => msiUserX86Capture() || (!exeMode() && value("newMsiScope")==="currentUser" && value("msiCurrentUserTask")==="capture");
    const msiMachineX86Capture = () => !exeMode() && value("newMsiScope")==="machineX86Capture";
    function args() {
      try { const parsed=JSON.parse($("exeInstallerArguments").value); return Array.isArray(parsed) && parsed.every(a=>typeof a==="string" && !/[\x00-\x1f\x7f-\x9f]/u.test(a)) ? parsed : null; }
      catch (_) { return null; }
    }
    function controls() {
      const mode=value("assessmentIntakeMode");
      if (previousMode !== null && mode!==previousMode) { paths.source=""; $("newMsiFile").value=""; }
      previousMode=mode;
      const exe=exeMode();
      show("newMsiScopeField",!exe);show("exeInstallerCaptureFields",exe);show("exeInstallerRootField",!discoverExe());show("exeInstallerRootHint",!discoverExe());
      show("msiCurrentUserCaptureFields",!exe && value("newMsiScope")==="currentUser");show("msiCurrentUserRootField",msiUserCapture());show("msiMachineX86RootField",msiMachineX86Capture());
      text("pickNewMsi",exe?"Choose EXE":"Choose MSI");
      const currentUser=["currentUserLocalAppDataPrograms","currentUserLocalAppDataProgramsMixedPe"].includes(scope()), x86Root=scope()==="machineProgramFilesX86";
      text("exeInstallerRootLabel",currentUser?"New directory relative to the fresh user’s LocalAppData\\Programs":x86Root?"New directory relative to C:\\Program Files (x86)":"New directory relative to C:\\Program Files");
      text("exeInstallerRootHint",currentUser?"Enter only the new relative folder, such as Vendor\\Application. The fresh user’s actual profile is resolved in the Sandbox; do not enter your own profile path or elevate the installer.":"Enter only the new relative folder, such as Vendor\\Application, not an absolute path.");
      text("newMsiDescription",discoverExe()?"Choose an unknown machine EXE installer. AIW measures its x86 or x64 architecture and compares bounded directory metadata in both Program Files roots before and after one offline Sandbox installation. No guessed root, capture archive, or installed-app test.":exe?"Choose an EXE installer and a new directory it creates under the selected scope. The explicit x86/x64 capture scopes measure the installer PE architecture automatically. The original Program Files and current-user scopes support x64. Run the installer in the offline disposable Sandbox, interacting if needed. AIW does not launch installed apps. It captures only the selected directory, not registry, services or external dependencies. Supported download metadata is retained separately on this computer; other streams are not accepted.":msiUserX86Capture()?"Choose an x86 per-user MSI and one new folder under the fresh ordinary user's LocalAppData Programs. AIW reads the declared Intel platform from the held MSI before Review, uses the fixed native MSI client without AIW elevation or machine fallback, and measures the captured executable architectures separately. Capture only.":msiMachineX86Capture()?"Choose an x86 MSI. AIW reads its declared Intel package platform from the protected selected bytes before Review, installs using the fixed machine Windows Installer client, then captures the new Program Files (x86) folder. It does not launch an installed app.":"Choose an MSI you know is x64. AIW does not detect its architecture. Installation is tested in an offline Windows Sandbox. AIW preserves download metadata and stages a reviewable plan. It does not install on this computer or launch the installed app.");
      text("prepareNewMsi",discoverExe()?"Prepare location discovery for review":exe||msiUserCapture()||msiMachineX86Capture()?"Prepare installer capture for review":"Prepare install assessment for review");
      const busy = selecting || !invoke || state.busy || state.stateReadError || state.current?.pairedRecoveryRequired ||
        !["idle","completed","cancelled","failed"].includes(state.current?.phase);
      for (const [button] of fields) $(button).disabled = !!busy;
      for (const id of ["newMsiScope","newMsiPin","newMsiOperator",...extra]) $(id).disabled = !!busy;
      if(discoverExe())$("exeInstallerRoot").disabled=true;
      const seconds=Number(value("exeInstallerTimeout"));
      $("prepareNewMsi").disabled = !!busy || !fields.every(([, , , key]) => paths[key]) ||
        !/^[a-f0-9]{64}$/i.test(value("newMsiPin")) || !value("newMsiOperator") ||
        (msiUserCapture() && !value("msiCurrentUserRoot")) || (msiMachineX86Capture() && !value("msiMachineX86Root")) ||
        (exe && (!["machineProgramFiles","machineProgramFilesX86","currentUserLocalAppDataPrograms","currentUserLocalAppDataProgramsMixedPe","machineProgramFilesDiscovery"].includes(scope()) || (!discoverExe()&&!value("exeInstallerRoot")) || args()===null || !Number.isSafeInteger(seconds) || seconds<30 || seconds>600));
      sessionFields?.update();
    }
    for (const [button, field, kind, key] of fields) {
      $(button).addEventListener("click", async () => {
        if ($(button).disabled) return;
        selecting = true; controls();
        try {
          const requestedMode=value("assessmentIntakeMode");
          const path = await call("choose_input", { kind:key==="source" && exeMode()?"assessment-exe":kind });
          if (path && (key!=="source" || requestedMode===value("assessmentIntakeMode"))) {
            if(path!==paths[key]){
              if(key==="guestAgent") {$("newMsiPin").value="";sessionFields?.edited("agent");}
              else if(key==="evidenceParent")sessionFields?.edited("evidence");
            }
            paths[key] = path; $(field).value = clean(path);
          }
        } catch (error) { text("newMsiStatus", errorText(error)); }
        finally { selecting = false; controls(); }
      });
    }
    for (const id of ["newMsiPin","newMsiOperator",...extra]) $(id).addEventListener("input", ()=>{if(id==="newMsiPin")sessionFields?.edited("agent");else if(id==="newMsiOperator")sessionFields?.edited("operator");controls();});
    for (const id of ["exeInstallerScope","newMsiScope","msiCurrentUserTask"]) $(id).addEventListener("change", controls);
    $("prepareNewMsi").addEventListener("click", async () => {
      if ($("prepareNewMsi").disabled) return;
      text("newMsiStatus", "Preparing protected installer inputs for review.");
      const common={...paths,guestAgentSha256:value("newMsiPin").toLowerCase(),operator:value("newMsiOperator")};
      if(exeMode()){
        await action("prepare_exe_install_capture",{inputs:{...common,arguments:args(),rootRelativePath:discoverExe()?"":$("exeInstallerRoot").value,timeoutSeconds:Number(value("exeInstallerTimeout")),scope:scope()}},"newMsiStatus");
      }else await action("prepare_new_msi", { ...common, scope:value("newMsiScope"), ...(msiMachineX86Capture()?{captureRootRelativePath:value("msiMachineX86Root")}:msiUserCapture()?{captureRootRelativePath:value("msiCurrentUserRoot")}: {}) }, "newMsiStatus");
    });
    sessionFields=assessmentSession.register(
      ()=>({guestAgent:paths.guestAgent||"",evidenceParent:paths.evidenceParent||"",guestAgentSha256:value("newMsiPin"),operator:value("newMsiOperator")}),
      next=>{
        paths.guestAgent=next.guestAgent;paths.evidenceParent=next.evidenceParent;
        $("newMsiAgent").value=clean(next.guestAgent);$("newMsiEvidence").value=clean(next.evidenceParent);
        $("newMsiPin").value=next.guestAgentSha256;$("newMsiOperator").value=next.operator;controls();
      },()=>!selecting
    );
    controls();
    return controls;
  }

  function setupAssessmentComparison() {
    const workspaces = { baseline: "", candidate: "" };
    const inputs = [
      ["baseline", "chooseComparisonBaseline", "comparisonBaselineWorkspace", "comparisonBaselineRunId", "useAssessmentAsBaseline"],
      ["candidate", "chooseComparisonCandidate", "comparisonCandidateWorkspace", "comparisonCandidateRunId", "useAssessmentAsCandidate"],
    ];
    let busy = false, sessionOperator;
    const reusableRun = () => {
      const result = state.current?.result;
      if (busy || !invoke || state.busy || state.stateReadError || !result?.workspace || !result.runId) return null;
      if (["ordinary","classicAppContainer"].includes(result.portableOperatorMode) && result.runId === renderedAssessment.runId) return result;
      if (!renderedAssessment.visible || result.runId !== renderedAssessment.runId) return null;
      return result;
    };
    const x86Run = result => {
      try {return JSON.parse(result?.reportMarkdown??"{}").requestedArchitecture==="x86";}
      catch(_) {return false;}
    };
    // The current re-opened typed report supplies display-only task facts.
    // The signed test backend accepts only the exact prior locator and
    // independently re-opens it before authorizing any file transport.
    function retainedSavedTask(run) {
      if(run?.outcome!=="verified" || run.runId!==renderedAssessment.runId) return null;
      let report;
      try { report=JSON.parse(renderedAssessment.report); } catch (_) { return null; }
      if(!report || ![3,4,5,6,7].some(version=>report.schemaVersion==="aiw.dev/wsb-portable-operator-session-report/v"+version) || report.runId!==run.runId || report.evidenceStatus!=="receiptBound" ||
        report.recordedCleanupVerified!==true || report.recordedOutcome!=="insufficientEvidence" ||
        !report.requestedArtifact ||
        ![report.receiptSha256,report.evidenceRootHash,report.sourceManifestSha256].every(pin=>typeof pin==="string"&&/^[a-f0-9]{64}$/.test(pin))) return null;
      return {locator:{workspace:run.workspace,runId:run.runId,receiptSha256:report.receiptSha256,evidenceRootHash:report.evidenceRootHash},
        operatorUse:{task:report.requestedTask,timeoutSeconds:report.requestedUseSeconds},artifact:report.requestedArtifact,sourceManifestSha256:report.sourceManifestSha256,priorWindowWaitSeconds:report.requestedWindowWaitSeconds};
    }
    const ready = () => inputs.every(([role, , , runId]) => workspaces[role] && value(runId));
    const updateControls = () => {
      const reusable = reusableRun();
      const mode = reusable?.portableOperatorMode;
      show("assessmentCompareHandoff", !!reusable);
      show("portableOperatorRepeat", !!mode);
      const packagingAvailable=!!mode;
      text("portableOperatorPackagingHint",x86Run(reusable)?"Copy the exact reviewed application inventory for unsigned x86 MSIX packaging only. The source cannot replay; signing verification and packaged runtime testing are separate operations. A verified saved-file task can be explicitly reused later in signed Test Package.":"Copy the exact reviewed application inventory into a new packaging source and open unsigned MSIX review. Task files, results and approvals stay in the assessment. A verified saved-file task may be explicitly reused later in signed Test Package; no task file is included in the package. A package still needs its own review and testing.");
      show("portableOperatorPackaging", packagingAvailable);
      $("repeatPortableOperator").disabled = !mode || !value("repeatPortableOperatorIdentity");
      $("portableOperatorPackageId").disabled = !packagingAvailable;
      $("exportOperatorPackagingSource").disabled = !packagingAvailable || !value("portableOperatorPackageId");
      text("repeatPortableOperator", mode === "ordinary" ? "Prepare AppContainer repeat" : "Prepare ordinary-user repeat");
      for (const [role, button, , runId, useButton] of inputs) {
        $(button).disabled = busy || !invoke;
        $(runId).disabled = busy || !invoke;
        $(useButton).disabled = !reusable || (!!mode && mode !== (role === "baseline" ? "ordinary" : "classicAppContainer"));
      }
      $("compareAssessments").disabled = busy || !invoke || !ready();
      sessionOperator?.update();
    };
    const reset = () => {
      show("assessmentComparisonResult", false);
      $("assessmentComparisonRuns").replaceChildren();
      $("assessmentComparisonGaps").replaceChildren();
      show("assessmentComparisonJobSamples", false);
      renderJobSamplePanel("comparisonBaselineJobSamples", null);
      renderJobSamplePanel("comparisonCandidateJobSamples", null);
      show("assessmentComparisonState",false); renderStateObservationPanel("comparisonBaselineState",null);renderStateObservationPanel("comparisonCandidateState",null);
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
      const verdict = Object.hasOwn(workflow, run.workflowStatus) ? workflow[run.workflowStatus] : "Unmeasured";
      const detail = run.observedDetail || window.AiwDisplay.assessmentComparisonFailure(run);
      result.replaceChildren(title, element("td", run.runId), element("td", mode),
        element("td", detail ? `${verdict} · ${detail}` : verdict), element("td", cleanup));
      return result;
    };
    for (const [role, button, workspaceId, runId, useButton] of inputs) {
      const setWorkspace = selected => {
        workspaces[role] = selected;
        $(workspaceId).value = clean(selected);
      };
      $(button).addEventListener("click", () => withControls($(button), async () => {
        const selected = await call("choose_input", { kind: "workspace" });
        if (!selected || selected === workspaces[role]) return;
        setWorkspace(selected);
        edit();
      }));
      $(runId).addEventListener("input", edit);
      $(useButton).addEventListener("click", () => {
        const result = reusableRun();
        if (!result || (result.portableOperatorMode && result.portableOperatorMode !== (role === "baseline" ? "ordinary" : "classicAppContainer"))) return;
        setWorkspace(result.workspace);
        $(runId).value = result.runId;
        edit();
        $("resultsView").click();
        $("assessment-comparison-title").focus();
      });
    }
    $("repeatPortableOperatorIdentity").addEventListener("input",()=>{sessionOperator?.edited("operator");updateControls();});
    $("portableOperatorPackageId").addEventListener("input", () => {
      text("portableOperatorPackageStatus", "");
      updateControls();
    });
    $("exportOperatorPackagingSource").addEventListener("click", () => {
      const run = reusableRun(), packageId = value("portableOperatorPackageId");
      if (!run?.portableOperatorMode || !packageId) return;
      const sameRun = () => !state.stateReadError && !state.busy &&
        state.current?.result?.workspace === run.workspace && state.current?.result?.runId === run.runId &&
        renderedAssessment.runId === run.runId;
      return withControls($("exportOperatorPackagingSource"), async () => {
        try {
          text("portableOperatorPackageStatus", "Choose an existing parent for the new packaging source.");
          const outputParent = await call("choose_input", {kind:"package-output"});
          if (!outputParent) { text("portableOperatorPackageStatus", "No packaging source created."); return; }
          if (!sameRun()) throw new Error("The retained result selection changed. Select the result again.");
          text("portableOperatorPackageStatus", "Rechecking and copying only the retained application files.");
          const result = await call("export_operator_packaging_source", {
            workspace:run.workspace, runId:run.runId, outputParent, packageId,
          });
          if (typeof result.package !== "string" || !/^[a-f0-9]{64}$/.test(result.packageManifestSha256)) {
            throw new Error("The export did not return a usable package identity.");
          }
          text("portableOperatorPackageStatus", `Saved source: ${result.package} · Manifest SHA-256: ${result.packageManifestSha256}. Nothing has been built or started.`);
          if (sameRun()) {
            const task=retainedSavedTask(run);
            await window.AiwOpenExportedPackage?.({type:"portable",path:result.package,
              manifestSha256:result.packageManifestSha256,openMsix:true,...(task?{retainedTask:task}:{})});
          }
        } catch (error) { text("portableOperatorPackageStatus", errorText(error)); }
      });
    });
    $("repeatPortableOperator").addEventListener("click", () => withControls($("repeatPortableOperator"), async () => {
      const result = state.current?.result;
      const mode = result?.portableOperatorMode;
      if (!["ordinary","classicAppContainer"].includes(mode) || !result.workspace || !result.runId ||
          !value("repeatPortableOperatorIdentity") || result.runId !== renderedAssessment.runId || state.busy || state.stateReadError) return;
      const [role, , workspaceId, runId] = inputs[mode === "ordinary" ? 0 : 1];
      workspaces[role] = result.workspace;
      $(workspaceId).value = clean(result.workspace);
      $(runId).value = result.runId;
      edit();
      text("repeatPortableOperatorStatus", "Preparing a fresh review. No session has started.");
      await action("repeat_portable_operator", { workspace: result.workspace, runId: result.runId, operator: value("repeatPortableOperatorIdentity") }, "repeatPortableOperatorStatus");
    }));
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
      const operatorComparison = comparison.comparisonKind === "portableOperator";
      show("assessmentComparisonJobSamples", operatorComparison);
      renderJobSamplePanel("comparisonBaselineJobSamples", operatorComparison ?
        window.AiwDisplay.sampledJobMembersSummary(comparison.baseline.sampledJobMembers, comparison.baseline.sampledJobRootContext) : null, "Ordinary baseline");
      renderJobSamplePanel("comparisonCandidateJobSamples", operatorComparison ?
        window.AiwDisplay.sampledJobMembersSummary(comparison.candidate.sampledJobMembers, comparison.candidate.sampledJobRootContext) : null, "AppContainer candidate");
      const baselineState=operatorComparison?window.AiwDisplay.operatorStateSummary(comparison.baseline.requestedStateScope,comparison.baseline.stateObservation,comparison.baseline.stateChanges):null;
      const candidateState=operatorComparison?window.AiwDisplay.operatorStateSummary(comparison.candidate.requestedStateScope,comparison.candidate.stateObservation,comparison.candidate.stateChanges):null;
      show("assessmentComparisonState",!!(baselineState||candidateState));
      if(baselineState||candidateState){
        renderStateObservationPanel("comparisonBaselineState",baselineState??[{title:"State observation",summary:"Not requested or not recorded.",details:[]}],"Ordinary baseline");
        renderStateObservationPanel("comparisonCandidateState",candidateState??[{title:"State observation",summary:"Not requested or not recorded.",details:[]}],"AppContainer candidate");
      }
      show("assessmentComparisonResult", true);
      text("assessmentComparisonStatus", comparison.comparable === true ? (comparison.comparisonKind === "portableOperator" ? comparison.measuredFileCheck ? "Comparable for the same reviewed saved-file check. Other task details are not independently measured." : "Comparable for the same reviewed portable task. Manual task completion is not independently measured." : "Comparable for the recorded workflow and root-token observations.") : "Inconclusive. Review the comparison gaps below.");
    }));
    sessionOperator=assessmentSession.registerOperator($("repeatPortableOperatorIdentity"),updateControls,()=>!busy);
    if (!invoke) text("assessmentComparisonStatus", "Open the desktop application to compare retained runs.");
    updateControls();
    return updateControls;
  }

  function completedMsiResult(snapshot, locatorKey = "msiDiscovery") {
    const result = snapshot?.result, locator = result?.[locatorKey];
    const eligible=["exeInstalledOperator","exeInstallCapture"].includes(locatorKey)?["completed","failed","cancelled"].includes(snapshot?.phase):snapshot?.phase==="completed" && result?.outcome==="verified";
    return eligible && snapshot.workflowId &&
      result?.workspace && result.runId && locator?.project &&
      [locator.guestAgentSha256, locator.receiptSha256, locator.evidenceRootHash].every(v => typeof v === "string" && /^[a-f0-9]{64}$/i.test(v)) ? result : null;
  }

  function setupRetainedMsiResults() {
    const locations = [
      { kind: "workspace", button: $("chooseReviewedMsiWorkspace"), input: $("reviewedMsiWorkspace"), selected: null },
      { kind: "assessment-project", button: $("chooseReviewedMsiProject"), input: $("reviewedMsiProject"), selected: null },
    ];
    const run = $("reviewedMsiRunId"), hash = $("reviewedMsiGuestHash"), open = $("openReviewedMsiSession");
    const discovery = $("openMsiDiscovery"), captureOpen = $("openMsiCapture"), exeCaptureOpen=$("openExeCapture"), msiInstalledOpen=$("openMsiInstalledOperator");
    const pickers = [
      ["chooseExportInstaller", "msiExportInstaller", "installer"],
      ["chooseExportProject", "msiExportProject", "assessment-project"],
      ["chooseExportParent", "msiExportParent", "package-output"],
    ];
    let source = null, exported = null;
    const paths = new Map();
    const entry = $("msiExportEntry"), scenario = $("msiExportScenario"), folder = $("msiExportName");
    const mode = $("msiExportMode"), exportButton = $("msiExportButton");
    const testMode = $("msiTestMode"), testMinutes = $("msiTestMinutes"), testTask = $("msiTestTask"), testOperator = $("msiTestOperator");
    const testButton = $("prepareMsiTest");
    const captureRoot = $("msiCaptureRoot"), captureName = $("msiCaptureName");
    const captureExport = $("exportMsiCapture"), captureAssess = $("assessMsiCapture");
    let captureSource = null, captureParent = null, captureExported = null, captureKind = null;
    let captureCandidateArchitectures = new Map();
    const exeCaptureEntry=$("exeCaptureEntry");
    const installedFields=["exeInstalledTask","exeInstalledArgs","exeInstalledWait","exeInstalledSeconds","exeInstalledOperator"];
    const installedButton=$("prepareInstalledExeOperator");
    let installedEligible=false, replacementAgent=null, msiOperatorSession, installedOperatorSession;
    let discoverySource=null, discoveryChoices=new Map();
    const discoveryChoice=$("exeLocationChoice"), discoveryButton=$("prepareDiscoveredExeCapture");
    const discoveryPathKnown=path=>typeof path==="string"&&path.length>0&&path.length<=240&&path.split("\\").length<=8&&path.split("\\").every(part=>part&&part!=="."&&part!==".."&&!/[<>:"/|?*\x00-\x1f\x7f]/.test(part)&&!/[. ]$/.test(part));
    const installedArguments=()=>{
      try{
        const args=JSON.parse($("exeInstalledArgs").value||"[]");
        return Array.isArray(args)&&args.length<=128&&args.every(v=>typeof v==="string"&&v.length<=4096&&!/[\x00-\x1f\x7f-\x9f]/u.test(v))?args:null;
      }catch(_){return null;}
    };
    let captureEntry = null;
    function captureRoots() {
      if (captureEntry === entry.value) return;
      captureEntry = entry.value;
      const parts = (entry.value || "").split("\\");
      const roots = [];
      for (let i = parts.length - 1; i > 0; --i) roots.push(parts.slice(0,i).join("\\"));
      captureRoot.replaceChildren(...roots.map(root => {
        const option = document.createElement("option"); option.value = root; option.textContent = clean(root); return option;
      }));
      captureRoot.value = roots[0] || "";
    }
    function clearCaptureExport() {
      captureExported = null; show("assessMsiCapture",false); text("msiCaptureExportStatus","");
    }
    const artifactForm = window.AiwOperatorArtifactForm("msiTestArtifact", {
      get:$, clean,
      pick:(button, apply) => withControls(button, async () => apply(await call("choose_input", {kind:"assessment-input"}))),
      changed:() => {text("msiTestStatus", ""); controls();}
    });
    function clearExport() {
      revision++;
      exported = null;
      text("msiExportStatus", "");
      show("msiExportReview", false);
    }
    const status = "reviewedMsiStatus";
    let revision = 0;
    let busy = false;
    const ready = () => locations.every(location => location.selected) && run.value.trim() &&
      /^[a-f0-9]{64}$/i.test(hash.value.trim());
    function controls() {
      for (const { button } of locations) button.disabled = !invoke || busy || state.busy;
      for (const [button] of pickers) $(button).disabled = !source || busy;
      const custom = mode.value === "custom";
      const basic = mode.value === "openAndClose";
      show("msiExportBasicDetails", basic);
      show("msiExportCustomProject", custom);
      show("msiExportCustomScenario", custom);
      $("chooseExportProject").disabled = !custom || !source || busy;
      scenario.disabled = !custom || !source || busy;
      entry.disabled = mode.disabled = folder.disabled = !source || busy;
      exportButton.disabled = !invoke || busy || !source || !entry.value ||
        !(basic || (custom && paths.get("msiExportProject") && scenario.value.trim())) ||
        !folder.value.trim() || !paths.get("msiExportInstaller") || !paths.get("msiExportParent");
      const interactive = testMode.value === "useItMyself";
      show("msiTestInteractive", interactive);
      const capture = testMode.value === "capture";
      show("msiTestCapture", capture); if (capture) captureRoots();
      text("prepareMsiTest", capture ? "Prepare capture for review" : "Prepare test for review");
      const locked = !invoke || busy || state.busy || state.stateReadError || state.current?.pairedRecoveryRequired ||
        !["idle","completed","cancelled","failed"].includes(state.current?.phase);
      for (const field of [testMode, testMinutes, testTask, testOperator, captureRoot]) field.disabled = !!locked || !source;
      artifactForm.update(interactive, !!locked || !source);
      const seconds = Number(testMinutes.value) * 60;
      testButton.disabled = !!locked || !source || !entry.value || !testOperator.value.trim() ||
        !["openAndClose","useItMyself","capture"].includes(testMode.value) ||
        (capture && !captureRoot.value) ||
        (interactive && (!Number.isSafeInteger(seconds) || seconds < 30 || seconds > 600 ||
          !testTask.value.trim() || Array.from(testTask.value.trim()).length > 256)) ||
        !artifactForm.ready();
      run.disabled = hash.disabled = !invoke || busy || state.busy;
      discovery.disabled = open.disabled = captureOpen.disabled = exeCaptureOpen.disabled = msiInstalledOpen.disabled = !invoke || busy || state.busy || !ready();
      $("chooseMsiCaptureParent").disabled = !captureSource || busy;
      captureName.disabled = !captureSource || busy;
      exeCaptureEntry.disabled = !captureSource || busy || !["exe","msiUser","msiMachineX86","msiUserX86"].includes(captureKind);
      captureExport.disabled = !invoke || busy || !captureSource || !captureParent || !captureName.value.trim() || (["exe","msiUser","msiMachineX86","msiUserX86"].includes(captureKind) && !exeCaptureEntry.value);
      captureAssess.disabled = !!locked || !captureExported;
      for(const id of installedFields)$(id).disabled=!!locked||!installedEligible;
      const discoveryEligible=!!discoverySource&&discoveryChoices.size>0;
      show("exeResultOperatorField",installedEligible||discoveryEligible);
      $("exeInstalledOperator").disabled=!!locked||(!installedEligible&&!discoveryEligible);
      discoveryChoice.disabled=!!locked||!discoveryEligible;
      discoveryButton.disabled=!!locked||!discoveryEligible||!discoveryChoices.has(discoveryChoice.value)||!value("exeInstalledOperator");
      $("chooseExeInstalledNewAgent").disabled=!!locked||!installedEligible;
      $("clearExeInstalledNewAgent").disabled=!!locked||!installedEligible||!replacementAgent;
      $("exeInstalledNewAgentPin").disabled=!!locked||!installedEligible||!replacementAgent;
      const replacementPin=value("exeInstalledNewAgentPin"), replacementReady=replacementAgent? /^(?!0{64}$)[a-f0-9]{64}$/i.test(replacementPin):!replacementPin;
      const task=value("exeInstalledTask"), wait=Number(value("exeInstalledWait")),installedSeconds=Number(value("exeInstalledSeconds"));
      installedButton.disabled=!!locked||!installedEligible||!captureSource||!exeCaptureEntry.value||!replacementReady||
        !task||task.length>512||/[\x00-\x1f\x7f-\x9f]/u.test(task)||!value("exeInstalledOperator")||
        !Number.isSafeInteger(wait)||wait<1||wait>60||!Number.isSafeInteger(installedSeconds)||installedSeconds<30||installedSeconds>600||installedArguments()===null;
      msiOperatorSession?.update(); installedOperatorSession?.update();
    }
    function reset() {
      show("exeLocationDiscoveryPanel",false);
      discoverySource=null;discoveryChoices.clear();discoveryChoice.replaceChildren();discoveryChoice.value="";
      $("exeLocationDiscoveryRows").replaceChildren();text("exeLocationDiscoveryStatus","");
      show("msiDiscoveryResult", false);
      show("msiCaptureResult", false); show("msiCaptureExportPanel", false); installedEligible=false; replacementAgent=null; $("exeInstalledNewAgent").value=""; $("exeInstalledNewAgentPin").value=""; show("exeInstalledOperatorPanel",false); $("exeInstalledTask").value="Use the installed app and close it normally."; $("exeInstalledArgs").value="[]"; $("exeInstalledWait").value="30"; $("exeInstalledSeconds").value="120"; text("exeInstalledStatus",""); text("msiCaptureTitle","Installed-file capture"); captureSource = captureParent = captureKind = null; captureCandidateArchitectures.clear(); show("exeCaptureEntryField",false); exeCaptureEntry.value=""; captureName.value = $("msiCaptureParent").value = ""; clearCaptureExport();
      captureEntry = null; captureRoot.replaceChildren(); captureRoot.value = "";
      show("msiDiscoveryTable", false);
      show("msiDiscoveryCurrentUserFact", false);
      source = null;
      clearExport();
      paths.clear();
      for (const [, id] of pickers) $(id).value = "";
      entry.replaceChildren();
      entry.value = scenario.value = folder.value = "";
      mode.value = "openAndClose";
      testMode.value = "openAndClose";
      testMinutes.value = "2";
      testTask.value = "";
      artifactForm.reset();
      text("msiTestStatus", "");
      show("msiExportPanel", false);
      $("msiDiscoveryCandidates").replaceChildren();
      for (const id of ["Product", "Installer", "Registration", "CurrentUserRegistration", "Cleanup", "Scan"]) text("msiDiscovery" + id, "");
      show("reviewedMsiResult", false);
      show("reviewedMsiEdit", false);
      show("reviewedMsiDiagnostic", false);
      show("reviewedMsiTaskFact", false);
      show("reviewedMsiLimitFact", false);
      show("reviewedMsiArtifactFact", false);
      text("reviewedMsiArtifact", "");
      show("reviewedMsiDocumentFact", true);
      for (const id of ["Outcome", "Cleanup", "EditStatus", "InitialHash", "SavedHash", "Diagnostic", "Task", "Limit"]) {
        text("reviewedMsi" + id, "");
      }
      text(status, "");
      const digest = hash.value.trim();
      if (digest && !/^[a-f0-9]{64}$/i.test(digest)) text(status, "Enter all 64 hexadecimal digits of the guest-agent SHA-256.");
      controls();
    }
    async function withControls(button, work) {
      if (button.disabled || busy || state.busy) return;
      busy = true;
      controls();
      try { await work(); }
      catch (error) { text(status, errorText(error)); }
      finally {
        busy = false;
        controls();
        if (document.activeElement === document.body && $("resultsView").getAttribute("aria-pressed") === "true") button.focus();
      }
    }
    for (const location of locations) {
      location.button.addEventListener("click", () => withControls(location.button, async () => {
        const path = await call("choose_input", { kind: location.kind });
        if (!path || path === location.selected) return;
        location.selected = path;
        location.input.value = clean(path);
        reset();
      }));
    }
    for (const [button, id, kind] of pickers) {
      $(button).addEventListener("click", () => withControls($(button), async () => {
        const selected = await call("choose_input", { kind });
        if (!selected) return;
        clearExport();
        paths.set(id, selected);
        $(id).value = clean(selected);
      }));
    }
    for (const field of [entry, mode, scenario, folder]) {
      field.addEventListener("input", () => { clearExport(); controls(); });
    }
    for (const field of [entry, testMode, testMinutes, testTask, testOperator, captureRoot]) {
      field.addEventListener("input", () => { if(field===testOperator)msiOperatorSession?.edited("operator");text("msiTestStatus", ""); controls(); });
    }
    testButton.addEventListener("click", () => withControls(testButton, async () => {
      if (testMode.value === "capture") {
        const inputs = {...source, entryPoint:entry.value, captureRootRelativePath:captureRoot.value, operator:testOperator.value.trim()};
        text("msiTestStatus","Preparing reviewed installed-file capture. Nothing has started.");
        await action("prepare_reviewed_msi_capture",{inputs},"msiTestStatus");
        return;
      }
      const check = testMode.value === "useItMyself"
        ? {type:"useItMyself", timeoutSeconds: Number(testMinutes.value) * 60, task:testTask.value.trim()}
        : {type:"openAndClose"};
      const inputs = {...source, entryPoint:entry.value, check, operator:testOperator.value.trim()};
      const artifact = artifactForm.selection();
      if (artifact) {
        inputs.artifact = artifact;
      }
      text("msiTestStatus", "Preparing a fresh Sandbox test for review. Nothing has started.");
      await action("prepare_reviewed_msi_launch", { inputs }, "msiTestStatus");
    }));
    exportButton.addEventListener("click", () => withControls(exportButton, async () => {
      clearExport();
      const launch = mode.value === "custom"
        ? { type: "custom", project: paths.get("msiExportProject"), scenario: scenario.value.trim() }
        : { type: "openAndClose" };
      const inputs = { ...source, entryPoint: entry.value, installer: paths.get("msiExportInstaller"),
        launch, outputParent: paths.get("msiExportParent"), packageId: folder.value.trim() };
      const requested = revision;
      let review;
      try { review = await call("export_reviewed_msi_package", { inputs }); }
      catch (error) {
        if (revision === requested) throw error;
        return;
      }
      if (revision !== requested) return;
      exported = review;
      text("msiExportStatus", "Saved " + review.package + ". Manifest SHA-256: " + review.manifestSha256);
      show("msiExportReview", true);
    }));
    $("msiExportReview").addEventListener("click", () => {
      if (exported) window.AiwOpenExportedPackage?.({ type: "msi", path: exported.package, manifestSha256: exported.manifestSha256 });
    });
    run.addEventListener("input", reset);
    hash.addEventListener("input", reset);
    const installerRenderers = new Map();
    function openReport(button, command, pending, render, locatorKey = "msiDiscovery") {
      installerRenderers.set(command, render);
      const verify = (handoff = null) => withControls(button, async () => {
        if (!ready()) return;
        reset();
        const requested = revision;
        text(status, pending);
        const runId = run.value.trim();
        let result;
        try {
          result = await call(command, {
            workspace: locations[0].selected, runId,
            project: locations[1].selected, guestAgentSha256: hash.value.trim(),
          });
        } catch (error) {
          if (revision === requested) throw error;
          return;
        }
        if (revision !== requested) return;
        if (result?.runId !== runId) throw new Error("The returned report does not match the selected run ID.");
        if (handoff) {
          const key=handoff.locatorKey??locatorKey;
          const current = completedMsiResult(state.current, key);
          if (!current || state.current.workflowId !== handoff.workflowId || current.runId !== runId ||
              current.workspace !== handoff.workspace || current[key].project !== handoff.locator.project ||
              current[key].guestAgentSha256 !== handoff.locator.guestAgentSha256 ||
              current[key].receiptSha256 !== handoff.locator.receiptSha256 ||
              current[key].evidenceRootHash !== handoff.locator.evidenceRootHash || state.stateReadError) {
            throw new Error("The selected workflow changed. Open the current result again.");
          }
          if (result.receiptSha256 !== handoff.locator.receiptSha256 || result.evidenceRootHash !== handoff.locator.evidenceRootHash) {
            throw new Error("The retained install result no longer matches the completed run.");
          }
        }
        render(result);
      });
      button.addEventListener("click", () => verify());
      return verify;
    }
    const verifyDiscovery = openReport(discovery, "load_msi_install_discovery", "Verifying retained MSI install discovery…", result => {
      const d = result.discovery;
      const registration = { notRegistered: "Not registered", installed: "Installed" };
      text("msiDiscoveryProduct", d.productCode);
      text("msiDiscoveryInstaller", result.installerSha256);
      text("msiDiscoveryRegistration", registration[d.beforeInstall.status] + " → " + registration[d.afterInstall.status]);
      text("msiDiscoveryCleanup", result.recordedCleanupVerified ? "Verified" : "Unverified");
      const currentUser = d.currentUser;
      if (currentUser) {
        text("msiDiscoveryCurrentUserRegistration", registration[currentUser.before.status] + " → " +
          registration[currentUser.after.status]);
        show("msiDiscoveryCurrentUserFact", true);
      }
      const count = d.candidates.length;
      const summary = count === 0
        ? (d.candidateScanComplete ? "No eligible launch candidates found." : "No eligible launch candidates found so far.")
        : count + (count === 1 ? " eligible launch candidate found." : " eligible launch candidates found.");
      text("msiDiscoveryScan", currentUser ? "Launch candidate scan not performed for this per-user install." :
        (d.candidateScanComplete ? "Scan complete. " : "Scan incomplete. ") +
        summary + " Only executable MSI component key paths under C:\\Program Files are eligible." +
        (d.reportedExecutableOutsideLaunchRoot === true
          ? " Windows Installer reported an executable key path outside Program Files. It was not inspected or offered for launch."
          : ""));
      $("msiDiscoveryCandidates").replaceChildren(...d.candidates.map(candidate => {
        const row = document.createElement("tr");
        row.replaceChildren(...[candidate.relativePath, candidate.componentCode, candidate.sizeBytes, candidate.sha256].map(value => {
          const cell = document.createElement("td");
          cell.textContent = clean(String(value));
          return cell;
        }));
        return row;
      }));
      show("msiDiscoveryTable", count > 0);
      if (!currentUser && count && /^[a-f0-9]{64}$/.test(result.receiptSha256) &&
          /^[a-f0-9]{64}$/.test(result.evidenceRootHash)) {
        source = { workspace: locations[0].selected, runId: result.runId, project: locations[1].selected,
          guestAgentSha256: hash.value.trim(), receiptSha256: result.receiptSha256, evidenceRootHash: result.evidenceRootHash };
        entry.replaceChildren(...d.candidates.map(candidate => {
          const option = document.createElement("option");
          option.value = candidate.relativePath;
          option.textContent = clean(candidate.relativePath);
          return option;
        }));
        if (count > 1) entry.selectedIndex = -1;
        show("msiExportPanel", true);
      }
      show("msiDiscoveryResult", true);
      text(status, "Retained install discovery verified.");
    });
    $("viewInstallResults").addEventListener("click", () => {
      const result = completedMsiResult(state.current);
      if (!result || busy || state.busy || state.stateReadError) return;
      const locator = result.msiDiscovery;
      for (const [i, path] of [result.workspace, locator.project].entries()) {
        locations[i].selected = path;
        locations[i].input.value = clean(path);
      }
      run.value = result.runId;
      hash.value = locator.guestAgentSha256;
      reset();
      $("resultsView").click();
      discovery.focus();
      return verifyDiscovery({ workflowId: state.current.workflowId, workspace: result.workspace, locator });
    });
    const verifyCapture = openReport(captureOpen, "load_msi_capture", "Verifying the retained capture.", result => {
      if (result.reportKind === "unsuccessfulAttempt") {
        const outcome = result.outcomeRecorded === "cancelled" ? "Cancelled attempt" : "Failed attempt";
        const cleanup = result.recordedCleanupVerified === true ? "Historical cleanup verified." : "Historical cleanup unverified.";
        const diagnostic = result.diagnostic?.summary
          ? (result.diagnostic.receiptBound === true ? " Receipt-bound diagnostic: " : " Unverified guest diagnostic: ") + result.diagnostic.summary
          : " No accepted guest diagnostic.";
        text("msiCaptureSummary", outcome + ". " + (result.currentUserX86CaptureContract?"Requested current-user LocalAppData\\Programs\\"+result.currentUserX86CaptureContract.rootRelativePath+". MSI package declaration: "+result.currentUserX86CaptureContract.packageTemplate+". ":result.machineX86CaptureContract?"Requested machine Program Files (x86)\\"+result.machineX86CaptureContract.rootRelativePath+". MSI package declaration: "+result.machineX86CaptureContract.packageTemplate+". ":result.currentUserCaptureRootRelativePath?"Requested current-user LocalAppData\\Programs\\"+result.currentUserCaptureRootRelativePath+". ":"") + cleanup + diagnostic + " No exportable capture accepted.");
        show("msiCaptureResult", true);
        text(status, "Retained unsuccessful capture attempt verified.");
        return;
      }
      const currentUser=result.reportKind==="completedCurrentUserCapture", machineX86=result.reportKind==="completedMachineX86Capture", userX86=result.reportKind==="completedCurrentUserX86Capture", intelCapture=machineX86||userX86;
      if (!currentUser && !intelCapture && result.reportKind !== "completedCapture") throw new Error("Unrecognized capture report kind.");
      const payload = result.capturedPayload;
      if (!payload || !Array.isArray(payload.manifest?.entries) || !Number.isSafeInteger(payload.manifest.totalSizeBytes) || payload.manifest.totalSizeBytes < 0 || result.recordedCleanupVerified !== true ||
          ![result.receiptSha256, result.evidenceRootHash,payload.archiveSha256].every(v => /^[a-f0-9]{64}$/.test(v)))
        throw new Error("The returned capture or cleanup is incomplete.");
      const measured=result.currentUserCapture, user=result.discovery?.currentUser, account=measured?.accountCleanup, token=user?.installerToken, context=user?.context;
      if (currentUser && (!user || user.before?.status!=="notRegistered" || user.after?.status!=="installed" ||
          context?.administratorsEnabled!==false || token?.isElevated!==false || token?.isAppContainer!==false || token?.integrity?.rid!==8192 || !context.userSid || context.userSid!==token.userSid ||
          measured?.rootAbsentBefore!==true || measured?.jobEmpty!==true || !Number.isSafeInteger(measured.processSessionId) || measured.processSessionId<=0 || measured.processSessionId!==measured.tokenSessionId || measured.processSessionId!==measured.agentSessionId || measured?.candidateScanComplete!==true || !Array.isArray(measured.candidates) || !measured.candidates.length ||
          !measured.candidates.every(candidate=>candidate.architecture==="x64" && candidate.relativePath && /^[a-f0-9]{64}$/.test(candidate.sha256)) ||
          account?.environmentDestroyed!==true || account?.profileUnloaded!==true || account?.accountDeleted!==true || !Array.isArray(account.errors) || account.errors.length!==0))
        throw new Error("The returned current-user registration, candidate scan or account cleanup is incomplete.");
      const x86=userX86?result.currentUserX86Capture?.capture:result.machineX86Capture, x86Token=x86?.installerToken, session=x86?.processSessionId;
      if(intelCapture && (!validIntelMsiTemplate(x86?.packageTemplate) || x86?.clientArchitecture!=="x64" || x86?.installerImagePath?.toLowerCase()!=="c:\\windows\\system32\\msiexec.exe" || !Number.isSafeInteger(session) || session<=0 || x86.tokenSessionId!==session || x86.agentSessionId!==session || x86?.rootAbsentBefore!==true || x86?.jobEmpty!==true || x86?.candidateScanComplete!==true || !Array.isArray(x86.candidates) || !x86.candidates.length || !x86.candidates.every(candidate=>["x86","x64"].includes(candidate.architecture)&&candidate.relativePath&&/^[a-f0-9]{64}$/.test(candidate.sha256))))
        throw new Error("The returned actual MSI client or candidate scan is incomplete.");
      const userAccount=result.currentUserX86Capture?.accountCleanup;
      if(userX86 && (!user || user.before?.status!=="notRegistered" || user.after?.status!=="installed" || result.discovery?.beforeInstall?.status!=="notRegistered" || result.discovery?.afterInstall?.status!=="notRegistered" || context?.administratorsEnabled!==false || !context?.userSid || context.userSid!==token?.userSid || x86Token?.userSid!==context.userSid || x86?.agentUserSid===context.userSid || !x86?.agentUserSid || x86Token?.isElevated!==false || x86Token?.isAppContainer!==false || x86Token?.integrity?.rid!==8192 || token?.isElevated!==false || token?.isAppContainer!==false || token?.integrity?.rid!==8192 || userAccount?.environmentDestroyed!==true || userAccount?.profileUnloaded!==true || userAccount?.accountDeleted!==true || !Array.isArray(userAccount.errors) || userAccount.errors.length!==0))
        throw new Error("The returned current-user registration, ordinary client or account cleanup is incomplete.");
      if(machineX86 && (x86Token?.isElevated!==true || x86Token?.isAppContainer!==false || ![12288,16384].includes(x86Token?.integrity?.rid) || x86Token?.userSid!==x86?.agentUserSid || !x86?.agentUserSid || result.discovery?.beforeInstall?.status!=="notRegistered" || result.discovery?.afterInstall?.status!=="installed" || result.discovery?.currentUser!=null))
        throw new Error("The returned machine registration, actual MSI client or candidate scan is incomplete.");
      captureKind=userX86?"msiUserX86":machineX86?"msiMachineX86":currentUser?"msiUser":"msi"; captureSource = {workspace:locations[0].selected,runId:result.runId,project:locations[1].selected,
        guestAgentSha256:hash.value.trim(),receiptSha256:result.receiptSha256,evidenceRootHash:result.evidenceRootHash};
      if(currentUser){
        exeCaptureEntry.replaceChildren(...measured.candidates.map(candidate=>{
          const option=document.createElement("option");option.value=candidate.relativePath;option.textContent=clean(candidate.relativePath);return option;
        }));
        exeCaptureEntry.value=measured.candidates.length===1?measured.candidates[0].relativePath:"";
        if(measured.candidates.length>1)exeCaptureEntry.selectedIndex=-1;
        show("exeCaptureEntryField",true);
        installedEligible=true;
        text("exeInstalledScopeHint","Reinstall the exact reviewed current-user MSI in a fresh offline Sandbox, then use the measured installed executable as the same ordinary user and logon. AIW does not elevate its MSI client or independently verify installer service/custom-action behavior. Separate Review, approval and Start. No new portable export or isolation test.");
        show("exeInstalledOperatorPanel",true);
      }
      if(intelCapture){
        captureCandidateArchitectures=new Map(x86.candidates.map(candidate=>[candidate.relativePath,candidate.architecture]));
        exeCaptureEntry.replaceChildren(...x86.candidates.map(candidate=>{const option=document.createElement("option");option.value=candidate.relativePath;option.textContent=clean(candidate.relativePath+" ("+candidate.architecture+")");return option;}));
        exeCaptureEntry.value=x86.candidates.length===1?x86.candidates[0].relativePath:"";
        if(x86.candidates.length>1)exeCaptureEntry.selectedIndex=-1;
        show("exeCaptureEntryField",true);
      }
      text("msiCaptureSummary", (currentUser||userX86?"LocalAppData\\Programs\\":machineX86?"Program Files (x86)\\":"Program Files\\")+payload.rootRelativePath+
        (currentUser?"; same-user unmanaged MSI registration verified; ordinary-user session and empty installer job measured; environment destroyed, profile unloaded, account deleted; "+measured.candidates.length+" measured x64 candidate(s)":intelCapture?"; MSI package declares x86 (Intel): "+x86.packageTemplate+"; actual fixed native x64 "+(userX86?"ordinary Windows Installer client, same-user unmanaged registration and environment/profile/account cleanup verified":"elevated Windows Installer client and fresh machine registration verified")+"; empty owned client job; "+x86.candidates.filter(c=>c.architecture==="x86").length+" measured x86, "+x86.candidates.filter(c=>c.architecture==="x64").length+" measured x64 candidate(s). Capture only; AIW did not separately launch an installed app":"; entry point: "+result.entrypointRelativePath)+
        "; "+payload.manifest.entries.length+" entries, "+payload.manifest.totalSizeBytes.toLocaleString()+" bytes. Archive SHA-256: "+payload.archiveSha256+". Cleanup verified.");
      show("msiCaptureResult",true); show("msiCaptureExportPanel",true); text(status,"Retained installed-file capture verified.");
    }, "msiCapture");
    $("viewCaptureResults").addEventListener("click", () => {
      const result = completedMsiResult(state.current,"msiCapture");
      if (!result || busy || state.busy || state.stateReadError) return;
      const locator = result.msiCapture;
      for (const [i,path] of [result.workspace,locator.project].entries()) {
        locations[i].selected = path; locations[i].input.value = clean(path);
      }
      run.value=result.runId; hash.value=locator.guestAgentSha256; reset();
      $("resultsView").click(); captureOpen.focus();
      return verifyCapture({workflowId:state.current.workflowId,workspace:result.workspace,locator});
    });
    const verifyExeCapture=openReport(exeCaptureOpen,"load_exe_install_capture","Verifying the retained EXE installer result.",result=>{
      const observed=result.observation,payload=observed?.capturedPayload;
      if(result.requestedScope==="machineProgramFilesDiscovery"){
        const discovery=observed?.locationDiscovery, roots=discovery?.roots??[];
        const architecture=result.requestedInstallerArchitecture, pair=observed?.process?.wow64Architecture;
        const archMatches=architecture==="x86"?pair?.processMachine===332&&pair.nativeMachine===34404:architecture==="x64"&&pair==null;
        const process=observed?.process, session=process?.processSessionId;
        const receiptReady=result.evidenceStatus==="receiptBound"&&result.recordedCleanupVerified===true&&result.recordedOutcome==="insufficientEvidence"&&observed?.scope==="machineProgramFilesDiscovery"&&!payload&&!result.requestedOperator&&observed?.sourceStaged===true&&observed?.error==null&&observed?.exitCode===0&&observed?.jobEmpty===true&&process?.token?.isElevated===true&&process?.token?.isAppContainer===false&&Number.isSafeInteger(session)&&session>0&&process?.tokenSessionId===session&&process?.agentSessionId===session&&archMatches&&Array.isArray(roots)&&roots.length===2&&new Set(roots.map(r=>r.anchor)).size===2&&roots.every(r=>["programFiles","programFilesX86"].includes(r.anchor)&&Array.isArray(r.locations))&&[result.receiptSha256,result.evidenceRootHash].every(v=>/^[a-f0-9]{64}$/.test(v));
        const complete=receiptReady&&discovery?.locationsComplete===true&&roots.every(r=>r.preScanComplete===true&&r.postScanComplete===true);
        text("msiCaptureTitle","Installer location discovery");
        text("msiCaptureSummary",(complete?"Receipt-bound location scan completed.":receiptReady?"Receipt-bound location discovery is partial; some roots or candidates were unmeasured.":"Location discovery incomplete or unverified.")+" Installer architecture: "+(architecture??"not recorded")+". Historical cleanup: "+(result.recordedCleanupVerified===true?"verified":"unverified")+". "+(observed?.error??"")+" No archive/export or installed-app test.");
        const rows=[], choices=[], seen=new Set();let ambiguous=false;
        const row=message=>{const p=document.createElement("p");p.textContent=clean(message);rows.push(p);};
        for(const root of Array.isArray(roots)?roots:[]){
          const anchor=root.anchor==="programFiles"?"Program Files":root.anchor==="programFilesX86"?"Program Files (x86)":"Unknown root";
          row(anchor+": before "+(root.preScanComplete===true?"complete":"incomplete")+", after "+(root.postScanComplete===true?"complete":"incomplete")+(root.diagnostic?" — "+root.diagnostic:""));
          for(const location of Array.isArray(root.locations)?root.locations:[]){
            const candidates=Array.isArray(location.candidates)?location.candidates:[];
            const key=anchor+"\\"+location.rootRelativePath;
            const duplicate=seen.has(key.toLowerCase());seen.add(key.toLowerCase());ambiguous ||= duplicate;
            const architectureIsCompatible=root.anchor==="programFilesX86"||architecture==="x64"&&candidates.some(c=>c.architecture==="x64");
            const candidateValid=candidates.length>0&&candidates.every(c=>typeof c.relativePath==="string"&&c.relativePath&&["x86","x64"].includes(c.architecture)&&/^[a-f0-9]{64}$/.test(c.sha256)&&Number.isSafeInteger(c.sizeBytes)&&c.sizeBytes>0);
            row(key+": "+(location.absenceConfirmed===true?"initial absence verified; ":"initial absence unverified; ")+(location.candidateScanComplete===true?"candidate scan complete":"candidate scan incomplete")+(location.diagnostic?" — "+location.diagnostic:"")+(candidates.length?" | "+candidates.map(c=>c.relativePath+" ("+c.architecture+")").join(", "):" | No measured executable candidates")+(architectureIsCompatible?"":" | Current capture scope does not support this measured architecture combination."));
            if(receiptReady&&!duplicate&&architectureIsCompatible&&discoveryPathKnown(location.rootRelativePath)&&location.absenceConfirmed===true&&location.candidateScanComplete===true&&candidateValid){
              choices.push({label:key,anchor:root.anchor,rootRelativePath:location.rootRelativePath});
            }
          }
        }
        if(ambiguous)row("Ambiguous duplicate locations; prepare a new discovery before capture.");
        $("exeLocationDiscoveryRows").replaceChildren(...rows);
        const placeholder=document.createElement("option");placeholder.value="";placeholder.textContent="Select a new directory";
        discoveryChoice.replaceChildren(placeholder,...(ambiguous?[]:choices.map((choice,index)=>{const id=String(index+1),option=document.createElement("option");option.value=id;option.textContent=clean(choice.label);discoveryChoices.set(id,choice);return option;})));
        discoveryChoice.value="";
        if(receiptReady&&!ambiguous&&discoveryChoices.size)discoverySource={workspace:locations[0].selected,runId:result.runId,project:locations[1].selected,guestAgentSha256:hash.value.trim(),receiptSha256:result.receiptSha256,evidenceRootHash:result.evidenceRootHash};
        text("exeLocationDiscoveryStatus",discoverySource?"Select one location with independently verified absence and complete candidate scan. The exact retained installer, arguments and agent are reused for a separate fresh capture Review; nothing has started.":"No eligible complete measured location is available for follow-up capture.");
        show("exeLocationDiscoveryPanel",true);show("msiCaptureResult",true);text(status,"Retained installer location discovery read.");return;
      }
      if(result.requestedOperator){
        const requested=result.requestedOperator, app=observed?.operator, token=app?.process?.token;
        const requestedScope=result.requestedScope??"machineProgramFiles";
        const currentUser=requestedScope==="currentUserLocalAppDataPrograms", mixedMachine=requestedScope==="machineProgramFilesX86";
        const knownScope=["machineProgramFiles","currentUserLocalAppDataPrograms","machineProgramFilesX86"].includes(requestedScope);
        const context=currentUser?observed?.standardContext:app?.standardContext, cleanup=currentUser?observed?.accountCleanup:app?.accountCleanup;
        const selected=app?.selected, expected=requested.selected;
        const sameSelection=selected&&expected&&selected.relativePath===expected.relativePath&&selected.sha256===expected.sha256&&selected.sizeBytes===expected.sizeBytes&&(!mixedMachine||(["x86","x64"].includes(expected.architecture)&&selected.architecture===expected.architecture));
        const ordinary=token?.isElevated===false&&token?.isAppContainer===false&&token?.integrity?.rid===8192&&context?.administratorsEnabled===false&&context.userSid===token.userSid;
        const appCleanup=cleanup?.environmentDestroyed===true&&cleanup?.profileUnloaded===true&&cleanup?.accountDeleted===true&&Array.isArray(cleanup.errors)&&cleanup.errors.length===0;
        const fact=v=>v===true?"verified":v===false?"not verified":"not observed";
        const installerToken=observed?.process?.token;
        const installerTokenText=installerToken?"Installer root token: "+(installerToken.integrity?.level??"integrity unobserved")+", elevated: "+(installerToken.isElevated===true?"yes":installerToken.isElevated===false?"no":"unobserved")+", AppContainer: "+(installerToken.isAppContainer===true?"yes":installerToken.isAppContainer===false?"no":"unobserved")+".":"Installer root token not observed.";
        const installer=observed?.sourceStaged===true&&observed?.rootAbsentBefore===true&&observed?.process&&observed?.exitCode===0&&observed?.jobEmpty===true;
        // A requested current-user scope is not proof of the same logon. Only
        // the two actual matching ordinary root tokens, sessions and LUIDs are.
        const installProcess=observed?.process, appProcess=app?.process;
        const session=installProcess?.processSessionId;
        const sameUser=currentUser&&result.evidenceStatus==="receiptBound"&&ordinary&&installerToken?.userSid===context?.userSid&&
          installerToken?.isElevated===false&&installerToken?.isAppContainer===false&&installerToken?.integrity?.rid===8192&&
          Number.isSafeInteger(session)&&session>0&&installProcess?.tokenSessionId===session&&installProcess?.agentSessionId===session&&
          appProcess?.processSessionId===session&&appProcess?.tokenSessionId===session&&
          /^[a-f0-9]{16}$/.test(observed?.installerAuthenticationId??"")&&observed.installerAuthenticationId!=="0000000000000000"&&app?.authenticationId===observed.installerAuthenticationId;
        const exactWow64=pair=>pair?.processMachine===332&&pair?.nativeMachine===34404;
        const architectureMatched=(architecture,pair)=>architecture==="x86"?exactWow64(pair):architecture==="x64"&&pair==null;
        const installerArch=result.requestedInstallerArchitecture, appArch=expected?.architecture;
        const rootPair=appProcess?.wow64Architecture, windowPair=app?.windowWow64Architecture, installerPair=installProcess?.wow64Architecture;
        const mixedArchitectureComplete=!mixedMachine ||
          (result.schemaVersion==="aiw.dev/wsb-exe-install-capture-report/v7" && architectureMatched(installerArch,installerPair)&&
            architectureMatched(appArch,rootPair)&&architectureMatched(appArch,windowPair)&&
            appProcess?.imageSha256===expected?.sha256&&appProcess?.imageSizeBytes===expected?.sizeBytes&&
            installerToken?.isElevated===true&&installerToken?.isAppContainer===false&&installerToken?.userSid&&token?.userSid!==installerToken.userSid&&
            Number.isSafeInteger(session)&&session>0&&installProcess?.tokenSessionId===session&&installProcess?.agentSessionId===session&&
            appProcess?.processSessionId===session&&appProcess?.tokenSessionId===session&&!payload&&Array.isArray(observed?.candidates)&&observed.candidates.length===0);
        const architectureFact=(role,architecture,pair,processObserved)=>role+" reviewed architecture: "+(architecture??"unrecorded")+". "+(architecture==="x86"?
          (exactWow64(pair)?"Actual I386 on AMD64 (WOW64) observed.":"Actual x86 WOW64 observation unverified or unavailable."):
          (architecture==="x64"&&processObserved&&pair==null?"No x86 WOW64 observation required.":"Actual architecture observation unverified or unavailable."));
        const mixedFacts=mixedMachine?" "+architectureFact("Installer",installerArch,installerPair,!!installProcess)+" "+
          architectureFact("Selected application",appArch,rootPair,!!appProcess)+" "+
          (appArch==="x86"?(exactWow64(windowPair)?"Application window rechecked as I386 on AMD64 (WOW64).":"Application window WOW64 observation unverified or unavailable."):"Application window requested for the selected x64 executable."):"";
        const scopeMatches=knownScope&&requestedScope===(observed?.scope??"machineProgramFiles");
        const verified=scopeMatches&&mixedArchitectureComplete&&(!currentUser||sameUser)&&result.recordedCleanupVerified===true&&result.evidenceStatus==="receiptBound"&&observed?.error==null&&installer&&sameSelection&&ordinary&&app?.windowObserved===true&&app.exitCode===0&&app.jobEmpty===true&&appCleanup&&
          [result.receiptSha256,result.evidenceRootHash].every(v=>/^[a-f0-9]{64}$/.test(v));
        text("msiCaptureTitle","Installed application test");
        text("msiCaptureSummary",(verified?"Installer and ordinary installed application window, natural exit and cleanup observed.":"Installed application test observations are incomplete or unverified.")+
          " Requested executable: "+(expected?.relativePath??"not recorded")+". Task (not independently measured): "+(requested.task??"not recorded")+
          ". Installer exit: "+(observed?.exitCode??"not observed")+". Installer job empty: "+fact(observed?.jobEmpty)+
          ". "+installerTokenText+mixedFacts+(currentUser?" Same measured ordinary account, interactive session and logon: "+(sameUser?"verified.":"unverified or not observed."):"")+" Installed executable remeasured: "+(sameSelection?"verified":"not verified")+". Application window: "+(app?.windowObserved===true?"observed":"not observed")+
          ". Application natural exit: "+(app?.exitCode??"not observed")+". Application job empty: "+fact(app?.jobEmpty)+
          ". Ordinary application root token: "+(ordinary?"verified":"unverified or not observed")+". Temporary ordinary account cleanup: "+(appCleanup?"verified":"unverified or not observed")+
          ". Historical Sandbox cleanup: "+fact(result.recordedCleanupVerified)+". "+(observed?.error??"")+
          " No portable export is produced by this run; installer and application activity outside the owned jobs and manual task completion remain unmeasured.");
        show("msiCaptureResult",true);text(status,"Retained installed application test read.");return;
      }
      const requestedScope=result.requestedScope??"machineProgramFiles";
      const capturedScope=observed?.scope??"machineProgramFiles";
      const currentUser=["currentUserLocalAppDataPrograms","currentUserLocalAppDataProgramsMixedPe"].includes(requestedScope);
      const x86Root=requestedScope==="machineProgramFilesX86", mixedPe=x86Root||requestedScope==="currentUserLocalAppDataProgramsMixedPe";
      const knownScope=["machineProgramFiles","machineProgramFilesX86","currentUserLocalAppDataPrograms","currentUserLocalAppDataProgramsMixedPe"].includes(requestedScope);
      const context=observed?.standardContext,account=observed?.accountCleanup,token=observed?.process?.token;
      const fact=value=>value===true?"verified":value===false?"not verified":"not recorded";
      const tokenText=token?.integrity?.level!=null?" Observed installer root: "+token.integrity.level+" integrity; elevated: "+(token.isElevated===true?"yes":token.isElevated===false?"no":"not recorded")+".": " Installer root token not recorded.";
      const userText=currentUser? (context?.localAppData?" Fresh user LocalAppData: "+context.localAppData+"; administrators enabled: "+(context.administratorsEnabled===true?"yes":context.administratorsEnabled===false?"no":"not recorded")+".":" Fresh ordinary-user context not recorded.")+
        (account?" Temporary user cleanup: environment destroyed "+fact(account.environmentDestroyed)+", profile unloaded "+fact(account.profileUnloaded)+", account deleted "+fact(account.accountDeleted)+".":" Temporary user cleanup not recorded."):"";
      const installerArch=result.requestedInstallerArchitecture;
      const wow64=observed?.process?.wow64Architecture;
      const actualWow64=wow64?.processMachine===332&&wow64?.nativeMachine===34404;
      const architectureComplete=!mixedPe || (["x86","x64"].includes(installerArch)&&(installerArch==="x86"?actualWow64:wow64==null));
      const architectureText=mixedPe?" Reviewed installer architecture: "+(installerArch??"unrecorded")+". "+
        (installerArch==="x86"?(actualWow64?"Actual x86-on-AMD64 installer root (WOW64) observed.":"Actual x86 installer WOW64 root unverified or unobserved."):
          "Candidate architecture is measured separately from the installer."):"";
      const scopeText="Requested scope: "+(currentUser?(mixedPe?"for this user (LocalAppData Programs, x86/x64 capture)":"for this user"):x86Root?"for everyone (Program Files (x86))":knownScope?"for everyone":"unrecognized") +"."+tokenText+architectureText+userText;
      const userComplete=!currentUser || (context?.administratorsEnabled===false && token?.isElevated===false && token?.isAppContainer===false && token?.integrity?.rid===8192 &&
        context?.userSid && context.userSid===token.userSid && account?.environmentDestroyed===true && account?.profileUnloaded===true && account?.accountDeleted===true && Array.isArray(account.errors) && account.errors.length===0);
      const process=observed?.process, session=process?.processSessionId;
      const measuredMixedUserSession=!mixedPe||!currentUser||(Number.isSafeInteger(session)&&session>0&&process?.tokenSessionId===session&&process?.agentSessionId===session);
      const verified=knownScope && requestedScope===capturedScope && userComplete && measuredMixedUserSession && architectureComplete && result.recordedCleanupVerified===true && result.recordedOutcome==="insufficientEvidence" && result.evidenceStatus==="receiptBound" && observed?.error==null &&
        observed?.sourceStaged===true && observed?.rootAbsentBefore===true && observed?.process && observed?.exitCode===0 &&
        observed?.jobEmpty===true && observed?.candidateScanComplete===true && Array.isArray(observed?.candidates) && observed.candidates.length>0 &&
        (!mixedPe || observed.candidates.every(candidate=>["x86","x64"].includes(candidate.architecture))) &&
        payload && Array.isArray(payload.manifest?.entries) &&
        [result.receiptSha256,result.evidenceRootHash,payload.archiveSha256].every(v=>/^[a-f0-9]{64}$/.test(v));
      if(!verified){
        text("msiCaptureSummary","No exportable EXE capture accepted. Recorded outcome: "+(result.recordedOutcome??"not recorded")+
          ". Cleanup: "+(result.recordedCleanupVerified===true?"verified":"unverified")+". "+(observed?.error??"No accepted installer observation.")+" "+scopeText);
        show("msiCaptureResult",true);text(status,"Retained EXE installer attempt read.");return;
      }
      captureKind="exe";
      if(mixedPe) captureCandidateArchitectures=new Map(observed.candidates.map(candidate=>[candidate.relativePath,candidate.architecture]));
      captureSource={workspace:locations[0].selected,runId:result.runId,project:locations[1].selected,guestAgentSha256:hash.value.trim(),
        receiptSha256:result.receiptSha256,evidenceRootHash:result.evidenceRootHash};
      exeCaptureEntry.replaceChildren(...observed.candidates.map(candidate=>{
        const option=document.createElement("option");option.value=candidate.relativePath;option.textContent=clean(candidate.relativePath+(candidate.architecture?" ("+candidate.architecture+")":""));return option;
      }));
      exeCaptureEntry.value=observed.candidates.length===1?observed.candidates[0].relativePath:"";
      if(observed.candidates.length>1)exeCaptureEntry.selectedIndex=-1;
      show("exeCaptureEntryField",true);
      installedEligible=!mixedPe||(x86Root&&result.schemaVersion==="aiw.dev/wsb-exe-install-capture-report/v5"); text("exeInstalledScopeHint",currentUser?"Reinstall the exact reviewed current-user installer as a fresh ordinary user in a new offline Sandbox, then use the measured installed executable under the same user and logon. No elevation fallback. Separate Review, approval and Start are required. This does not export a portable copy or test an isolation technology.":"Reinstall the exact reviewed machine installer in a fresh offline Sandbox, then use the measured installed executable as an ordinary user."+ (x86Root?" The selected x86 or x64 executable architecture is independently remeasured, with actual WOW64 evidence required for x86 at process and window.":"")+" Separate Review, approval and Start are required. This does not export a portable copy or test an isolation technology."); show("exeInstalledOperatorPanel",installedEligible);
      text("msiCaptureSummary",(currentUser?"LocalAppData\\Programs\\":x86Root?"Program Files (x86)\\":"Program Files\\")+payload.rootRelativePath+"; "+payload.manifest.entries.length+" entries; "+
        (mixedPe?observed.candidates.filter(candidate=>candidate.architecture==="x86").length+" measured x86, "+observed.candidates.filter(candidate=>candidate.architecture==="x64").length+" measured x64 executable candidate(s)":observed.candidates.length+" measured x64 executable candidate(s)")+". Archive SHA-256: "+payload.archiveSha256+". Cleanup verified. AIW did not separately launch an installed app. "+scopeText);
      show("msiCaptureResult",true);show("msiCaptureExportPanel",true);text(status,"Retained EXE capture verified.");
    },"exeInstallCapture");
    $("viewExeCaptureResults").addEventListener("click",()=>{
      const result=completedMsiResult(state.current,"exeInstallCapture");
      if(!result || busy || state.busy || state.stateReadError)return;
      const locator=result.exeInstallCapture;
      for(const [i,path] of [result.workspace,locator.project].entries()){
        locations[i].selected=path;locations[i].input.value=clean(path);
      }
      run.value=result.runId;hash.value=locator.guestAgentSha256;reset();
      $("resultsView").click();exeCaptureOpen.focus();
      return verifyExeCapture({workflowId:state.current.workflowId,workspace:result.workspace,locator});
    });
    $("viewExeInstalledOperatorResults").addEventListener("click",()=>{
      const result=completedMsiResult(state.current,"exeInstalledOperator");
      if(!result || busy || state.busy || state.stateReadError)return;
      const locator=result.exeInstalledOperator;
      for(const [i,path] of [result.workspace,locator.project].entries()){
        locations[i].selected=path;locations[i].input.value=clean(path);
      }
      run.value=result.runId;hash.value=locator.guestAgentSha256;reset();
      $("resultsView").click();exeCaptureOpen.focus();
      return verifyExeCapture({workflowId:state.current.workflowId,workspace:result.workspace,locator,locatorKey:"exeInstalledOperator"});
    });
    const verifyMsiInstalled=openReport(msiInstalledOpen,"load_installed_current_user_msi_operator","Verifying the retained MSI installed application test.",result=>{
      text("msiCaptureTitle","Current-user MSI installed application test");
      const requested=result.currentUserInstalledOperatorContract?.operator;
      if(result.reportKind==="unsuccessfulAttempt"){
        const diagnostic=result.diagnostic?.summary ? (result.diagnostic.receiptBound===true?"Receipt-bound diagnostic: ":"Unverified guest diagnostic: ")+result.diagnostic.summary : "No accepted guest diagnostic.";
        text("msiCaptureSummary","Installed application test observations are incomplete or unverified. Requested executable: "+(requested?.selected?.relativePath??"not recorded")+". Historical Sandbox cleanup: "+(result.recordedCleanupVerified===true?"verified":"unverified")+". "+diagnostic+" No portable export is produced.");
      }else if(result.reportKind==="completedInstalledOperator"){
        const scenario=result.scenario, obs=scenario?.currentUserInstalledOperator, app=obs?.operator, user=scenario?.installDiscovery?.currentUser;
        const installerToken=user?.installerToken, appToken=app?.process?.token, context=user?.context, cleanup=obs?.accountCleanup;
        const fact=v=>v===true?"verified":v===false?"not verified":"not observed";
        const receiptBound=result.evidenceStatus==="receiptBound"&&[result.receiptSha256,result.evidenceRootHash].every(v=>/^[a-f0-9]{64}$/.test(v));
        const ordinary=token=>token?.isElevated===false&&token?.isAppContainer===false&&token?.integrity?.rid===8192&&token?.userSid===context?.userSid;
        const session=obs?.processSessionId;
        const sameLogon=receiptBound&&context?.administratorsEnabled===false&&!!context?.userSid&&ordinary(installerToken)&&ordinary(appToken)&&!!obs?.agentUserSid&&obs.agentUserSid!==context.userSid&&Number.isSafeInteger(session)&&session>0&&obs?.tokenSessionId===session&&obs?.agentSessionId===session&&app?.process?.processSessionId===session&&app?.process?.tokenSessionId===session&&/^[a-f0-9]{16}$/.test(obs?.installerAuthenticationId??"")&&obs.installerAuthenticationId!=="0000000000000000"&&app?.authenticationId===obs.installerAuthenticationId;
        const candidate=app?.selected, expected=requested?.selected;
        const selected=!!candidate&&!!expected&&candidate.relativePath===expected.relativePath&&candidate.sha256===expected.sha256&&candidate.sizeBytes===expected.sizeBytes;
        const account=cleanup?.environmentDestroyed===true&&cleanup?.profileUnloaded===true&&cleanup?.accountDeleted===true&&Array.isArray(cleanup.errors)&&cleanup.errors.length===0;
        const registered=!!result.currentUserInstalledOperatorContract?.sourceProductCode&&scenario?.installDiscovery?.productCode===result.currentUserInstalledOperatorContract.sourceProductCode&&user?.before?.status==="notRegistered"&&user?.after?.status==="installed";
        const verified=receiptBound&&result.recordedCleanupVerified===true&&sameLogon&&registered&&scenario?.installExitCode===0&&obs?.rootAbsentBefore===true&&obs?.candidateScanComplete===true&&obs?.jobEmpty===true&&selected&&app?.windowObserved===true&&app?.exitCode===0&&app?.jobEmpty===true&&account;
        text("msiCaptureSummary",(verified?"Current-user MSI registration, ordinary installed application window, natural exit and cleanup observed.":"Installed application test observations are incomplete or unverified.")+" Requested executable: "+(expected?.relativePath??"not recorded")+". Task (not independently measured): "+(requested?.task??"not recorded")+". Installer exit: "+(scenario?.installExitCode??"not observed")+". Same-user unmanaged MSI registration: "+fact(registered)+". Installer root ordinary token: "+fact(ordinary(installerToken))+". Installer job empty: "+fact(obs?.jobEmpty)+". Installed executable remeasured: "+fact(selected)+". Application root ordinary token: "+fact(ordinary(appToken))+". Same measured ordinary account, session and logon: "+fact(sameLogon)+". Application window: "+fact(app?.windowObserved)+". Application natural exit: "+(app?.exitCode??"not observed")+". Application job empty: "+fact(app?.jobEmpty)+". Temporary ordinary account cleanup: "+fact(account)+". Historical Sandbox cleanup: "+fact(result.recordedCleanupVerified)+". No portable export is produced; MSI service and custom-action behavior beyond the owned client job and manual task completion remain unmeasured.");
      }else throw new Error("Unrecognized installed MSI application report.");
      show("msiCaptureResult",true);text(status,"Retained installed MSI application test read.");
    },"msiInstalledOperator");
    $("viewMsiInstalledOperatorResults").addEventListener("click",()=>{
      const result=completedMsiResult(state.current,"msiInstalledOperator");
      if(!result||busy||state.busy||state.stateReadError)return;
      const locator=result.msiInstalledOperator;
      for(const [i,path] of [result.workspace,locator.project].entries()){
        locations[i].selected=path;locations[i].input.value=clean(path);
      }
      run.value=result.runId;hash.value=locator.guestAgentSha256;reset();
      $("resultsView").click();msiInstalledOpen.focus();
      return verifyMsiInstalled({workflowId:state.current.workflowId,workspace:result.workspace,locator});
    });
    $("chooseExeInstalledNewAgent").addEventListener("click",()=>withControls($("chooseExeInstalledNewAgent"),async()=>{
      const selected=await call("choose_input",{kind:"assessment-agent"});
      if(selected && selected!==replacementAgent){replacementAgent=selected;$("exeInstalledNewAgent").value=clean(selected);$("exeInstalledNewAgentPin").value="";}
    }));
    $("clearExeInstalledNewAgent").addEventListener("click",()=>{if($("clearExeInstalledNewAgent").disabled)return;replacementAgent=null;$("exeInstalledNewAgent").value="";$("exeInstalledNewAgentPin").value="";controls();});
    $("exeInstalledNewAgentPin").addEventListener("input",controls);    for(const id of installedFields)$(id).addEventListener("input",()=>{if(id==="exeInstalledOperator")installedOperatorSession?.edited("operator");controls();});
    installedButton.addEventListener("click",()=>withControls(installedButton,async()=>{
      if(!installedEligible||!captureSource||!exeCaptureEntry.value)return;
      text("exeInstalledStatus","Preparing a fresh installed application test for review. Nothing has started.");
      await action(captureKind==="msiUser"?"prepare_installed_current_user_msi_operator":"prepare_installed_exe_operator",{inputs:{...captureSource,entryPoint:exeCaptureEntry.value,task:value("exeInstalledTask"),
        arguments:installedArguments(),windowWaitSeconds:Number(value("exeInstalledWait")),operatorSessionSeconds:Number(value("exeInstalledSeconds")),operator:value("exeInstalledOperator"),...(replacementAgent?{currentGuestAgent:replacementAgent,currentGuestAgentSha256:value("exeInstalledNewAgentPin").toLowerCase()}: {})}},"exeInstalledStatus");
    }));
    exeCaptureEntry.addEventListener("input",()=>{clearCaptureExport();controls();});
    discoveryChoice.addEventListener("change",controls);
    discoveryButton.addEventListener("click",()=>withControls(discoveryButton,async()=>{
      const selection=discoveryChoices.get(discoveryChoice.value);
      if(!discoverySource||!selection||!value("exeInstalledOperator"))return;
      text("exeLocationDiscoveryStatus","Rechecking the retained discovery and preparing a fresh capture for review. Nothing has started.");
      await action("prepare_discovered_exe_capture",{inputs:{...discoverySource,anchor:selection.anchor,rootRelativePath:selection.rootRelativePath,operator:value("exeInstalledOperator")}},"exeLocationDiscoveryStatus");
    }));
    $("chooseMsiCaptureParent").addEventListener("click",() => withControls($("chooseMsiCaptureParent"),async()=>{
      const selected=await call("choose_input",{kind:"package-output"});
      if (selected) { captureParent=selected; $("msiCaptureParent").value=clean(selected); clearCaptureExport(); }
    }));
    captureName.addEventListener("input",()=>{clearCaptureExport(); controls();});
    captureExport.addEventListener("click",()=>withControls(captureExport,async()=>{
      clearCaptureExport();
      const requested=revision;
      const inputs={...captureSource,destinationParent:captureParent,destinationLeaf:captureName.value.trim()};
      const selectedEntry=exeCaptureEntry.value, selectedArchitecture=captureCandidateArchitectures.get(selectedEntry);
      const exported=captureKind==="exe"?await call("export_exe_install_capture",{inputs:{...inputs,entryPoint:selectedEntry}}):await call("export_msi_capture",{inputs:captureKind==="msiUserX86"?{...inputs,entryPoint:selectedEntry,currentUserX86Capture:true}:captureKind==="msiMachineX86"?{...inputs,entryPoint:selectedEntry,machineX86Capture:true}:captureKind==="msiUser"?{...inputs,entryPoint:exeCaptureEntry.value}:inputs});
      if (requested !== revision) return;
      if (!exported?.sourcePath || !/^[a-f0-9]{64}$/.test(exported.manifestSha256) || !exported.entrypointRelativePath || (exported.entrypointArchitecture!=null&&!["x86","x64"].includes(exported.entrypointArchitecture)))
        throw new Error("The export did not return a usable source identity.");
      if(selectedArchitecture && (exported.entrypointRelativePath!==selectedEntry || exported.entrypointArchitecture!==selectedArchitecture))throw new Error("The export does not match the measured candidate.");
      captureExported=exported; text("msiCaptureExportStatus","Saved "+exported.sourcePath+". Manifest SHA-256: "+exported.manifestSha256+".");
      show("assessMsiCapture",true);
    }));
    captureAssess.addEventListener("click",()=>{if (!captureAssess.disabled) return window.AiwUseCapturedFolder?.(captureExported);});
    openReport(open, "load_reviewed_msi_session", "Verifying the retained MSI application test…", result => {
      if (!["interactiveSession","basicClose","unsuccessfulAttempt"].includes(result.outcome)) {
        throw new Error("The returned report has an unrecognized session outcome.");
      }
      const interactive = result.outcome === "interactiveSession";
      const edit = interactive ? result.documentEdit : null;
      const basic = result.outcome === "basicClose";
      text("reviewedMsiOutcome", interactive
        ? "Window observed. Natural exit code " + result.launchExitCode + "."
        : basic ? "Process observed. Normal close and exit code " + result.launchExitCode + ". Application functionality not measured."
        : result.outcomeRecorded === "cancelled" ? "Cancelled attempt" : "Failed attempt");
      text("reviewedMsiCleanup", result.cleanupVerified ? "Verified" : "Unverified");
      show("reviewedMsiDocumentFact", !!edit || (!basic && !result.requestedTask));
      show("reviewedMsiTaskFact", !!result.requestedTask);
      text("reviewedMsiTask", result.requestedTask || "");
      show("reviewedMsiLimitFact", Number.isSafeInteger(result.sessionLimitSeconds) && result.sessionLimitSeconds > 0);
      text("reviewedMsiLimit", result.sessionLimitSeconds ? String(result.sessionLimitSeconds) + " seconds" : "");
      const output = result.verifiedArtifact?.output;
      show("reviewedMsiArtifactFact", !!output);
      text("reviewedMsiArtifact", output ? output.leaf + " — " + output.sizeBytes + " bytes, SHA-256 " + output.sha256 + ". Retained in the run workspace: output\\operator-output.bin" : "");
      text("reviewedMsiEditStatus", edit ? "Saved bytes matched the approved edit" : "No accepted edit measurement");
      if (edit) {
        text("reviewedMsiInitialHash", edit.initialSha256);
        text("reviewedMsiSavedHash", edit.savedSha256);
        show("reviewedMsiEdit", true);
      }
      if (!interactive && !basic && result.diagnostic) {
        const label = result.diagnostic.receiptBound ? "Receipt-bound guest diagnostic" : "Unverified guest diagnostic";
        text("reviewedMsiDiagnostic", label + "\n" + result.diagnostic.summary);
        show("reviewedMsiDiagnostic", true);
      }
      show("reviewedMsiResult", true);
      text(status, "Retained session verified.");
    });
    if (!invoke) text(status, "Open the desktop application to verify retained MSI reports.");
    controls();
    msiOperatorSession=assessmentSession.registerOperator(testOperator,controls,()=>!busy);
    installedOperatorSession=assessmentSession.registerOperator($("exeInstalledOperator"),controls,()=>!busy);
    controls();
    const automaticCommands = {
      installDiscovery:"load_msi_install_discovery",
      reviewedMsiSession:"load_reviewed_msi_session",
      msiCapture:"load_msi_capture",
      currentUserMsiInstalledOperator:"load_installed_current_user_msi_operator",
      exeInstaller:"load_exe_install_capture",
    };
    controls.isBusy = () => busy;
    controls.openGeneric = (result, selection) => {
      if (busy || !result || result.runId !== selection.runId ||
          result.report?.runId !== selection.runId ||
          typeof result.workspace !== "string" || !result.workspace ||
          typeof result.project !== "string" || !result.project ||
          !/^[a-f0-9]{64}$/.test(result.guestAgentSha256) ||
          !Object.prototype.hasOwnProperty.call(automaticCommands, result.kind)) {
        throw new Error("The verified installer report did not match the selected run.");
      }
      const renderer = installerRenderers.get(automaticCommands[result.kind]);
      if (!renderer) throw new Error("The verified installer report kind is unavailable.");
      for (const [i,path] of [result.workspace,result.project].entries()) {
        locations[i].selected=path; locations[i].input.value=clean(path);
      }
      run.value=result.runId; hash.value=result.guestAgentSha256;
      reset();
      try { renderer(result.report); }
      catch (error) { reset(); throw error; }
      autoInstallerSelection=selection;
      show("resultCard",false);
      $("reviewedMsiStatus").scrollIntoView?.({block:"start"});
      $("reviewedMsiStatus").focus?.({preventScroll:true});
      controls();
    };
    controls.clearGeneric = (clearAll = false) => {
      if (!autoInstallerSelection && (!clearAll || !locations.some(location => location.selected))) return;
      autoInstallerSelection=null;
      reset();
    };
    return controls;
  }

  async function choose(target, inputId) {
    try {
      const selected = await call("choose_input", { kind: target });
      state.localError = null;
      renderError(state.current && state.current.error);
      if (selected != null) text(inputId, selected), $(inputId).value = clean(selected);
      if (selected != null && inputId === "retainedWorkspace") {
        pickedRetainedWorkspace = selected;
        clearRetainedSelection();
      }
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
    renderLocalError(error, newlyVisible);
  }

  function renderLocalError(error, focus) {
    text("errorSummary", "The desktop action could not be completed");
    text("errorRemediation", errorText(error));
    text("errorDetail", "");
    text("errorLocation", "Check the current workflow state and retained evidence before retrying.");
    show("errorCard", true);
    if (focus) { $("errorCard").scrollIntoView({ block: "nearest" }); $("errorCard").focus?.({ preventScroll: true }); }
  }

  function setBusy(busy) {
    ["prepare", "approve", "start", "cancel", "chooseInstaller", "chooseDocument", "chooseEvidence", "chooseDestination", "chooseWorkspace", "operatorIdentity", "pairedGuestWindows", "export", "loadRetained", "recoverPaired"].forEach((id) => { if ($(id)) $(id).disabled = busy; });
    document.querySelectorAll("input[name=workflowKind]").forEach((radio) => { radio.disabled = busy; });
  }

  function applyControls(snapshot, busy) {
    assessmentSession.update();
    updateNewMsiControls();
    updateAssessmentControls();
    updateAssessmentComparisonControls();
    updateRetainedMsiControls();
    const phase = snapshot ? snapshot.phase : "idle";
    const editable = ["idle", "cancelled", "failed", "completed"].includes(phase);
    const pending = ["preparing", "review", "approved"].includes(phase);
    const locked = busy || !!snapshot?.pairedRecoveryRequired || ["preparing", "running", "exporting", "analyzing", "packaging"].includes(phase);
    ["chooseInstaller", "chooseDocument", "chooseEvidence", "operatorIdentity", "pairedGuestWindows", "prepare"].forEach((id) => { $(id).disabled = locked || !editable; });
    $("chooseWorkspace").disabled = !!busy;
    $("loadRetained").disabled = !!busy;
    const historicalMsix = value("retainedKind") === "msix";
    show("retainedMsixRecovery", historicalMsix);
    $("recoverMsix").disabled = locked || !editable || !historicalMsix;
    document.querySelectorAll("input[name=workflowKind]").forEach((radio) => { radio.disabled = locked || !editable; });
    $("approve").disabled = busy || phase !== "review";
    $("start").disabled = busy || phase !== "approved";
    const liveCancel = phase === "running" && !!(snapshot?.pairedCancelAvailable || snapshot?.assessmentCancelAvailable);
    const cancellationRequested = !!(snapshot?.pairedCancelRequested || (phase === "running" && snapshot?.assessmentCancelRequested));
    $("cancel").disabled = busy || cancellationRequested || (!pending && !liveCancel);
    show("cancel", pending || liveCancel || cancellationRequested);
    text("cancel", cancellationRequested ? "Cancellation requested · waiting for cleanup" : liveCancel ? "Cancel owned run" : "Cancel pending workflow");
    $("recoverPaired").disabled = !!busy || phase === "running" || !snapshot?.pairedRecoveryRequired;
    show("recoverPaired", !!snapshot?.pairedRecoveryRequired && phase !== "running");
    show("pairedRecoveryHint", !!snapshot?.pairedRecoveryRequired && phase !== "running");
    $("export").disabled = busy || phase !== "completed" || !(snapshot && snapshot.result && snapshot.result.canExportDocument);
    $("exportAssessmentReport").disabled = !invoke || busy || exportingAssessmentReport ||
      !snapshot?.workflowId || snapshot.result?.canExportAssessmentReport !== true || !editable;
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
    const summary = assessmentReviewSummary(review) ?? window.AiwDisplay.reviewSummary(review.recipeJson);
    show("reviewSummary", !!summary);
    show("reviewSummaryUnavailable", !summary);
    text("reviewExecution", summary ? summary.execution : "");
    if (summary?.assertions) renderExpectedOutputs("reviewOutputs", summary.assertions);
    else show("reviewOutputsSection", false);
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

  function reviewedArtifactInstructions(contract, root) {
    if (contract == null) return [];
    const validFile = f => f && typeof f.leaf === "string" && Number.isSafeInteger(f.sizeBytes) && f.sizeBytes >= 0 && /^[a-f0-9]{64}$/.test(f.sha256);
    const file = contract.output, input = contract.input;
    if (typeof root !== "string" || !root || !validFile(file) || (input != null && !validFile(input))) return null;
    const guest = root.endsWith("\\") ? root : root + "\\";
    return [
      ...(input ? ["Open the selected input in the app from " + guest + input.leaf + " (" + input.sizeBytes + " bytes, SHA-256 " + input.sha256 + ")."] : []),
      "Save the expected output in the fresh Sandbox folder: " + guest + file.leaf,
      "Expected " + file.sizeBytes + " bytes; SHA-256 " + file.sha256 + ". The reference is measured on the host, not separately transferred; only a matching output is retained in evidence."
    ];
  }

  function assessmentReviewSummary(review) {
    let recipe, approval;
    try { recipe = JSON.parse(review.recipeJson); approval = JSON.parse(review.approvalJson); } catch (_) { return null; }
    if (!Array.isArray(approval?.trustDeltas) || !approval.trustDeltas.every(delta => typeof delta === "string")) return null;
    if (recipe?.schemaVersion === "aiw.dev/portable-operator-session-review/v0alpha1") {
      const session=recipe.session;
      if (!approval.trustDeltas.length || typeof session?.path!=="string" || !session.path ||
        !Number.isSafeInteger(session.windowWaitSeconds) || !Number.isSafeInteger(session.operatorSessionSeconds) ||
        typeof recipe.operatorTask!=="string") return null;
      if (session.mode !== undefined && !["ordinary","classicAppContainer"].includes(session.mode)) return null;
      const architecture=session.architecture??"x64";
      if(!["x64","x86"].includes(architecture))return null;
      const architectureInstructions=architecture==="x86"?["Reviewed executable architecture: x86. Verify actual x86-on-x64 WOW64 root evidence in the guest. Interactive assessment only; no x86 unattended/basic assessment. EXE installer capture has separate reviewed mixed-architecture machine and current-user scopes. Retained results may prepare an x86 MSIX packaging source, not executable replay. Signature and runtime observations require separate signed-package testing."]:["Reviewed executable architecture: x64."];
      const state = session.stateScope;
      const stateInstructions = [];
      if (state != null) {
        if (!state.filesystem && !state.registrySoftwareSubtree) return null;
        if (state.filesystem) {
          const labels={localAppData:"Local AppData",roamingAppData:"Roaming AppData"};
          if (!labels[state.filesystem.root] || typeof state.filesystem.relativePath!=="string" || !state.filesystem.relativePath) return null;
          stateInstructions.push("Observe metadata before and after under the measured fresh user's "+labels[state.filesystem.root]+"\\"+state.filesystem.relativePath+".");
        }
        if (state.registrySoftwareSubtree) {
          if (typeof state.registrySoftwareSubtree!=="string") return null;
          stateInstructions.push("Observe registry metadata before and after under the measured fresh user's HKCU\\Software\\"+state.registrySoftwareSubtree+" (both user registry views).");
        }
        stateInstructions.push("Only the selected scopes are sampled. No file contents or raw registry values, redirected or outside paths, complete dependency inventory, or isolation verdict. Incomplete snapshots remain unknown.");
      }
      const artifactInstructions = reviewedArtifactInstructions(session.operatorArtifact, recipe.artifactGuestRoot);
      if (artifactInstructions == null) return null;
      return { execution:[ session.mode === "classicAppContainer" ? "Open the measured application in a fresh offline Windows Sandbox as a standard user in a Classic AppContainer (Low integrity, no capabilities). No ordinary-user fallback." : "Open the measured application in a fresh offline Windows Sandbox as an ordinary user (not elevated).",
        `Executable: ${session.path}. Wait up to ${session.windowWaitSeconds} seconds for its window; use it and close normally within ${session.operatorSessionSeconds} seconds.`,
        `Operator task (requested): ${recipe.operatorTask}`, ...architectureInstructions, ...artifactInstructions, ...stateInstructions,
        session.operatorArtifact ? "Selected application source files and the optional input remain available in the Sandbox. AIW measures the saved file, not the remaining task details." : "Operator task is not independently measured."].join("\n"),
        changes:approval.trustDeltas.join("\n\n"),
        lifetime:"The Sandbox is temporary. Source and recorded evidence stay local; no automatic host export or isolation verdict." };
    }
    if (recipe?.schemaVersion === "aiw.dev/msi-install-review/v0alpha1") {
      const { installScope, installTimeoutSeconds } = recipe;
      if (approval.trustDeltas.length === 0 ||
          !["currentUser", "machine"].includes(installScope) ||
          !Number.isSafeInteger(installTimeoutSeconds) || installTimeoutSeconds <= 0) return null;
      const currentUser = installScope === "currentUser";
      return {
        execution: [
          "Install the MSI in a disposable Windows Sandbox with networking blocked. AIW will not launch the installed app.",
          `Install as ${currentUser ? "an ordinary user" : "an administrator inside the Sandbox"}; the installer has up to ${installTimeoutSeconds} seconds.`,
          currentUser
            ? "Check installation registration for that user only and confirm no machine registration. Do not check file placement or look for launch candidates."
            : "Check machine installation registration and look for eligible executable components. This does not test whether the app works.",
        ].join("\n"),
        changes: approval.trustDeltas.join("\n\n"),
        lifetime: "The Sandbox and its installation are temporary. Staged inputs and collected evidence stay on this computer. This step does not export a package.",
      };
    }
    if(recipe?.schemaVersion==="aiw.dev/msi-current-user-installed-operator-review/v0alpha1"){
      const contract=recipe.contract, operator=contract?.operator, selected=operator?.selected;
      if(!selected?.relativePath||!selected?.sha256||!operator?.sourceReceiptSha256||!operator?.sourceEvidenceRootHash)return null;
      return {execution:[
        "Install the exact reviewed current-user MSI with the owned ordinary client in a fresh offline disposable Sandbox. No AIW elevation fallback. MSI SHA-256: "+contract.sourceInstallerSha256+"; ProductCode: "+contract.sourceProductCode+"; install timeout: "+recipe.installTimeoutSeconds+" seconds.",
        "Prior capture run: "+operator.sourceRunId+". Receipt SHA-256: "+operator.sourceReceiptSha256+"; evidence SHA-256: "+operator.sourceEvidenceRootHash+". Prior guest-agent SHA-256: "+operator.sourceGuestAgentSha256+"; guest agent for this fresh test: "+recipe.guestAgentSha256+".",
        "Require initially absent LocalAppData\\Programs\\"+contract.rootRelativePath+", same-user unmanaged MSI registration, and the exact measured x64 executable "+selected.relativePath+" (SHA-256 "+selected.sha256+").",
        "Open the exact installed executable under that same measured ordinary user and logon. No portable export or elevation fallback. Exact arguments: "+JSON.stringify(operator.arguments)+". Window wait: "+operator.windowWaitSeconds+" seconds; use for up to "+operator.operatorSessionSeconds+" seconds and close normally.",
        "Requested task (not independently measured): "+operator.task+". Installer/client and application observations are distinct; shared temporary ordinary-user and Sandbox cleanup are required. MSI service and custom-action behavior outside the owned client job remain unmeasured."
      ].join("\n"),changes:approval.trustDeltas.join("\n\n"),lifetime:"The Sandbox is temporary. This is a current-user installed-context test, not portable export, packaging, functionality verification or an isolation verdict."};
    }
    if(recipe?.schemaVersion==="aiw.dev/exe-installed-operator-review/v0alpha1"){
      const capture=recipe.capture, operator=capture?.operator, selected=operator?.selected;
      const scope=capture?.scope??"machineProgramFiles", currentUser=scope==="currentUserLocalAppDataPrograms", mixedMachine=scope==="machineProgramFilesX86";
      if(!approval.trustDeltas.length||!capture||!operator||!selected?.relativePath||!operator.task||
        !["machineProgramFiles","currentUserLocalAppDataPrograms","machineProgramFilesX86"].includes(scope)||(mixedMachine&&(capture.schemaVersion!=="aiw.dev/compiled-exe-install-capture/v0alpha7"||!["x86","x64"].includes(capture.installerArchitecture)||!["x86","x64"].includes(selected.architecture)))||!Array.isArray(capture.arguments)||!Array.isArray(operator.arguments)||
        !capture.arguments.every(a=>typeof a==="string")||!operator.arguments.every(a=>typeof a==="string")||
        ![capture.installerSha256,selected.sha256,operator.sourceReceiptSha256,operator.sourceEvidenceRootHash,operator.sourceGuestAgentSha256,recipe.guestAgentSha256].every(v=>/^[a-f0-9]{64}$/.test(v))||
        ![capture.timeoutSeconds,operator.windowWaitSeconds,operator.operatorSessionSeconds].every(Number.isSafeInteger))return null;
      return {execution:[
        currentUser?"Reinstall the exact measured current-user EXE as a fresh ordinary user in a fresh offline disposable Sandbox, without elevation fallback. Use the installer if interactive and close it normally.":"Reinstall the exact measured machine EXE as administrator in a fresh offline disposable Sandbox. Use the installer if interactive and close it normally.",
        "Installer SHA-256: "+capture.installerSha256+"; exact installer arguments: "+JSON.stringify(capture.arguments)+"; limit: "+capture.timeoutSeconds+" seconds.",
        "Prior capture guest-agent SHA-256: "+operator.sourceGuestAgentSha256+". Guest agent for this fresh test SHA-256: "+recipe.guestAgentSha256+". "+(operator.sourceGuestAgentSha256===recipe.guestAgentSha256?"Reuse the prior enrolled agent.":"Use the explicitly selected current enrolled agent for this test only; this is not a same-agent parity claim."),
        "Require the retained measured executable reappears in initially absent "+(currentUser?"LocalAppData\\Programs\\":mixedMachine?"Program Files (x86)\\":"Program Files\\")+capture.rootRelativePath+" as "+selected.relativePath+" (SHA-256 "+selected.sha256+").",
        ...(mixedMachine?["Measured installer architecture: "+capture.installerArchitecture+". Selected installed executable architecture: "+selected.architecture+". Remeasure both from exact held bytes; require actual I386-on-AMD64 WOW64 at the installer root if x86 and at the application process and window if the selected executable is x86."]:[]),
        (currentUser?"Open that exact installed executable in place as the same measured ordinary user and logon. Verify both actual roots agree in user, session and authentication identity. No elevation, portable-copy launch, export or fallback.":"Open that exact installed executable in place as a fresh ordinary user, not elevated. No portable-copy launch, export or fallback.")+" Application arguments: "+JSON.stringify(operator.arguments)+".",
        "Window wait: "+operator.windowWaitSeconds+" seconds. Use the application for up to "+operator.operatorSessionSeconds+" seconds and close normally. Requested task (not independently measured): "+operator.task+".",
        "Installer and application observations are distinct. Owned-job completion and temporary ordinary-user account/profile/environment cleanup are required; activity outside the observed jobs remains unmeasured.",
        recipe.downloadMetadataArchived===true?"Original allowlisted download metadata remains archived on this computer, not mapped into the guest.":"Only the separately staged exact ordinary installer bytes are mapped into the guest."
      ].join("\n"),changes:approval.trustDeltas.join("\n\n"),lifetime:"The Sandbox is temporary. This is an installed-context ordinary application test, not installer conversion, portable packaging, functionality verification or an isolation verdict."};
    }
    if(recipe?.schemaVersion==="aiw.dev/exe-installer-location-discovery-review/v0alpha1"){
      const {capture,maxDepth,maxDirectories,maxMetadataEntries,phaseSeconds,maxLocations,maxCandidates}=recipe;
      if(![maxDepth,maxDirectories,maxMetadataEntries,phaseSeconds,maxLocations,maxCandidates].every(v=>Number.isSafeInteger(v)&&v>0)||!approval.trustDeltas.length||capture?.scope!=="machineProgramFilesDiscovery"||capture.rootRelativePath!==""||!["x86","x64"].includes(capture.installerArchitecture)||!Array.isArray(capture.arguments)||!capture.arguments.every(a=>typeof a==="string")||![/^[a-f0-9]{64}$/.test(capture.installerSha256),/^[a-f0-9]{64}$/.test(recipe.guestAgentSha256)].every(Boolean)||!Number.isSafeInteger(capture.timeoutSeconds))return null;
      return {execution:["Run the exact measured "+capture.installerArchitecture+" machine EXE installer once as administrator in a fresh offline disposable Sandbox. Use its installer UI if needed.",
        "Installer SHA-256: "+capture.installerSha256+". Exact arguments: "+JSON.stringify(capture.arguments)+". Installer timeout: "+capture.timeoutSeconds+" seconds.",
        "Compare bounded before/after inventories in Program Files and Program Files (x86): maximum "+maxDepth+" levels, "+maxDirectories+" directory listings and "+maxMetadataEntries+" directory entries (paired long/short names) per anchor and snapshot, "+maxLocations+" newly observed locations and "+maxCandidates+" measured candidate entries. Separate "+phaseSeconds+"-second per-anchor metadata and new-subtree PE observation budgets are checked between operations. Show incomplete scan diagnostics; require natural installer exit, signaled held root and empty owned job.",
        "No selected root, file archive, portable export or installed application launch. Select a complete measured location after cleanup for a separate review and new capture."].join("\n"),changes:approval.trustDeltas.join("\n\n"),lifetime:"The Sandbox is temporary. Other locations, application compatibility, installer activity beyond the owned job, service/registry changes and dependencies remain unmeasured."};
    }
    if(recipe?.schemaVersion==="aiw.dev/exe-install-capture-review/v0alpha1"){
      const {capture,maxEntries,maxBytes,sourceDiscovery}=recipe;
      if(!approval.trustDeltas.length || !capture || !Array.isArray(capture.arguments) || !capture.arguments.every(a=>typeof a==="string") ||
        !capture.rootRelativePath || !/^[a-f0-9]{64}$/.test(capture.installerSha256) || !Number.isSafeInteger(capture.timeoutSeconds) ||
        !Number.isSafeInteger(capture.installerSizeBytes)||!Number.isSafeInteger(maxBytes)||!Number.isSafeInteger(maxEntries))return null;
      const scope=capture.scope??"machineProgramFiles";
      if(!["machineProgramFiles","machineProgramFilesX86","currentUserLocalAppDataPrograms","currentUserLocalAppDataProgramsMixedPe"].includes(scope))return null;
      const currentUser=["currentUserLocalAppDataPrograms","currentUserLocalAppDataProgramsMixedPe"].includes(scope), x86Root=scope==="machineProgramFilesX86", mixedPe=x86Root||scope==="currentUserLocalAppDataProgramsMixedPe";
      if(mixedPe&&!["x86","x64"].includes(capture.installerArchitecture))return null;
      if(sourceDiscovery && (!sourceDiscovery.runId||![/^[a-f0-9]{64}$/.test(sourceDiscovery.receiptSha256),/^[a-f0-9]{64}$/.test(sourceDiscovery.evidenceRootHash),/^[a-f0-9]{64}$/.test(recipe.guestAgentSha256)].every(Boolean)||currentUser||sourceDiscovery.anchor!==(x86Root?"programFilesX86":"programFiles")||sourceDiscovery.rootRelativePath!==capture.rootRelativePath))return null;
      return {execution:[currentUser?"Run the exact measured EXE installer as a fresh ordinary user (no elevation) in an offline disposable Sandbox. Use its installer UI if needed.":"Run the exact measured EXE installer as administrator in a fresh offline disposable Sandbox. Use its installer UI if needed.",
        "Installer SHA-256: "+capture.installerSha256+" ("+capture.installerSizeBytes+" bytes). Exact arguments: "+JSON.stringify(capture.arguments)+".",
        ...(sourceDiscovery?["Fresh capture derived from verified prior discovery "+sourceDiscovery.runId+"; receipt SHA-256 "+sourceDiscovery.receiptSha256+". The same retained installer, exact arguments, timeout and enrolled agent are reused; this is a new Review and Start."]:[]),
        ...(mixedPe?["Measured installer architecture: "+capture.installerArchitecture+". "+(capture.installerArchitecture==="x86"?"Require actual I386-on-AMD64 WOW64 from the held installer root.":"Candidates are independently measured; installer architecture does not select their architecture.")]:[]),
        "Timeout: "+capture.timeoutSeconds+" seconds. Capture only new "+(currentUser?"LocalAppData\\Programs\\":x86Root?"Program Files (x86)\\":"Program Files\\")+capture.rootRelativePath+" after natural exit code 0 and owned job empty.",
        ...(currentUser?["The selected root must be below the measured fresh user’s LocalAppData; no elevation fallback. Temporary user environment destruction, profile unload and account deletion must be verified."]:[]),
        "Maximum "+maxEntries+" entries and "+maxBytes+" bytes; measure eligible "+(mixedPe?"x86 and x64":"x64")+" executable candidates. AIW does not separately launch installed applications; installer child behavior beyond owned-job completion is unmeasured.",
        recipe.downloadMetadataArchived===true?"Allowlisted original download metadata is archived on this computer, not mapped into the guest.":"Only a separately staged ordinary EXE file is mapped into the guest."].join("\n"),
        changes:approval.trustDeltas.join("\n\n"),lifetime:"The Sandbox is temporary; verified capture remains local. Registry, services, drivers, external dependencies and application compatibility are not established. This is not installer conversion."};
    }
    if(["aiw.dev/msi-machine-x86-capture-review/v0alpha1","aiw.dev/msi-current-user-x86-capture-review/v0alpha1"].includes(recipe?.schemaVersion)){
      const userX86=recipe.schemaVersion==="aiw.dev/msi-current-user-x86-capture-review/v0alpha1";
      const {capture,installerSha256,guestAgentSha256,maxEntries,maxBytes,installTimeoutSeconds}=recipe;
      if(!approval.trustDeltas.length||capture?.installerArchitecture!=="x86"||!validIntelMsiTemplate(capture.packageTemplate)||!capture.rootRelativePath||![/^[a-f0-9]{64}$/i.test(installerSha256),/^[a-f0-9]{64}$/i.test(guestAgentSha256)].every(Boolean)||![maxEntries,maxBytes,installTimeoutSeconds].every(Number.isSafeInteger))return null;
      return {execution:["MSI package declares x86 (Intel): "+capture.packageTemplate+" (read-only package metadata, not the actual Windows Installer client or captured executable architecture). Installer SHA-256: "+installerSha256+".",(userX86?"Run the fixed native x64 Windows Installer client as a fresh ordinary user, without AIW elevation or machine fallback, in a disposable offline Sandbox; timeout ":"Run the fixed elevated x64 Windows Installer machine client quietly in a new disposable offline Sandbox; timeout ")+installTimeoutSeconds+" seconds. Require matching package declaration from the staged bytes, "+(userX86?"fresh same-user unmanaged ProductCode registration, no machine registration, and verified environment/profile/account cleanup":"fresh machine ProductCode registration")+", normal exit and empty owned client job.","Capture only the initially absent "+(userX86?"LocalAppData\\Programs\\":"Program Files (x86)\\")+capture.rootRelativePath+"; maximum "+maxEntries+" entries and "+maxBytes+" bytes. Independently measure eligible x86 and x64 executable candidates; AIW does not separately launch a captured app.","Capture only. The installer service/custom actions outside its owned client job, registry, drivers, other files and dependencies remain unmeasured."].join("\n"),changes:approval.trustDeltas.join("\n\n"),lifetime:"The Sandbox is temporary. Reopen the verified captured archive and select an executable for separate portable assessment. No installed-app test, conversion, or isolation verdict."};
    }
    if (recipe?.schemaVersion === "aiw.dev/msi-current-user-capture-review/v0alpha1") {
      const {installerSha256,captureRoot,installTimeoutSeconds,maxEntries,maxBytes}=recipe;
      if (!approval.trustDeltas.length || !/^[a-f0-9]{64}$/.test(installerSha256) || !captureRoot ||
          !Number.isSafeInteger(installTimeoutSeconds) || !Number.isSafeInteger(maxEntries) || !Number.isSafeInteger(maxBytes)) return null;
      return {
        execution:["Start the measured MSI client once as a fresh ordinary user in an offline disposable Sandbox, without an AIW elevation or machine fallback.",
          "Installer SHA-256: "+installerSha256+"; installer limit: "+installTimeoutSeconds+" seconds.",
          "Require same-user unmanaged MSI registration, and capture only initially absent LocalAppData\\Programs\\"+captureRoot+".",
          "Maximum "+maxEntries+" entries and "+maxBytes+" bytes. AIW does not independently launch an installed application; choose a measured x64 executable after capture. Account/profile/environment cleanup is required. Installer service and custom-action behavior beyond the owned client job remains unmeasured."].join("\n"),
        changes:approval.trustDeltas.join("\n\n"),
        lifetime:"The Sandbox is temporary and verified capture remains in local evidence. Registry, services, drivers and external dependencies are not captured. This does not convert the installer or establish isolation or compatibility.",
      };
    }
    if (recipe?.schemaVersion === "aiw.dev/msi-capture-review/v0alpha1") {
      const {entryPoint,captureRoot,installTimeoutSeconds,maxEntries,maxBytes,sourceSelection}=recipe;
      if (!approval.trustDeltas.length || !entryPoint || !captureRoot || !sourceSelection?.installerSha256 ||
          !Number.isSafeInteger(installTimeoutSeconds) || !Number.isSafeInteger(maxEntries) || !Number.isSafeInteger(maxBytes)) return null;
      return {
        execution: ["Reinstall the same measured MSI as administrator inside a fresh disposable Sandbox, with networking blocked.",
          "Installer SHA-256: "+sourceSelection.installerSha256+"; installer limit: "+installTimeoutSeconds+" seconds.",
          "Capture only Program Files\\"+captureRoot+"; selected executable: "+entryPoint+".",
          "Maximum "+maxEntries+" entries and "+maxBytes+" bytes. No application is launched."].join("\n"),
        changes:approval.trustDeltas.join("\n\n"),
        lifetime:"The Sandbox is temporary and the verified capture remains in local evidence. Registry, services, drivers and external dependencies are not captured. This does not convert the installer or establish isolation or compatibility.",
      };
    }
    if (recipe?.schemaVersion === "aiw.dev/msi-launch-review/v0alpha1") {
      const {entryPoint, launchMode, installTimeoutSeconds, processWaitTimeoutSeconds, interactiveSessionSeconds, operatorTask, operatorArtifact} = recipe;
      if (!approval.trustDeltas.length || typeof entryPoint !== "string" || !entryPoint ||
          !["openAndClose","useItMyself"].includes(launchMode) ||
          !Number.isSafeInteger(installTimeoutSeconds) || installTimeoutSeconds <= 0 ||
          !Number.isSafeInteger(processWaitTimeoutSeconds) || processWaitTimeoutSeconds <= 0) return null;
      const interactive = launchMode === "useItMyself";
      if (interactive ? (!Number.isSafeInteger(interactiveSessionSeconds) ||
          interactiveSessionSeconds < 30 || interactiveSessionSeconds > 600 ||
          typeof operatorTask !== "string" || !operatorTask.trim()) :
          (interactiveSessionSeconds != null || operatorTask != null || operatorArtifact != null)) return null;
      const artifactInstructions = reviewedArtifactInstructions(operatorArtifact, "C:\\Users\\AiwStandardUser\\AppData\\Local\\AIW\\Scenario");
      if (artifactInstructions == null) return null;
      return {
        execution: [
          "Install the same reviewed MSI in a fresh disposable Windows Sandbox with networking blocked. The earlier Sandbox is not reused.",
          "Install as an administrator inside the Sandbox; the installer has up to " + installTimeoutSeconds + " seconds.",
          "Launch the measured executable as an ordinary user, with no arguments: " + entryPoint,
          "Wait up to " + processWaitTimeoutSeconds + " seconds for the application process.",
          interactive
            ? "Use the application yourself and close it within " + interactiveSessionSeconds + " seconds. Requested task (not independently measured): " + operatorTask
            : "Request a normal close and check natural exit code 0. Application functionality is not measured.",
          ...artifactInstructions,
        ].join("\n"),
        changes: approval.trustDeltas.join("\n\n"),
        lifetime: "The Sandbox and installation are temporary. Retained evidence stays on this computer. This does not export a package or establish effective isolation.",
      };
    }
    const plan = recipe?.assessment;
    if (recipe?.schemaVersion !== "aiw.dev/application-assessment-review/v0alpha2" ||
        typeof recipe.application !== "string" || typeof recipe.scope !== "string" ||
        !Array.isArray(plan?.steps) || !plan.steps.every(step => step && typeof step.type === "string")) return null;
    return {
      execution: [`${recipe.application} in a disposable Windows Sandbox`, assessmentConditions(plan),
        ...plan.steps.map((step, index) => `${index + 1}. ${assessmentStep(step)}`)].join("\n"),
      assertions: plan.settings?.assertions,
      changes: approval.trustDeltas.join("\n\n"),
      lifetime: `The Sandbox session is temporary. Evidence stays under the displayed evidence root.\n\n${recipe.scope}`,
    };
  }

  function pretty(input) {
    if (input == null) return "(not provided)";
    if (typeof input === "string") { try { return clean(JSON.stringify(JSON.parse(input), null, 2)); } catch (_) { return clean(input); } }
    try { return clean(JSON.stringify(input, null, 2)); } catch (_) { return "(unavailable)"; }
  }

  function clearRetainedSelection() {
    updateRetainedMsiControls.clearGeneric?.();
    state.retainedSelection = null;
    renderRetainedAssessment(state.current?.result, state.current?.workflowId);
    updateAssessmentComparisonControls();
  }

  // Both individual and comparison views use the same bounded text-only
  // projection. This section cannot grant approval, start or re-run anything.
  function renderJobSamplePanel(id, sample, heading = null) {
    const container = $(id);
    if (!sample) { container.replaceChildren(); return; }
    const make = (tag, content = "") => {
      const node = document.createElement(tag);
      node.textContent = clean(content);
      return node;
    };
    const children = [];
    if (heading) children.push(make("h5", heading));
    children.push(make("p", sample.summary));
    if (sample.gaps.length) {
      const gaps = make("ul");
      gaps.replaceChildren(...sample.gaps.map(value => make("li", value)));
      children.push(gaps);
    }
    if (sample.members.length) {
      const list = make("ul");
      list.replaceChildren(...sample.members.map(member => {
        const row = make("li");
        row.replaceChildren(make("strong", member.identity), make("br"), make("span", member.detail));
        return row;
      }));
      const details = make("details");
      details.className = "advanced";
      details.replaceChildren(make("summary", "Observed process lifetimes (" + sample.members.length + ")"), list);
      children.push(details);
    }
    container.replaceChildren(...children);
  }

  function renderStateObservationPanel(id, blocks, heading=null) {
    const container=$(id);
    if(!blocks){container.replaceChildren();return;}
    const make=(tag,content="")=>{const node=document.createElement(tag);node.textContent=clean(content);return node;};
    const children=heading?[make("h5",heading)]:[];
    for(const block of blocks){
      children.push(make("h5",block.title),make("p",block.summary));
      if(block.details.length){
        const list=make("ul");
        list.replaceChildren(...block.details.map(item=>make("li",({added:"Added",removed:"Removed",modified:"Changed"}[item.kind]??"Observed")+": "+item.name)));
        const details=make("details");details.className="advanced";
        details.replaceChildren(make("summary","Observed metadata changes ("+block.details.length+")"),list);
        children.push(details);
      }
    }
    container.replaceChildren(...children);
  }
  function renderRetainedAssessment(result, workflowId) {
    const selection = state.retainedSelection;
    const matches = result && workflowId && (result.liveGenericAssessment === true ||
      (selection?.acknowledged && workflowId !== selection.previousWorkflowId &&
        result.workspace === selection.workspace && result.runId === selection.runId));
    const report = matches ? result.reportMarkdown : null;
    const runId = matches ? result.runId : null;
    if (report === renderedAssessment.report && runId === renderedAssessment.runId) return;
    const overview = report ? window.AiwDisplay.retainedAssessmentSummary(report, runId) : null;
    const sample = report ? window.AiwDisplay.retainedOperatorJobSummary(report, runId) : null;
    show("portableOperatorJobSamples", !!sample);
    renderJobSamplePanel("portableOperatorJobSampleContent", sample);
    const observedState=report?window.AiwDisplay.retainedOperatorStateSummary(report,runId):null;
    show("portableOperatorState",!!observedState);renderStateObservationPanel("portableOperatorStateContent",observedState);
    renderedAssessment = { report, runId, visible: !!overview };
    show("retainedAssessmentOverview", !!overview);
    text("retainedAssessmentEvidence", overview?.evidence);
    text("retainedAssessmentCleanup", overview?.cleanup);
    text("retainedAssessmentGuestCleanup", overview?.guestCleanup);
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
    if (autoInstallerSelection && autoInstallerSelection.previousWorkflowId !== workflowId) {
      updateRetainedMsiControls.clearGeneric?.();
    }
    show("resultCard", !!result && !autoInstallerSelection);
    show("viewInstallResults", !!completedMsiResult(state.current));
    show("viewCaptureResults", !!completedMsiResult(state.current,"msiCapture"));
    show("viewMsiInstalledOperatorResults", !!completedMsiResult(state.current,"msiInstalledOperator"));
    show("viewExeCaptureResults", !!completedMsiResult(state.current,"exeInstallCapture"));
    show("viewExeInstalledOperatorResults", !!completedMsiResult(state.current,"exeInstalledOperator"));
    show("assessmentReportExport", result?.canExportAssessmentReport === true);
    renderRetainedAssessment(result, workflowId);
    if (!result) return;
    const verified = result.outcome === "verified";
    text("resultEyebrow", verified ? "Verified workflow result" : "Retained workflow state");
    const notRun = result.liveGenericAssessment ? "No execution recorded" : "Worker was not started";
    let operatorReport = false;
    try { operatorReport = ["aiw.dev/wsb-portable-operator-session-report/v1","aiw.dev/wsb-portable-operator-session-report/v2","aiw.dev/wsb-portable-operator-session-report/v3","aiw.dev/wsb-portable-operator-session-report/v4","aiw.dev/wsb-portable-operator-session-report/v5","aiw.dev/wsb-portable-operator-session-report/v6","aiw.dev/wsb-portable-operator-session-report/v7"].includes(JSON.parse(result.reportMarkdown)?.schemaVersion); } catch (_) {}
    text("result-title", verified ? (operatorReport ? "Operator session observed" : "Supported workflow verified") : result.outcome === "notRun" ? notRun : "Workflow not fully verified");
    text("resultBadge", verified ? "Verified" : result.outcome === "notRun" ? "Not run" : "Needs review");
    $("resultBadge").classList.toggle("success", verified);
    text("resultRun", result.runId); text("resultWorkspace", result.workspace); text("resultEvidence", result.evidenceRoot); text("resultSummary", result.summary); text("reportMarkdown", result.reportMarkdown || "(report not included in this state)");
    $("export").disabled = !result.canExportDocument;
  }

  function renderError(error) {
    const local = state.stateReadError || state.localError;
    if (!error && local) { renderLocalError(local, false); return; }
    show("errorCard", !!error);
    if (!error) return;
    text("errorSummary", error.summary || "The workflow needs attention"); text("errorRemediation", error.remediation || "Inspect the retained evidence before taking another action."); text("errorDetail", error.detail || "No technical details were retained."); text("errorLocation", error.runId ? "Retained run: " + error.runId : "");
  }

  function renderProgress(snapshot) {
    const active = ["preparing", "review", "approved", "running", "exporting"].includes(snapshot.phase);
    show("progressCard", active || ["completed", "cancelled", "failed"].includes(snapshot.phase));
    show("progressTrack", ["preparing", "running", "exporting"].includes(snapshot.phase));
    const messages = { preparing: "Preparing or recording the reviewed plan.", review: "Review the exact plan and type the literal confirmation.", approved: "Approval recorded. Worker execution has not started; press Start when ready.", running: "Start accepted. The backend is validating and executing the workflow. Wait for the retained result and cleanup.", exporting: snapshot.result?.canExportAssessmentReport ? "Choose a file for the reverified assessment report." : "Exporting the last verified document to the selected new file.", completed: "The workflow finished; inspect its retained result in Results.", cancelled: "The workflow was cancelled; inspect the retained state in Results before retrying.", failed: "The workflow failed; inspect the retained diagnostic and remediation." };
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
    else show("reviewOutputsSection", false);
  }

  function render(snapshot) {
    if (!snapshot) return;
    const previousPhase = state.current && state.current.phase;
    const previousId = state.current?.workflowId;
    const previousCloseRefused = state.current && state.current.closeRefused;
    const previousRecovery = !!state.current?.pairedRecoveryRequired;
    if (!state.current || state.current.workflowId !== snapshot.workflowId) {
      state.startedAt = null;
      text("elapsed", "Elapsed 00:00");
      text("assessmentReportExportStatus", "");
    }
    state.current = snapshot; text("phaseBadge", phaseLabel(snapshot.phase)); renderProgress(snapshot); renderResult(snapshot.result, snapshot.workflowId); renderError(snapshot.error);
    applyControls(snapshot, state.busy);
    if ((previousPhase !== snapshot.phase || previousId !== snapshot.workflowId ||
      previousRecovery !== !!snapshot.pairedRecoveryRequired) &&
      ![previousPhase, snapshot.phase].some((phase) => ["analyzing", "packaging"].includes(phase))) {
      // An unresolved owned worker outranks the read-only result. Keep recovery
      // visible without performing it or stealing focus on repeated polls.
      const target = snapshot.pairedRecoveryRequired ? "progressCard" :
        snapshot.error ? "errorCard" : snapshot.phase === "review" ? "reviewCard" : snapshot.phase === "approved" ? "startBox" : ["running", "exporting"].includes(snapshot.phase) ? "progressCard" : snapshot.result ? "resultCard" : null;
      if (target) {
        if (target === "resultCard") $("resultsView").click?.();
        else if (["reviewCard","startBox","progressCard"].includes(target)) $("workflowView").click?.();
        $(target).scrollIntoView({ block: "start" }); $(target).focus?.({ preventScroll: true });
      }
    }
    if (snapshot.closeRefused && !previousCloseRefused) { $("closeWarning").scrollIntoView({ block: "start" }); $("closeWarning").focus?.({ preventScroll: true }); }
  }

  async function poll() {
    if (state.polling) return state.pollPromise;
    state.polling = true;
    const epoch = state.epoch;
    state.pollPromise = (async () => {
      try {
        const snapshot = await call("get_state");
        if (epoch !== state.epoch) return;
        state.stateReadError = null;
        render(snapshot);
      } catch (error) {
        if (epoch !== state.epoch) return;
        const newlyVisible = state.stateReadError == null;
        state.stateReadError = error;
        renderLocalError(error, newlyVisible);
        updateAssessmentComparisonControls();
      }
      finally { state.polling = false; }
    })();
    return state.pollPromise;
  }

  async function action(name, args, errorStatus) {
    if (state.busy) return false;
    const loadsRetained = name === "load_retained_report";
    if (loadsRetained && updateRetainedMsiControls.isBusy?.()) return false;
    const retainedSelection = loadsRetained && args.kind === "genericAssessment"
      ? { workspace: args.workspace, runId: args.runId, previousWorkflowId: state.current?.workflowId, acknowledged: false }
      : null;
    if (loadsRetained) {
      updateRetainedMsiControls.clearGeneric?.(!!retainedSelection);
      state.retainedSelection = retainedSelection;
      if (!state.current?.result?.liveGenericAssessment) renderRetainedAssessment(null);
    }
    state.epoch += 1;
    state.localError = null; state.busy = true; setBusy(true);
    updateAssessmentControls();
    updateAssessmentComparisonControls();
    updateRetainedMsiControls();
    let routingInstaller = !!retainedSelection;
    try {
      if (retainedSelection) {
        const result = await call("load_generic_installer_report", {workspace:args.workspace,runId:args.runId});
        if (state.retainedSelection !== retainedSelection) return false;
        if (result !== null) {
          if (state.stateReadError || state.current?.workflowId !== retainedSelection.previousWorkflowId)
            throw new Error("The current workflow changed. Open the retained report again.");
          updateRetainedMsiControls.openGeneric(result,retainedSelection);
          state.retainedSelection = null;
          return true;
        }
        routingInstaller = false;
      }
      await call(name, args);
      if (state.polling) await state.pollPromise;
      if (retainedSelection && state.retainedSelection === retainedSelection) retainedSelection.acknowledged = true;
      await poll();
      return true;
    }
    catch (error) {
      const selectionUnchanged = state.retainedSelection === retainedSelection;
      if (loadsRetained && selectionUnchanged) state.retainedSelection = null;
      if (errorStatus) text(errorStatus, errorText(error));
      else if (routingInstaller) { if (selectionUnchanged) text("reviewedMsiStatus", errorText(error)); }
      else displayLocalError(error);
      return false;
    }
    finally { state.busy = false; applyControls(state.current, false); }
  }

  function elapsed() { if (state.startedAt) { const seconds = Math.floor((Date.now() - state.startedAt) / 1000); text("elapsed", "Elapsed " + String(Math.floor(seconds / 60)).padStart(2, "0") + ":" + String(seconds % 60).padStart(2, "0")); } }

  $("chooseInstaller").addEventListener("click", () => choose(kind() === "msix" ? "msix" : kind() === "bambu" ? "bambu-installer" : "installer", "installer"));
  $("chooseDocument").addEventListener("click", () => choose("document", "documentInput"));
  $("chooseEvidence").addEventListener("click", () => choose("evidence", "evidence"));
  $("chooseDestination").addEventListener("click", () => choose("destination", "destination"));
  $("chooseWorkspace").addEventListener("click", () => choose("workspace", "retainedWorkspace"));
  $("retainedKind").addEventListener("change", () => { clearRetainedSelection(); applyControls(state.current, state.busy); });
  $("retainedRunId").addEventListener("input", clearRetainedSelection);
  $("retainedWorkspace").addEventListener("input", () => {
    pickedRetainedWorkspace = null;
    clearRetainedSelection();
  });
  $("prepare").addEventListener("click", () => action("prepare_workflow", { kind: kind(), installer: ["paired", "sevenzip"].includes(kind()) ? "" : value("installer"), documentInput: ["paired", "sevenzip"].includes(kind()) ? null : value("documentInput") || null, evidence: value("evidence"), operatorIdentity: value("operatorIdentity"), pairedGuestWindows: ["paired", "sevenzip"].includes(kind()) ? value("pairedGuestWindows") || null : null }));
  $("approve").addEventListener("click", () => { const snapshot = state.current; if (snapshot?.phase === "review" && snapshot.review) return action("submit_approval", { workflowId: snapshot.workflowId, challengeId: snapshot.review.challengeId, confirmation: value("confirmation") }); });
  $("start").addEventListener("click", () => { const snapshot = state.current; if (snapshot?.phase === "approved") return action("start_approved_workflow", { workflowId: snapshot.workflowId, challengeId: snapshot.startChallengeId }); });
  $("cancel").addEventListener("click", () => {
    const snapshot = state.current;
    if (!snapshot || state.busy) return;
    if (["preparing", "review", "approved"].includes(snapshot.phase)) return action("cancel_pending", { workflowId: snapshot.workflowId });
    if (snapshot.phase !== "running") return;
    if (snapshot.assessmentCancelAvailable && !snapshot.assessmentCancelRequested) return action("cancel_application_assessment", { workflowId: snapshot.workflowId });
    if (snapshot.pairedCancelAvailable && !snapshot.pairedCancelRequested) return action("cancel_paired_workflow", { workflowId: snapshot.workflowId });
  });
  $("recoverPaired").addEventListener("click", () => { const snapshot=state.current; if (snapshot?.pairedRecoveryRequired && snapshot.phase!=="running" && !state.busy) action("recover_paired_workflow", {workflowId:snapshot.workflowId}); });
  $("export").addEventListener("click", () => action("export_document", { destination: value("destination") }));
  $("exportAssessmentReport").addEventListener("click", async () => {
    if ($("exportAssessmentReport").disabled) return;
    const workflowId = state.current?.workflowId;
    if (!workflowId || state.current.result?.canExportAssessmentReport !== true) return;
    exportingAssessmentReport = true;
    applyControls(state.current, state.busy);
    text("assessmentReportExportStatus", "Choose a new JSON file outside the retained evidence folder.");
    try {
      const destination = await call("export_generic_assessment_report", { workflowId });
      if (state.current?.workflowId === workflowId) text("assessmentReportExportStatus", destination ? `Saved to ${destination}` : "Export cancelled.");
    } catch (error) {
      if (state.current?.workflowId === workflowId) text("assessmentReportExportStatus", errorText(error));
    } finally {
      exportingAssessmentReport = false;
      applyControls(state.current, state.busy);
    }
  });
  $("recoverMsix").addEventListener("click", () => action("recover_msix_worker", { workspace: retainedWorkspace(), runId: value("retainedRunId") }));
  $("loadRetained").addEventListener("click", () => action("load_retained_report", { kind: value("retainedKind"), workspace: retainedWorkspace(), runId: value("retainedRunId") }));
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
  const updateNewMsiControls = setupNewMsi();
  const updateAssessmentControls = setupAssessmentPreview();
  const updateAssessmentComparisonControls = setupAssessmentComparison();
  const updateRetainedMsiControls = setupRetainedMsiResults();
  setInterval(poll, 1000); setInterval(elapsed, 1000); poll();
}());
