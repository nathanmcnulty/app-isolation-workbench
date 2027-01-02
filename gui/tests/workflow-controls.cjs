const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { clean } = require("../ui/display.js");
const display = require("../ui/display.js");

test("every desktop UI command is declared and allowed for the main window", () => {
  const source = fs.readFileSync(require.resolve("../ui/app.js"), "utf8");
  const manifest = fs.readFileSync(require.resolve("../build.rs"), "utf8");
  const capability = JSON.parse(fs.readFileSync(require.resolve("../capabilities/administrator.json"), "utf8"));
  assert.deepEqual(capability.windows, ["main"]);
  const commands = [...source.matchAll(/(?:call|action)\("([a-z_]+)"/g)].map(match => match[1]);
  assert.ok(commands.includes("recover_msix_worker"));
  for (const command of new Set(commands)) {
    assert.ok(manifest.includes(`"${command}"`), `missing command declaration: ${command}`);
    assert.ok(capability.permissions.includes(`allow-${command.replaceAll("_", "-")}`), `missing command permission: ${command}`);
  }
});

test("generic retained results use only the read-only load action", async () => {
  const html = fs.readFileSync(require.resolve("../ui/index.html"), "utf8");
  assert.match(html, /<select id="retainedKind"><option value="genericAssessment">Generic application assessment<\/option><optgroup label="Historical report readers">/);
  const results = html.slice(html.indexOf('id="resultsPanel"'),html.indexOf('id="workflowPanel"'));
  assert.match(results, /id="loadRetained"/);
  assert.match(results, /id="resultCard"/);
  assert.match(results, /<details class="advanced"><summary>Historical fixed-workflow selections<\/summary>/);
  assert.equal(html.match(/id="loadRetained"/g).length,1);
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, {
      value: "", disabled: false, handlers: {},
      classList: { toggle() {} }, scrollIntoView() {},
      addEventListener(event, handler) { this.handlers[event] = handler; },
    });
    return elements.get(id);
  };
  const calls = [];
  const snapshot = { phase: "idle", workflowId: null };
  const context = {
    document: {
      getElementById: element,
      querySelector: () => ({ value: "assessment" }),
      querySelectorAll: () => [],
    },
    window: {
      AiwOperatorArtifactForm:require("../ui/operator-artifact.js"), AiwDisplay: display,
      __TAURI__: { core: { invoke: async (name, args) => {
        calls.push({ name, args });
        if (name === "load_generic_installer_report") return null;
        return snapshot;
      } } },
    },
    setInterval() {},
  };
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"), "utf8"), context);
  await new Promise(setImmediate);
  element("retainedKind").value = "genericAssessment";
  element("retainedWorkspace").value = "C:\\owned\\retained";
  element("retainedRunId").value = "assessment-control";
  calls.length = 0;
  await element("loadRetained").handlers.click();

  assert.deepEqual(calls.map(call => call.name), ["load_generic_installer_report", "load_retained_report", "get_state"]);
  assert.deepEqual({...calls[0].args}, {workspace:"C:\\owned\\retained",runId:"assessment-control"});
  const { args } = calls[1];
  assert.equal(args.kind, "genericAssessment");
  assert.equal(args.workspace, "C:\\owned\\retained");
  assert.equal(args.runId, "assessment-control");
});

const retainedRunId = "assessment-control", retainedWorkspace = "C:\\owned\\retained";

async function retainedResultsFixture(invoke, includeReplayReview = false, routeInstaller = () => null) {
  const elements = new Map(), calls = [], intervals = [];
  const body = {};
  let activeElement = body, resultsVisible = false;
  const element = id => {
    if (!elements.has(id)) elements.set(id, {
      value: "", disabled: false, hidden: id === "retainedAssessmentOverview", handlers: {}, children: [],
      classList: { toggle(name, hidden) { if (name === "hidden") element(id).hidden = hidden; } },
      scrollIntoView() {}, replaceChildren(...children) { this.children = children; },
      focus() { activeElement = this; },
      click() { if (id === "resultsView") resultsVisible = true; else if (id === "workflowView") resultsVisible = false; return this.handlers.click?.(); },
      getAttribute(name) { if (id === "resultsView" && name === "aria-pressed") return String(resultsVisible); },
      set innerHTML(_) { throw new Error("HTML injection"); },
      addEventListener(event, handler) { this.handlers[event] = handler; },
    });
    return elements.get(id);
  };
  const context = {
    document: {
      body, get activeElement() { return activeElement; },
      getElementById: element,
      createElement: tag => ({ tag, handlers: {}, setAttribute() {}, addEventListener(event, handler) { this.handlers[event] = handler; },
        replaceChildren(...children) { this.children = children; }, set innerHTML(_) { throw new Error("HTML injection"); } }),
      querySelector: () => ({ value: "assessment" }), querySelectorAll: () => [],
    },
    window: { AiwOperatorArtifactForm:require("../ui/operator-artifact.js"), AiwDisplay: display, AiwPortableMsix: require("../ui/portable-msix-handoff.js"), __TAURI__: { core: { invoke: async (name, args) => {
      calls.push({ name, args });
      if (name === "load_generic_installer_report") return routeInstaller(args);
      return invoke(name, args);
    } } } },
    setInterval: callback => intervals.push(callback),
  };
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"), "utf8"), context);
  await new Promise(setImmediate);
  if (includeReplayReview) vm.runInNewContext(fs.readFileSync(require.resolve("../ui/replay-review.js"), "utf8"), context);
  element("retainedKind").value = "genericAssessment";
  element("retainedWorkspace").value = retainedWorkspace;
  element("retainedRunId").value = retainedRunId;
  return { element, calls, setResultsVisible: visible => { resultsVisible = visible; }, focused: () => activeElement,
    load: () => element("loadRetained").handlers.click(), poll: intervals.find(callback => callback.name === "poll") };
}

test("single Results opening dispatches all five existing installer projections and retains exact export authority", async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),entry="Vendor\\control.exe";
  const project="C:\\owned\\project.json", workspace=retainedWorkspace, runId=retainedRunId;
  const installer="d".repeat(64), productCode="{A1234567-89AB-CDEF-0123-456789ABCDEF}";
  const captured={runId,reportKind:"completedCurrentUserCapture",receiptSha256:receipt,evidenceRootHash:evidence,
    recordedCleanupVerified:true,discovery:{currentUser:{before:{status:"notRegistered"},after:{status:"installed"},context:{administratorsEnabled:false,userSid:"S-1-5-21-1-2-3-1001"},installerToken:{userSid:"S-1-5-21-1-2-3-1001",isElevated:false,isAppContainer:false,integrity:{rid:8192}}}},currentUserCapture:{rootAbsentBefore:true,jobEmpty:true,processSessionId:1,tokenSessionId:1,agentSessionId:1,candidateScanComplete:true,
      candidates:[{relativePath:entry,architecture:"x64",sizeBytes:100,sha256:installer}],
      accountCleanup:{environmentDestroyed:true,profileUnloaded:true,accountDeleted:true,errors:[]}},
    capturedPayload:{rootRelativePath:"Vendor",archiveSha256:installer,manifest:{entries:[{}],totalSizeBytes:100}}};
  const failed={runId,reportKind:"unsuccessfulAttempt",outcomeRecorded:"failed",recordedCleanupVerified:true,
    diagnostic:{receiptBound:false,summary:"Expected scope unavailable."}};
  const reports=[
    ["installDiscovery",{runId,installerSha256:installer,receiptSha256:receipt,evidenceRootHash:evidence,recordedCleanupVerified:true,
      discovery:{productCode,beforeInstall:{status:"notRegistered"},afterInstall:{status:"installed"},candidateScanComplete:true,
        candidates:[{relativePath:entry,componentCode:productCode,sizeBytes:100,sha256:installer}]}},"msiDiscoveryResult"],
    ["reviewedMsiSession",{runId,outcome:"basicClose",cleanupVerified:true,launchExitCode:0},"reviewedMsiResult"],
    ["msiCapture",captured,"msiCaptureResult"],
    ["currentUserMsiInstalledOperator",failed,"msiCaptureResult"],
    ["exeInstaller",{runId,recordedOutcome:"failed",recordedCleanupVerified:true,requestedScope:"machineProgramFiles"},"msiCaptureResult"],
  ];
  let current=reports[0], refuse=false, delay=false, malformed=false, resolve;
  const selected=()=>({kind:current[0],workspace,runId,project,guestAgentSha256:pin,report:current[1]});
  const output="C:\\export";
  const {element,calls,load}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return {phase:"idle",workflowId:null};
    if(name==="choose_input"){assert.equal(args.kind,"package-output");return output;}
    if(name==="export_msi_capture"){
      assert.deepEqual({...args.inputs},{workspace,runId,project,guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,
        destinationParent:output,destinationLeaf:"captured-app",entryPoint:entry});
      return {sourcePath:output+"\\captured-app",manifestSha256:installer,entrypointRelativePath:entry};
    }
    throw new Error("Unexpected command "+name);
  },false,args=>{
    assert.deepEqual({...args},{workspace,runId});
    if(refuse)throw new Error("The recorded installer pin differs.");
    if(delay)return new Promise(r=>{resolve=r;});
    if(malformed)return {...selected(), kind:"unknown"};
    return selected();
  });
  for(const item of reports){
    current=item;
    await load();
    assert.equal(element(item[2]).hidden,false,item[0]+": "+element("reviewedMsiStatus").textContent);
    assert.equal(element("reviewedMsiProject").value,project);
    assert.equal(element("reviewedMsiGuestHash").value,pin);
    assert.equal(element("resultCard").hidden,true);
  }
  current=reports[2];
  await load();
  assert.equal(element("msiCaptureExportPanel").hidden,false);
  await element("chooseMsiCaptureParent").handlers.click();
  element("msiCaptureName").value="captured-app";element("msiCaptureName").handlers.input();
  await element("exportMsiCapture").handlers.click();
  assert.match(element("msiCaptureExportStatus").textContent,/Saved/);
  current=reports[3];
  await load();
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  assert.equal(element("exportMsiCapture").disabled,true);
  refuse=true;
  await load();
  assert.match(element("reviewedMsiStatus").textContent,/pin differs/);
  assert.equal(element("msiCaptureResult").hidden,true);
  refuse=false;malformed=true;
  await load();assert.match(element("reviewedMsiStatus").textContent,/did not match/);
  assert.equal(element("msiCaptureResult").hidden,true);
  malformed=false;delay=true;
  const pending=load(); await new Promise(setImmediate);
  element("retainedRunId").value="other";element("retainedRunId").handlers.input();
  element("retainedRunId").value=runId;element("retainedRunId").handlers.input();
  resolve(selected());await pending;
  assert.equal(element("msiCaptureResult").hidden,true);
  assert.equal(element("exportMsiCapture").disabled,true);
  assert.ok(calls.every(c=>["get_state","load_generic_installer_report","choose_input","export_msi_capture"].includes(c.name)));
});

test("verified bundled agent uses one trusted receipt pin, preserves manual overrides, and discards stale verification",async()=>{
  const receipt="a".repeat(64), agentPin="b".repeat(64), source="c".repeat(40), bundle="C:\\dist\\aiw-guest-agent.exe",manual="C:\\enrolled\\other.exe",manualPin="d".repeat(64);
  let snapshot={phase:"idle",workflowId:null},deferred=false,resolve,refuse=false;
  const verified={guestAgent:bundle,guestAgentSha256:agentPin,guestAgentSizeBytes:1024,receiptSha256:receipt,sourceRevision:source};
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input"){assert.equal(args.kind,"assessment-agent");return manual;}
    if(name==="verify_bundled_guest_agent"){
      assert.deepEqual({...args},{receiptSha256:receipt});
      if(refuse)throw new Error("Distribution receipt refused.");
      if(deferred)return new Promise(r=>{resolve=r;});
      return verified;
    }
    throw new Error("Unexpected command "+name);
  });
  const click=id=>element(id).handlers.click(), type=(id,value)=>{element(id).value=value;element(id).handlers.input?.();};
  assert.equal(element("useBundledGuestAgent").disabled,true);
  await click("pickNewMsiAgent");type("newMsiPin",manualPin);
  type("sessionDistributionReceiptSha256",receipt);
  assert.equal(element("useBundledGuestAgent").disabled,false);
  await click("useBundledGuestAgent");
  assert.equal(element("sessionGuestAgent").value,bundle);
  assert.equal(element("sessionGuestAgentSha256").value,agentPin);
  assert.equal(element("assessmentAgent").value,bundle);
  assert.equal(element("assessmentAgentSha256").value,agentPin);
  assert.equal(element("newMsiAgent").value,manual);
  assert.equal(element("newMsiPin").value,manualPin);
  assert.equal(element("sessionEvidenceParent").value,"");
  assert.equal(element("sessionOperator").value,"");
  assert.match(element("assessmentSessionSetupStatus").textContent,/Bundled guest agent verified from source/);
  refuse=true;await click("useBundledGuestAgent");
  assert.equal(element("sessionGuestAgentSha256").value,agentPin);
  assert.match(element("assessmentSessionSetupStatus").textContent,/receipt refused/);
  refuse=false;
  await click("clearAssessmentSessionSetup");
  assert.equal(element("assessmentAgentSha256").value,"");
  assert.equal(element("newMsiPin").value,manualPin);
  type("sessionDistributionReceiptSha256",receipt);deferred=true;
  const pending=click("useBundledGuestAgent");await new Promise(setImmediate);
  snapshot={phase:"running",workflowId:"another"};await poll();
  resolve(verified);await pending;
  assert.equal(element("sessionGuestAgentSha256").value,"");
  assert.equal(element("assessmentAgentSha256").value,"");
  assert.equal(element("newMsiPin").value,manualPin);
  assert.ok(calls.every(c=>["get_state","choose_input","verify_bundled_guest_agent"].includes(c.name)));
});

test("one explicit assessment session setup reuses blank MSI, EXE, portable and replay inputs without new execution authority", async()=>{
  const agentA="C:\\tools\\agent-a.exe",agentB="C:\\tools\\agent-b.exe",agentLocal="C:\\tools\\custom.exe",evidence="C:\\evidence",evidenceLocal="D:\\own-evidence",folder="C:\\apps\\portable",msi="C:\\apps\\control.msi",exe="C:\\apps\\installer.exe",pkg="C:\\replay";
  const pinA="a".repeat(64),pinB="b".repeat(64),localPin="c".repeat(64),manifest="d".repeat(64);
  let chosenAgent=agentA,chosenFolder=evidence;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return {phase:"idle"};
    if(name==="choose_input")return {"assessment-agent":chosenAgent,workspace:chosenFolder,evidence:chosenFolder,installer:msi,"assessment-exe":exe}[args.kind];
    if(name==="inspect_msi_intake")return {sha256:manifest,packageTemplate:"x64;1033",platform:"x64"};
    if(name==="inspect_portable_executables")return {manifestSha256:manifest,executables:["control.exe"],architectures:{"control.exe":"x64"}};
    if(name==="review_replay_packages")return {packageManifestSha256:manifest,scenarioId:"basic",mode:"ordinary",inputs:[],steps:[{type:"launch",relativePath:"control.exe",argumentCount:0}],expectedOutputs:[]};
    if(["prepare_new_msi","prepare_exe_install_capture","prepare_portable_operator_session","prepare_portable_replay"].includes(name))return null;
    throw new Error("Unexpected "+name);
  },true);
  const click=id=>element(id).handlers.click();const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  const fields=(...ids)=>ids.map(id=>element(id).value);
  const common={guestAgent:agentA,guestAgentSha256:pinA,evidenceParent:evidence,operator:"Shared Admin"};
  set("assessmentIntakeMode","msi","change");
  set("assessmentOperator","Local operator");set("reviewedMsiGuestHash",localPin);
  await click("chooseSessionGuestAgent");await click("chooseSessionEvidenceParent");set("sessionOperator","Shared Admin");
  assert.equal(element("applyAssessmentSessionSetup").disabled,true);set("sessionGuestAgentSha256","0".repeat(64));assert.equal(element("applyAssessmentSessionSetup").disabled,true);
  set("sessionGuestAgentSha256",pinA.toUpperCase());assert.equal(element("applyAssessmentSessionSetup").disabled,false);
  assert.deepEqual(fields("newMsiAgent","newMsiPin","newMsiEvidence","newMsiOperator"),["","","",""]);
  await click("applyAssessmentSessionSetup");
  assert.deepEqual(fields("newMsiAgent","newMsiPin","newMsiEvidence","newMsiOperator"),Object.values(common));
  assert.deepEqual(fields("assessmentAgent","assessmentAgentSha256","assessmentEvidence","assessmentOperator"),[agentA,pinA,evidence,"Local operator"]);
  assert.deepEqual(fields("replayHandoffGuestAgent","replayHandoffAgentSha256","replayHandoffEvidence","replayHandoffOperator"),Object.values(common));
  assert.deepEqual(fields("repeatPortableOperatorIdentity","msiTestOperator","exeInstalledOperator"),["Shared Admin","Shared Admin","Shared Admin"]);
  set("msiTestOperator","Distinct MSI operator");
  assert.equal(element("reviewedMsiGuestHash").value,localPin);
  assert.ok(calls.every(c=>["choose_input","get_state"].includes(c.name)));
  await click("pickNewMsi");set("newMsiScope","machine","change");await click("prepareNewMsi");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_new_msi").args)),{...common,source:msi,selection:{inspection:{sha256:manifest,packageTemplate:"x64;1033",platform:"x64"},scope:"machine",purpose:"installOnly"}});
  set("assessmentIntakeMode","exeInstaller","change");await click("pickNewMsi");set("exeInstallerRoot","Vendor");set("exeInstallerArguments","[]");set("exeInstallerTimeout","300");await click("prepareNewMsi");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_exe_install_capture").args.inputs)),{...common,source:exe,rootRelativePath:"Vendor",arguments:[],timeoutSeconds:300,scope:"machineProgramFiles"});
  set("assessmentIntakeMode","portable","change");chosenFolder=folder;await click("chooseAssessmentFolder");await click("inspectPortable");set("portableEntry","control.exe","change");set("portableCheckKind","operator","change");set("portableOperatorSeconds","120");set("portableOperatorTask","Use and close");set("portableMode","ordinary","change");
  assert.equal(element("prepareAssessment").disabled,false);await click("prepareAssessment");
  const portable=calls.find(c=>c.name==="prepare_portable_operator_session").args;assert.equal(portable.guestAgent,agentA);assert.equal(portable.guestAgentSha256,pinA);assert.equal(portable.evidenceParent,evidence);assert.equal(portable.operator,"Local operator");
  chosenFolder=pkg;set("replayType","portable","change");await click("chooseReplayCandidate");set("replayExpectedHash",manifest);await click("reviewReplay");assert.equal(element("preparePortableReplay").disabled,false);await click("preparePortableReplay");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_portable_replay").args)),{...common,package:pkg,expectedManifestSha256:manifest});
  // Changing an individual workflow's file drops its old pin. A partial
  // override never receives the independent pin from another agent.
  chosenAgent=agentLocal;await click("chooseAssessmentAgent");assert.deepEqual(fields("assessmentAgent","assessmentAgentSha256"),[agentLocal,""]);
  set("replayHandoffEvidence",evidenceLocal);
  chosenAgent=agentB;await click("chooseSessionGuestAgent");assert.equal(element("sessionGuestAgentSha256").value,"");assert.equal(element("applyAssessmentSessionSetup").disabled,true);
  assert.deepEqual(fields("newMsiAgent","newMsiPin","replayHandoffGuestAgent","replayHandoffAgentSha256"),["","","",""]);
  assert.deepEqual(fields("assessmentAgent","assessmentAgentSha256"),[agentLocal,""]);
  set("sessionGuestAgentSha256",pinB);set("sessionOperator","New shared Admin");await click("applyAssessmentSessionSetup");
  assert.deepEqual(fields("repeatPortableOperatorIdentity","msiTestOperator","exeInstalledOperator"),["New shared Admin","Distinct MSI operator","New shared Admin"]);
  assert.deepEqual(fields("newMsiAgent","newMsiPin","replayHandoffGuestAgent","replayHandoffAgentSha256"),[agentB,pinB,agentB,pinB]);
  assert.deepEqual(fields("assessmentAgent","assessmentAgentSha256","replayHandoffEvidence"),[agentLocal,"",evidenceLocal]);
  set("assessmentAgentSha256",localPin);set("replayHandoffGuestAgent",agentLocal);assert.equal(element("replayHandoffAgentSha256").value,"");set("replayHandoffAgentSha256",localPin);
  await click("clearAssessmentSessionSetup");
  assert.deepEqual(fields("newMsiAgent","newMsiPin","newMsiEvidence","newMsiOperator"),["","","",""]);
  assert.deepEqual(fields("assessmentAgent","assessmentAgentSha256","assessmentEvidence","assessmentOperator"),[agentLocal,localPin,"","Local operator"]);
  assert.deepEqual(fields("replayHandoffGuestAgent","replayHandoffAgentSha256","replayHandoffEvidence","replayHandoffOperator"),[agentLocal,localPin,evidenceLocal,""]);
  assert.deepEqual(fields("repeatPortableOperatorIdentity","msiTestOperator","exeInstalledOperator"),["","Distinct MSI operator",""]);
  assert.equal(element("reviewedMsiGuestHash").value,localPin);
  await poll();assert.equal(element("newMsiAgent").value,"");assert.equal(element("applyAssessmentSessionSetup").disabled,true);
  assert.ok(!calls.some(c=>c.name.includes("approval")||c.name.startsWith("start_")));
});
test("session setup ignores a deferred replacement chooser when a workflow starts or recovery becomes required", async()=>{
  const agentA="C:\\tools\\agent-a.exe",agentB="C:\\tools\\agent-b.exe",evidence="C:\\evidence",pin="a".repeat(64);
  let snapshot={phase:"idle"},defer=false,resolveChooser;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return args.kind==="assessment-agent"?(defer?new Promise(resolve=>{resolveChooser=resolve;}):agentA):evidence;
    throw new Error("Unexpected "+name);
  },true);
  const click=id=>element(id).handlers.click();
  const set=(id,v)=>{element(id).value=v;element(id).handlers.input();};
  const retainedFields=["sessionGuestAgent","sessionGuestAgentSha256","newMsiAgent","newMsiPin","assessmentAgent","assessmentAgentSha256","replayHandoffGuestAgent","replayHandoffAgentSha256"];
  const fields=()=>retainedFields.map(id=>element(id).value);
  await click("chooseSessionGuestAgent");await click("chooseSessionEvidenceParent");
  set("sessionGuestAgentSha256",pin);set("sessionOperator","Admin");await click("applyAssessmentSessionSetup");
  assert.deepEqual(fields(),[agentA,pin,agentA,pin,agentA,pin,agentA,pin]);
  defer=true;
  for(const blocked of [{phase:"running",workflowId:"another-run"},{phase:"idle",pairedRecoveryRequired:true}]){
    const pending=click("chooseSessionGuestAgent");assert.equal(typeof resolveChooser,"function");
    snapshot=blocked;await poll();resolveChooser(agentB);resolveChooser=null;await pending;
    assert.deepEqual(fields(),[agentA,pin,agentA,pin,agentA,pin,agentA,pin]);
    assert.equal(element("applyAssessmentSessionSetup").disabled,true);
    snapshot={phase:"idle"};await poll();assert.equal(element("applyAssessmentSessionSetup").disabled,false);
  }
  const pending=click("chooseSessionGuestAgent");resolveChooser(agentB);await pending;
  assert.deepEqual(fields(),[agentB,"","","","","","",""]);
  assert.equal(element("applyAssessmentSessionSetup").disabled,true);
  assert.ok(calls.every(c=>["choose_input","get_state"].includes(c.name)));
});
test("generic assessment preview chooses inputs and renders a plan or blockers without preparing a run", async () => {
  const project = "C:\\reviews\\app.aiw.yaml";
  const settings = "C:\\reviews\\ordinary.json";
  const folder = "C:\\apps\\portable app";
  const exe = "C:\\apps\\control.exe";
  const digest = "ab".repeat(32);
  let chosenExe = null;
  let preview = {
    applicationDisplayName: "File workflow <control>", blockers: [],
    compiled: { mode: "ordinary", userContext: "standardUser", networkBlocked: true, totalTimeoutSeconds: 90, processTimeoutSeconds: 30,
      steps: [{ type: "stagePortable" }, { type: "launch", path: "control.exe", arguments: ["a b"] }, { type: "expectExitCode", value: 0 },
        { type: "launch", path: "control.exe", arguments: [] }, { type: "observeFile", path: "sorted.txt" }],
      assertions: [
        { id: "sorted", target: { type: "workFile", path: "sorted.txt" }, expectedSizeBytes: 25, expectedSha256: digest },
        { id: "quiet", target: { type: "stdout", launchStep: 1 }, expectedSizeBytes: 0, expectedSha256: null },
        { id: "diagnostic<text>\u202e", target: { type: "stderr", launchStep: 3 }, expectedSha256: digest },
      ] },
  };
  const { element, calls } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return { phase: "idle" };
    if (name === "choose_input") return { "assessment-project": project, "assessment-settings": settings, workspace: folder, "assessment-exe": chosenExe }[args.kind];
    assert.equal(name, "preview_application_assessment");
    assert.equal(args.project, project);
    assert.equal(args.settings, settings);
    assert.equal(args.source, chosenExe || folder);
    if (preview instanceof Error) throw preview;
    return preview;
  });
  assert.equal(element("previewAssessment").disabled, true);
  await element("chooseAssessmentProject").handlers.click();
  await element("chooseAssessmentSettings").handlers.click();
  await element("chooseAssessmentFolder").handlers.click();
  assert.equal(element("previewAssessment").disabled, false);
  await element("previewAssessment").handlers.click();
  assert.equal(element("assessmentPreviewName").textContent, "File workflow <control>");
  assert.match(element("assessmentPreviewConditions").textContent, /Ordinary · Standard user · Blocked networking requested/);
  assert.deepEqual(element("assessmentPreviewSteps").children.map(item => item.textContent),
    ["Stage portable app", 'Launch control.exe with arguments ["a b"]', "Check for exit code 0", "Launch control.exe", "Check output file sorted.txt"]);
  const outputs = () => element("previewOutputs").children.map(item => item.textContent);
  assert.deepEqual(outputs(), [
    `sorted · Work/sorted.txt · 25 bytes · SHA-256 ${digest}`,
    "quiet · stdout from launch step 2 · 0 bytes",
    `diagnostic<text>\\u202e · stderr from launch step 4 · SHA-256 ${digest}`,
  ]);
  assert.equal(element("previewOutputsSection").hidden, false);

  await element("chooseAssessmentExe").handlers.click();
  assert.equal(element("assessmentPreviewResult").hidden, false);
  chosenExe = exe;
  await element("chooseAssessmentExe").handlers.click();
  assert.equal(element("assessmentPreviewResult").hidden, true);
  assert.equal(element("previewOutputsSection").hidden, true);
  assert.deepEqual(outputs(), []);
  // Even a preview carrying old compiled data must honor its new blocker.
  preview.blockers = [{ field: "source", message: "Select a portable folder." }];
  await element("previewAssessment").handlers.click();
  assert.equal(element("assessmentPreviewPlan").hidden, true);
  assert.equal(element("assessmentPreviewBlockers").children[0].textContent, "source · Select a portable folder.");
  assert.deepEqual(outputs(), []);
  preview.blockers = [];
  preview.compiled.assertions = [];
  await element("previewAssessment").handlers.click();
  assert.equal(element("assessmentPreviewResult").hidden, false);
  assert.equal(element("previewOutputsSection").hidden, true);

  preview = new Error("Settings file is unavailable.");
  await element("previewAssessment").handlers.click();
  assert.equal(element("assessmentPreviewResult").hidden, true);
  assert.equal(element("assessmentPreviewStatus").textContent, "Settings file is unavailable.");
  assert.ok(calls.every(call => ["get_state", "choose_input", "preview_application_assessment"].includes(call.name)));
});

test("portable package export reuses selected inputs and cannot approve or start", async () => {
  const project = "C:\\reviews\\app.yaml";
  const settings = "C:\\reviews\\settings.json";
  const source = "C:\\apps\\portable";
  const input = "C:\\reviews\\example.txt";
  const outputParent = "D:\\packages";
  const packageId = "trial";
  const hash = "42".repeat(32);
  let destination = null;
  let choosingSource = true;
  let refuse = true, changed = false;
  const { element, calls } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return { phase: "idle" };
    if (name === "choose_input") return {
      "assessment-project": project, "assessment-settings": settings,
      "assessment-input": input, workspace: choosingSource ? source : destination,
    }[args.kind];
    if (name === "preview_application_assessment") return { blockers: [],
      compiled: { semanticSha256: "57".repeat(32), steps: [{ type: "stagePortable" }], inputs: [{ id: "notes", guestPath: "notes.txt" }] } };
    if (name === "review_replay_packages") {
      assert.deepEqual({...args}, {candidate:"D:\\packages\\trial",baseline:null});
      return {packageManifestSha256:changed?"1".repeat(64):hash,scenarioId:"basic",mode:"ordinary",steps:[]};
    }
    assert.equal(name, "export_portable_replay");
    assert.deepEqual(JSON.parse(JSON.stringify(args)),
      { project, settings, source, outputParent, packageId, expectedSemanticSha256: "57".repeat(32), inputs: { notes: input } });
    if (refuse) throw new Error("package input content differs");
    return { package: "D:\\packages\\trial", packageManifestSha256: hash };
  }, true);
  const click = id => element(id).handlers.click();
  for (const id of ["chooseAssessmentProject", "chooseAssessmentSettings", "chooseAssessmentFolder", "previewAssessment"]) await click(id);
  choosingSource = false;
  element("assessmentPackageId").value = packageId;
  element("assessmentPackageId").handlers.input();
  assert.equal(element("exportAssessmentPackage").disabled, true);
  const [field] = element("assessmentFixtureFields").children;
  await field.children[1].children[1].handlers.click();
  assert.equal(element("exportAssessmentPackage").disabled, false);
  await click("exportAssessmentPackage");
  assert.equal(calls.filter(x => x.name === "export_portable_replay").length, 0);
  destination = outputParent;
  await click("exportAssessmentPackage");
  assert.match(element("assessmentPackageStatus").textContent, /package input content differs/);
  refuse = false;
  await click("exportAssessmentPackage");
  assert.ok(element("assessmentPackageStatus").textContent.includes(hash));
  assert.equal(element("assessmentPackageReview").hidden,false);
  const picks = calls.filter(x => x.name === "choose_input").length;
  await click("assessmentPackageReview"); await new Promise(setImmediate);
  assert.equal(calls.filter(x => x.name === "choose_input").length,picks);
  assert.equal(element("replayExpectedHash").value,hash);
  assert.equal(element("replayReviewPin").value,hash);
  assert.equal(element("replayReviewResult").hidden,false);
  changed = true;
  await click("assessmentPackageReview"); await new Promise(setImmediate);
  assert.equal(element("replayReviewResult").hidden,true);
  assert.equal(element("replayReviewPin").value,"");
  assert.equal(element("preparePortableReplay").disabled,true);
  assert.match(element("replayReviewStatus").textContent,/does not match/);
  element("assessmentPackageId").value = "other";
  element("assessmentPackageId").handlers.input();
  assert.equal(element("assessmentPackageReview").hidden,true);
  assert.equal(calls.filter(x=>x.name==="review_replay_packages").length,2);
  assert.equal(calls.some(x => ["submit_approval", "start_approved_workflow", "prepare_portable_replay", "build_portable_msix"].includes(x.name)), false);
});

test("generic assessment prepares selected files, then requires separate approval and Start", async () => {
  const project = "C:\\reviews\\app.yaml", settings = "C:\\reviews\\assessment.json", source = "C:\\apps\\control.exe";
  const guestAgent = "C:\\enrolled\\agent.exe", evidenceParent = "C:\\evidence";
  const guestAgentSha256 = "ab".repeat(32), operator = "Lab Admin";
  const selectedInput = "C:\\reviews\\operator's $(notes).txt";
  const picker = { "assessment-project": project, "assessment-settings": settings, "assessment-exe": source,
    "assessment-agent": guestAgent, evidence: evidenceParent, "assessment-input": selectedInput };
  const assessment = { mode: "ordinary", userContext: "standardUser", networkBlocked: true,
    settings: { totalTimeoutSeconds: 90, processTimeoutSeconds: 30, assertions: [
      { id: "quiet", target: { type: "stdout", launchStep: 1 }, expectedSizeBytes: 0 },
      { id: "sorted", target: { type: "workFile", path: "sorted.txt" }, expectedSizeBytes: 25, expectedSha256: "ab".repeat(32) },
      { id: "<diagnostic>\u202e", target: { type: "stderr", launchStep: 3 }, expectedSizeBytes: null, expectedSha256: "cd".repeat(32) },
    ] },
    steps: [{ type: "stageExe" }, { type: "launch", path: "payload.exe", arguments: ["prepared\u202e"] },
      { type: "expectExitCode", value: 0 }, { type: "launch", path: "payload.exe", arguments: [] }, { type: "observeFile", path: "sorted.txt" }] };
  const run = { runId: "assessment-test", workspace: "C:\\evidence\\assessment-test\\workspace", planSha256: "a".repeat(64) };
  const review = { challengeId: "approve-once", exactConfirmation: `approve ${run.planSha256}`, planHash: run.planSha256,
    recipeJson: JSON.stringify({ schemaVersion: "aiw.dev/application-assessment-review/v0alpha2", application: "Control <app>", assessment, scope: "Root policy only" }),
    approvalJson: JSON.stringify({ trustDeltas: ["<source> will be mapped read-only"], planHash: run.planSha256, approvedBy: operator }) };
  const refusedWorkflowId = "failed-preparation";
  const workflowId = "generic-workflow-a";
  let refuse = false;
  let prepId = refusedWorkflowId;
  let snapshot = { phase: "completed", workflowId: "previous-workflow" };
  let staleSnapshot;
  const { element, calls, poll } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") {
      const observed = staleSnapshot ?? snapshot;
      staleSnapshot = null;
      return observed;
    }
    if (name === "choose_input") return picker[args.kind];
    if (name === "preview_application_assessment") return { applicationDisplayName: "Preview name", blockers: [],
      compiled: { ...assessment, steps: [{ type: "stageExe" }], inputs: [{ id: "notes", guestPath: "notes.txt" }] } };
    if (name === "prepare_application_assessment") {
      assert.deepEqual(JSON.parse(JSON.stringify(args)), { project, settings, source, guestAgent, evidenceParent,
        inputs: { notes: selectedInput }, guestAgentSha256, operator });
      assert.equal(element("previewAssessment").disabled, true);
      assert.equal(element("prepareAssessment").disabled, true);
      if (refuse) throw new Error("The assessment could not be queued.");
      staleSnapshot = snapshot;
      snapshot = { phase: "preparing", workflowId: prepId, progress: "Checking the selected assessment inputs." };
      return;
    }
    if (name === "submit_approval") {
      assert.deepEqual({ ...args }, { workflowId, challengeId: review.challengeId, confirmation: review.exactConfirmation });
      snapshot = { ...snapshot, phase: "preparing", progress: "Recording approval." };
      return;
    }
    if (name === "load_retained_report") throw new Error("Choose a retained workspace.");
    assert.equal(name, "start_approved_workflow");
    assert.deepEqual({ ...args }, { workflowId, challengeId: "start-once" });
    snapshot = { ...snapshot, phase: "running", startChallengeId: null };
  });
  const click = id => element(id).handlers.click();
  const type = (id, value) => { element(id).value = value; element(id).handlers.input(); };
  for (const id of ["chooseAssessmentProject", "chooseAssessmentSettings", "chooseAssessmentExe", "previewAssessment",
    "chooseAssessmentAgent", "chooseAssessmentEvidence"]) await click(id);
  type("assessmentOperator", ` ${operator} `);
  type("assessmentAgentSha256", "0".repeat(64));
  assert.equal(element("prepareAssessment").disabled, true);
  type("assessmentAgentSha256", guestAgentSha256.toUpperCase());
  assert.equal(element("prepareAssessment").disabled, true);
  const [fixtureField] = element("assessmentFixtureFields").children;
  assert.equal(fixtureField.children[0].textContent, "notes · Work/notes.txt");
  await fixtureField.children[1].children[1].handlers.click();
  assert.equal(element("prepareAssessment").disabled, false);
  await click("prepareAssessment");
  assert.equal(element("assessmentPreparationStatus").textContent, "Preparing the assessment…");
  assert.equal(element("prepareAssessment").disabled, true);
  await poll();
  assert.equal(element("assessmentPreparationStatus").textContent, "Checking the selected assessment inputs.");
  assert.equal(element("progressSummary").textContent, "Checking the selected assessment inputs.");
  assert.equal(element("approve").disabled, true);
  assert.equal(element("start").disabled, true);
  snapshot = { phase: "failed", workflowId: refusedWorkflowId, error: { summary: "Source refused" } };
  await poll();
  assert.equal(element("assessmentPreparationStatus").textContent, "See the workflow diagnostic below.");
  assert.equal(element("errorSummary").textContent, "Source refused");
  assert.equal(element("approve").disabled, true);
  assert.equal(element("prepareAssessment").disabled, false);

  prepId = workflowId;
  await click("prepareAssessment");
  for (const progress of ["Staging the protected assessment.", "Verifying the prepared workspace."]) {
    snapshot = { phase: "preparing", workflowId, progress };
    await poll();
    assert.equal(element("assessmentPreparationStatus").textContent, progress);
    assert.equal(element("prepareAssessment").disabled, true);
    assert.equal(element("approve").disabled, true);
    assert.equal(element("start").disabled, true);
  }
  snapshot = { phase: "review", review, workflowId };
  await poll();
  assert.equal(element("assessmentPreparationStatus").textContent, "Review the prepared plan below.");
  assert.match(element("reviewExecution").textContent, /Control <app>[\s\S]*Launch payload\.exe/);
  assert.equal(element("reviewOutputsSection").hidden, false);
  assert.deepEqual(element("reviewOutputs").children.map(row => row.textContent), [
    "quiet · stdout from launch step 2 · 0 bytes",
    `sorted · Work/sorted.txt · 25 bytes · SHA-256 ${"ab".repeat(32)}`,
    `<diagnostic>\\u202e · stderr from launch step 4 · SHA-256 ${"cd".repeat(32)}`,
  ]);
  assert.equal(element("reviewChanges").textContent, "<source> will be mapped read-only");
  assert.equal(element("prepareAssessment").disabled, true);
  assert.equal(element("approve").disabled, false);
  assert.equal(element("start").disabled, true);
  assert.ok(!calls.some(call => call.name === "submit_approval" || call.name === "start_approved_workflow"));

  element("confirmation").value = review.exactConfirmation;
  await click("approve");
  assert.equal(element("assessmentPreparationStatus").textContent, "Recording approval.");
  assert.equal(element("progressSummary").textContent, "Recording approval.");
  assert.equal(element("approve").disabled, true);
  assert.equal(element("start").disabled, true);
  assert.ok(!calls.some(call => call.name === "start_approved_workflow"));

  snapshot = { ...snapshot, phase: "approved", progress: null, startChallengeId: "start-once" };
  await poll();
  assert.equal(element("approve").disabled, true);
  assert.equal(element("start").disabled, false);
  assert.ok(!calls.some(call => call.name === "start_approved_workflow"));
  await click("start");
  assert.equal(element("progressSummary").textContent,
    "Start accepted. The backend is validating and executing the workflow. Wait for the retained result and cleanup.");

  snapshot = { phase: "completed", workflowId, result: { ...run, outcome: "verified", canExportDocument: false, liveGenericAssessment: true,
    reportMarkdown: JSON.stringify({ schemaVersion: "aiw.dev/generic-application-run-report/v0alpha3", runId: run.runId,
      evidenceStatus: "authenticatedLocalStart", recordedCleanupVerified: true, evidence: { workflowStatus: "passed" }, gaps: ["Descendants unmeasured"] }) } };
  await poll();
  assert.equal(element("retainedAssessmentWorkflowStatus").textContent, "Passed");
  assert.equal(element("retainedAssessmentCleanup").textContent, "Verified");
  assert.equal(element("reviewOutputsSection").hidden, true);
  assert.equal(element("resultRun").textContent, run.runId);

  refuse = true;
  await click("prepareAssessment");
  assert.match(element("assessmentPreparationStatus").textContent, /could not be queued/);
  await poll();
  assert.match(element("assessmentPreparationStatus").textContent, /could not be queued/);
  await click("loadRetained");
  assert.equal(element("retainedAssessmentWorkflowStatus").textContent, "Passed");
  const reloaded = await retainedResultsFixture(name => {
    assert.equal(name, "get_state");
    return snapshot;
  });
  assert.equal(reloaded.element("retainedAssessmentWorkflowStatus").textContent, "Passed");
  assert.deepEqual([...new Set(calls.map(call => call.name))], ["get_state", "choose_input", "preview_application_assessment",
    "prepare_application_assessment", "submit_approval", "start_approved_workflow", "load_generic_installer_report", "load_retained_report"]);
});

test("running generic cancellation sends only the workflow ID and waits for retained cleanup", async () => {
  const workflowId = "running-generic-workflow";
  let snapshot = { phase: "running", workflowId, assessmentCancelAvailable: true };
  let acknowledge;
  const { element, calls, poll } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return snapshot;
    assert.equal(name, "cancel_application_assessment");
    assert.deepEqual({ ...args }, { workflowId });
    return new Promise(resolve => { acknowledge = resolve; });
  });
  assert.equal(element("cancel").hidden, false);
  assert.equal(element("cancel").disabled, false);
  const request = element("cancel").handlers.click();
  await element("cancel").handlers.click();
  assert.equal(calls.filter(call => call.name === "cancel_application_assessment").length, 1);

  snapshot = { phase: "running", workflowId, assessmentCancelRequested: true };
  acknowledge();
  await request;
  assert.equal(element("cancel").disabled, true);
  assert.match(element("cancel").textContent, /waiting for cleanup/);
  assert.equal(element("resultCard").hidden, true);

  snapshot = { phase: "cancelled", workflowId, result: { liveGenericAssessment: true, outcome: "incomplete", runId: retainedRunId,
    workspace: retainedWorkspace, reportMarkdown: JSON.stringify({ schemaVersion: "aiw.dev/generic-application-run-report/v0alpha3",
      runId: retainedRunId, evidenceStatus: "incompletePublication", recordedCleanupVerified: true, gaps: [] }) } };
  await poll();
  assert.equal(element("cancel").hidden, true);
  assert.equal(element("retainedAssessmentCleanup").textContent, "Verified");
  assert.equal(element("resultBadge").textContent, "Needs review");
});

test("generic report export sends the current workflow ID and keeps the report on refusal", async () => {
  const workflowId = "loaded-generic-report";
  const result = { outcome: "incomplete", runId: retainedRunId, workspace: retainedWorkspace, canExportAssessmentReport: true };
  let snapshot = { phase: "completed", workflowId, result };
  let respond;
  const { element, calls, poll } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return snapshot;
    assert.equal(name, "export_generic_assessment_report");
    assert.deepEqual({ ...args }, { workflowId });
    return new Promise((resolve, reject) => { respond = { resolve, reject }; });
  });
  const button = element("exportAssessmentReport");
  const status = element("assessmentReportExportStatus");
  assert.equal(element("assessmentReportExport").hidden, false);
  assert.equal(button.disabled, false);
  assert.equal(element("export").disabled, true);
  const first = button.handlers.click();
  await button.handlers.click();
  assert.equal(calls.filter(call => call.name === "export_generic_assessment_report").length, 1);
  respond.reject(new Error("Choose a file outside the retained evidence folder."));
  await first;
  assert.match(status.textContent, /outside the retained evidence folder/);
  assert.equal(element("resultRun").textContent, retainedRunId);
  assert.equal(button.disabled, false);

  const second = button.handlers.click();
  respond.resolve("C:\\reports\\assessment.json");
  await second;
  assert.equal(status.textContent, "Saved to C:\\reports\\assessment.json");

  const third = button.handlers.click();
  snapshot = { phase: "completed", workflowId: "different-workflow", result: { ...result, canExportAssessmentReport: false } };
  await poll();
  respond.resolve(null);
  await third;
  assert.equal(element("assessmentReportExport").hidden, true);
  assert.equal(status.textContent, "");
});

test("retained comparison shows backend scope and clears the selected pair on edit or refusal", async () => {
  const baselineWorkspace = "C:\\retained\\ordinary";
  const candidateWorkspace = "C:\\retained\\appcontainer";
  const ordinary = { runId: "assessment-ordinary", mode: "ordinary", workflowStatus: "passed", cleanupVerified: true };
  const appContainer = { runId: "assessment-appcontainer", mode: "classicAppContainer", workflowStatus: "failed", cleanupVerified: true,
    failure: { step: { index: 2, kind: "expectExitCode" }, exitCode: 2 } };
  let chosen = baselineWorkspace;
  let comparison = { comparable: true, baseline: ordinary, candidate: appContainer, gaps: ["Descendants unmeasured <control>\u202e"] };
  const { element, calls, setResultsVisible, focused } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return { phase: "idle" };
    if (name === "choose_input") {
      assert.equal(args.kind, "workspace");
      return chosen;
    }
    assert.equal(name, "compare_retained_assessments");
    assert.deepEqual({ ...args }, {
      baselineWorkspace, baselineRunId: ordinary.runId, candidateWorkspace, candidateRunId: appContainer.runId,
    });
    assert.equal(element("compareAssessments").disabled, true);
    if (comparison instanceof Error) throw comparison;
    return comparison;
  });
  const compare = () => element("compareAssessments").handlers.click();
  const setRunId = (role, runId) => {
    const input = element(`comparison${role}RunId`);
    input.value = runId;
    input.handlers.input();
  };
  assert.equal(element("compareAssessments").disabled, true);
  setResultsVisible(true);
  await element("chooseComparisonBaseline").handlers.click();
  assert.equal(focused(), element("chooseComparisonBaseline"));
  setRunId("Baseline", ordinary.runId);
  chosen = candidateWorkspace;
  await element("chooseComparisonCandidate").handlers.click();
  assert.equal(element("compareAssessments").disabled, true);
  setRunId("Candidate", ` ${appContainer.runId} `);
  assert.equal(element("compareAssessments").disabled, false);
  await compare();
  assert.match(element("assessmentComparisonStatus").textContent, /^Comparable for the recorded workflow/);
  assert.equal(element("assessmentComparisonResult").hidden, false);
  assert.deepEqual(element("assessmentComparisonRuns").children.map(row => row.children.map(cell => cell.textContent)), [
    ["Baseline", ordinary.runId, "Ordinary", "Passed", "Verified"],
    ["Candidate", appContainer.runId, "Classic AppContainer", "Failed · Step 3: Check exit code · Application exited 2", "Verified"],
  ]);
  assert.equal(element("assessmentComparisonGaps").children[0].textContent, "Descendants unmeasured <control>\\u202e");

  comparison = { ...comparison, candidate: { ...appContainer, failure: { assertionIndex: 0 } } };
  await compare();
  assert.equal(element("assessmentComparisonRuns").children[1].children[3].textContent, "Failed · Assertion 1 failed");
  comparison = { ...comparison, candidate: { ...appContainer, failure: { step: { index: 1, kind: "launch" }, timedOut: true } } };
  await compare();
  assert.equal(element("assessmentComparisonRuns").children[1].children[3].textContent, "Failed · Step 2: Launch application · Application timed out");

  chosen = null;
  await element("chooseComparisonBaseline").handlers.click();
  assert.equal(element("assessmentComparisonResult").hidden, false);
  setRunId("Candidate", "");
  assert.equal(element("assessmentComparisonResult").hidden, true);
  assert.equal(element("compareAssessments").disabled, true);
  setRunId("Candidate", appContainer.runId);
  comparison = { comparable: false, baseline: ordinary, candidate: { ...appContainer, workflowStatus: null, cleanupVerified: null }, gaps: ["Candidate evidence is missing."] };
  await compare();
  assert.match(element("assessmentComparisonStatus").textContent, /^Inconclusive/);
  assert.deepEqual(element("assessmentComparisonRuns").children[1].children.slice(3).map(cell => cell.textContent), ["Unmeasured", "Unmeasured"]);

  comparison = new Error("Candidate retained assessment could not be opened.");
  element("resultsHeading").focus();
  await compare();
  assert.equal(focused(), element("resultsHeading"));
  assert.equal(element("assessmentComparisonResult").hidden, true);
  assert.equal(element("assessmentComparisonRuns").children.length, 0);
  assert.equal(element("assessmentComparisonGaps").children.length, 0);
  assert.equal(element("assessmentComparisonStatus").textContent, "Candidate retained assessment could not be opened.");
  assert.ok(calls.every(call => ["get_state", "choose_input", "compare_retained_assessments"].includes(call.name)));
});

test("reviewed MSI Results use only the retained verifier and show exact accepted edit observations", async () => {
  const workspace = "C:\\runs\\retained", project = "C:\\reviews\\original.yaml";
  const runId = "reviewed-operator", guestAgentSha256 = "A0".repeat(32);
  const documentEdit = { initialSha256: "b1".repeat(32), savedSha256: "c2".repeat(32) };
  const base = { runId, cleanupVerified: true };
  let windowPicker = workspace;
  let response = { ...base, outcome: "interactiveSession", launchExitCode: 0, documentEdit };
  const { element, calls } = await retainedResultsFixture((name, args) => {
    switch (name) {
      case "get_state": return { phase: "idle" };
      case "choose_input":
        if (args.kind === "workspace") return windowPicker;
        assert.equal(args.kind, "assessment-project");
        return project;
      case "load_reviewed_msi_session":
        assert.deepEqual({ ...args }, { workspace, runId, project, guestAgentSha256 });
        if (response instanceof Error) throw response;
        return response;
      default: assert.fail("Unexpected command " + name);
    }
  });
  const open = element("openReviewedMsiSession");
  const set = (id, text) => {
    const input = element(id);
    input.value = text;
    input.handlers.input();
  };
  assert.equal(open.disabled, true);
  await element("chooseReviewedMsiWorkspace").handlers.click();
  await element("chooseReviewedMsiProject").handlers.click();
  set("reviewedMsiRunId", runId);
  set("reviewedMsiGuestHash", "bad pin");
  await open.handlers.click();
  assert.equal(open.disabled, true);
  assert.match(element("reviewedMsiStatus").textContent, /64 hexadecimal digits/);
  assert.ok(!calls.some(call => call.name === "load_reviewed_msi_session"));
  set("reviewedMsiGuestHash", guestAgentSha256);
  assert.equal(open.disabled, false);
  await open.handlers.click();
  assert.equal(element("reviewedMsiResult").hidden, false);
  assert.equal(element("reviewedMsiEdit").hidden, false);
  assert.equal(element("reviewedMsiInitialHash").textContent, documentEdit.initialSha256);
  assert.equal(element("reviewedMsiSavedHash").textContent, documentEdit.savedSha256);
  assert.equal(element("reviewedMsiCleanup").textContent, "Verified");

  windowPicker = null;
  await element("chooseReviewedMsiWorkspace").handlers.click();
  assert.equal(element("reviewedMsiResult").hidden, false);

  response = { ...base, outcome: "unsuccessfulAttempt", outcomeRecorded: "failed",
    diagnostic: { receiptBound: true, summary: "Saved document differed from the approved edit <data>\u202e" } };
  await open.handlers.click();
  assert.equal(element("reviewedMsiOutcome").textContent, "Failed attempt");
  assert.equal(element("reviewedMsiEditStatus").textContent, "No accepted edit measurement");
  assert.equal(element("reviewedMsiInitialHash").textContent, "");
  assert.equal(element("reviewedMsiSavedHash").textContent, "");
  assert.equal(element("reviewedMsiEdit").hidden, true);
  assert.equal(element("reviewedMsiDiagnostic").textContent,
    "Receipt-bound guest diagnostic\nSaved document differed from the approved edit <data>\\u202e");

  response = { ...base, outcome: "unsuccessfulAttempt", outcomeRecorded: "cancelled",
    diagnostic: { receiptBound: false, summary: "Guest message" } };
  await open.handlers.click();
  assert.equal(element("reviewedMsiOutcome").textContent, "Cancelled attempt");
  assert.match(element("reviewedMsiDiagnostic").textContent, /^Unverified guest diagnostic\n/);

  response = { ...base, outcome: "interactiveSession", launchExitCode: 0, documentEdit: null };
  await open.handlers.click();
  assert.equal(element("reviewedMsiOutcome").textContent, "Window observed. Natural exit code 0.");
  assert.equal(element("reviewedMsiEdit").hidden, true);
  assert.equal(element("reviewedMsiDiagnostic").hidden, true);
  assert.equal(element("reviewedMsiDiagnostic").textContent, "");
  assert.equal(element("reviewedMsiEditStatus").textContent, "No accepted edit measurement");

  response = { ...base, outcome:"interactiveSession", launchExitCode:0, documentEdit,
    requestedTask:"Try <literal> task", sessionLimitSeconds:120 };
  await open.handlers.click();
  assert.equal(element("reviewedMsiDocumentFact").hidden,false);
  assert.equal(element("reviewedMsiTaskFact").hidden,false);
  assert.equal(element("reviewedMsiTask").textContent,"Try <literal> task");
  assert.equal(element("reviewedMsiLimit").textContent,"120 seconds");
  response = { ...base, outcome:"interactiveSession", launchExitCode:0, documentEdit:null,
    verifiedArtifact:{output:{leaf:"result.bin",sizeBytes:3,sha256:"d".repeat(64)}}};
  await open.handlers.click();
  assert.equal(element("reviewedMsiArtifactFact").hidden,false);
  assert.match(element("reviewedMsiArtifact").textContent,/result.bin.*3 bytes.*SHA-256/);
  response = { ...base, outcome:"basicClose", launchExitCode:0 };
  await open.handlers.click();
  assert.match(element("reviewedMsiOutcome").textContent,/Process observed.*Normal close.*exit code 0.*not measured/);
  assert.equal(element("reviewedMsiTaskFact").hidden,true);
  assert.equal(element("reviewedMsiDocumentFact").hidden,true);
  assert.equal(element("reviewedMsiLimitFact").hidden,true);
  assert.equal(element("reviewedMsiArtifactFact").hidden,true);
  set("reviewedMsiGuestHash", "");
  assert.equal(element("reviewedMsiResult").hidden, true);
  set("reviewedMsiGuestHash", guestAgentSha256);
  response = new Error("The project or independent pin differs from the retained plan.");
  await open.handlers.click();
  assert.equal(element("reviewedMsiResult").hidden, true);
  assert.match(element("reviewedMsiStatus").textContent, /independent pin differs/);
  assert.ok(calls.every(call => ["get_state", "choose_input", "load_reviewed_msi_session"].includes(call.name)));
});

test("install discovery renders the bounded verified roster and discards refused or stale results", async () => {
  const runId = "discovery", workspace = "C:\\runs\\install", project = "C:\\input\\project.yaml";
  const pin = "a".repeat(64), installerSha256 = "b".repeat(64);
  const productCode = "{A1234567-89AB-CDEF-0123-456789ABCDEF}";
  const d = { productCode, beforeInstall: { status: "notRegistered" }, afterInstall: { status: "installed" },
    candidateScanComplete: true, candidates: [] };
  const report = { runId, installerSha256, recordedCleanupVerified: true, discovery: d };
  let respond = () => report;
  const { element, calls } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return { phase: "idle" };
    if (name === "choose_input") return args.kind === "workspace" ? workspace : project;
    assert.equal(name, "load_msi_install_discovery");
    assert.deepEqual({ ...args }, { workspace, project, runId, guestAgentSha256: pin });
    return respond();
  });
  const set = (id, value) => { element(id).value = value; element(id).handlers.input(); };
  const open = element("openMsiDiscovery");
  assert.equal(open.disabled, true);
  await element("chooseReviewedMsiWorkspace").handlers.click();
  await element("chooseReviewedMsiProject").handlers.click();
  set("reviewedMsiRunId", runId);
  set("reviewedMsiGuestHash", pin);
  await open.handlers.click();
  assert.equal(element("msiDiscoveryInstaller").textContent, installerSha256);
  assert.equal(element("msiDiscoveryProduct").textContent, productCode);
  assert.equal(element("msiDiscoveryRegistration").textContent, "Not registered → Installed");
  assert.equal(element("msiDiscoveryCleanup").textContent, "Verified");
  assert.equal(element("msiDiscoveryScan").textContent,
    "Scan complete. No eligible launch candidates found. Only executable MSI component key paths under C:\\Program Files are eligible.");
  assert.equal(element("msiDiscoveryTable").hidden, true);

  d.candidateScanComplete = false;
  await open.handlers.click();
  assert.equal(element("msiDiscoveryScan").textContent,
    "Scan incomplete. No eligible launch candidates found so far. Only executable MSI component key paths under C:\\Program Files are eligible.");
  d.candidates = ["Vendor\\a.EXE", "Vendor\\Mixed<fixture>\u202e.exe"].map((relativePath, i) =>
    ({ relativePath, componentCode: productCode, sizeBytes: 1024 + i, sha256: String(i + 1).repeat(64) }));
  await open.handlers.click();
  assert.equal(element("msiDiscoveryTable").hidden, false);
  assert.equal(element("msiDiscoveryScan").textContent,
    "Scan incomplete. 2 eligible launch candidates found. Only executable MSI component key paths under C:\\Program Files are eligible.");
  const rows = element("msiDiscoveryCandidates");
  assert.deepEqual(rows.children.map(row => row.children.map(cell => cell.textContent)), [
    ["Vendor\\a.EXE", productCode, "1024", "1".repeat(64)],
    ["Vendor\\Mixed<fixture>\\u202e.exe", productCode, "1025", "2".repeat(64)],
  ]);
  d.candidateScanComplete = true;
  d.candidates = d.candidates.slice(0, 1);
  await open.handlers.click();
  assert.equal(element("msiDiscoveryScan").textContent,
    "Scan complete. 1 eligible launch candidate found. Only executable MSI component key paths under C:\\Program Files are eligible.");
  assert.equal(rows.children.length, 1);

  d.candidates = [];
  d.reportedExecutableOutsideLaunchRoot = true;
  await open.handlers.click();
  assert.equal(element("msiDiscoveryScan").textContent,
    "Scan complete. No eligible launch candidates found. Only executable MSI component key paths under C:\\Program Files are eligible. Windows Installer reported an executable key path outside Program Files. It was not inspected or offered for launch.");
  assert.equal(element("msiDiscoveryTable").hidden, true);
  assert.equal(rows.children.length, 0);

  // The native per-user install path measures registration, not executable candidates.
  const perUserReport = { ...report, discovery: { ...d, afterInstall: { status: "notRegistered" },
    candidateScanComplete: false, reportedExecutableOutsideLaunchRoot: false, currentUser: {
      before: { status: "notRegistered" }, after: { status: "installed" },
      context: { userSid: "S-1-5-21-11-22-33-1001" }, installerToken: {},
    },
  } };
  assert.equal(element("msiDiscoveryCurrentUserFact").hidden, true);
  respond = () => perUserReport;
  await open.handlers.click();
  assert.equal(element("msiDiscoveryRegistration").textContent, "Not registered → Not registered");
  assert.equal(element("msiDiscoveryCurrentUserFact").hidden, false);
  assert.equal(element("msiExportPanel").hidden, true);
  assert.equal(element("msiExportButton").disabled, true);
  assert.equal(element("msiDiscoveryCurrentUserRegistration").textContent, "Not registered → Installed");
  assert.equal(element("msiDiscoveryScan").textContent, "Launch candidate scan not performed for this per-user install.");
  assert.equal(element("msiDiscoveryTable").hidden, true);

  respond = () => { throw new Error("run has no verified install discovery"); };
  await open.handlers.click();
  assert.equal(element("msiDiscoveryResult").hidden, true);
  assert.equal(rows.children.length, 0);
  assert.match(element("reviewedMsiStatus").textContent, /no verified install discovery/);
  assert.equal(element("msiDiscoveryCurrentUserFact").hidden, true);
  assert.equal(element("msiDiscoveryCurrentUserRegistration").textContent, "");

  let finish;
  respond = () => new Promise(resolve => { finish = resolve; });
  const inFlight = open.handlers.click();
  assert.equal(element("openReviewedMsiSession").disabled, true);
  set("reviewedMsiGuestHash", "c".repeat(64));
  finish(report);
  await inFlight;
  assert.equal(element("msiDiscoveryResult").hidden, true);
  assert.equal(element("reviewedMsiStatus").textContent, "");
  assert.equal(rows.children.length, 0);
  assert.ok(calls.every(call => ["get_state", "choose_input", "load_msi_install_discovery"].includes(call.name)));
});

test("new MSI preparation takes an installer and scope without a project, approval or Start", async () => {
  const pin = "a".repeat(64);
  const { element, calls } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return { phase: "idle" };
    if (name === "choose_input") return { installer:"C:\\app.msi", "assessment-agent":"C:\\agent.exe", workspace:"C:\\runs" }[args.kind];
    if(name==="inspect_msi_intake")return {sha256:pin,packageTemplate:"x64;1033",platform:"x64"};
    assert.equal(name, "prepare_new_msi");
    assert.deepEqual(JSON.parse(JSON.stringify(args)), { source:"C:\\app.msi", guestAgent:"C:\\agent.exe", evidenceParent:"C:\\runs",
      selection:{inspection:{sha256:pin,packageTemplate:"x64;1033",platform:"x64"},scope:"currentUser",purpose:"installOnly"}, guestAgentSha256:pin, operator:"operator" });
  });
  for (const id of ["pickNewMsi", "pickNewMsiAgent", "pickNewMsiEvidence"]) await element(id).handlers.click();
  for (const [id, value] of [["newMsiPin",pin], ["newMsiOperator","operator"]]) {
    element(id).value = value;
    element(id).handlers.input();
  }
  element("newMsiScope").value = "currentUser"; element("newMsiScope").handlers.change();
  assert.equal(element("prepareNewMsi").disabled, false);
  await element("prepareNewMsi").handlers.click();
  assert.equal(calls.filter(call => call.name === "prepare_new_msi").length, 1);
  assert.ok(calls.every(call => ["get_state","choose_input","inspect_msi_intake","prepare_new_msi"].includes(call.name)));
});

test("MSI inspection blocks missing, unknown, malformed and stale results; only applicable purposes prepare", async () => {
  const pin="a".repeat(64), inspected={sha256:"b".repeat(64),packageTemplate:"x64;1033",platform:"x64"};
  let reply=inspected, pending=null, fail=false;
  const {element,calls}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return {phase:"idle"};
    if(name==="choose_input")return {installer:"C:\\app.msi","assessment-agent":"C:\\agent.exe",workspace:"C:\\runs","assessment-exe":"C:\\setup.exe"}[args.kind];
    if(name==="inspect_msi_intake"){
      if(fail)throw Error("malformed MSI");
      if(pending)return new Promise(r=>{pending=r;});
      return reply;
    }
    if(name==="prepare_new_msi")return null;
    throw Error(name);
  });
  const click=id=>element(id).handlers.click(), set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  set("assessmentIntakeMode","msi","change");
  await click("pickNewMsiAgent");await click("pickNewMsiEvidence");set("newMsiPin",pin);set("newMsiOperator","operator");
  assert.equal(element("prepareNewMsi").disabled,true);assert.equal(element("newMsiScope").disabled,true);
  await click("pickNewMsi");
  assert.match(element("msiIntakePlatform").textContent,/x64.*x64;1033/);
  assert.equal(element("prepareNewMsi").disabled,true);
  set("newMsiScope","machine","change");
  assert.equal(element("msiCaptureChoice").disabled,true);assert.equal(element("prepareNewMsi").disabled,false);
  set("newMsiScope","currentUser","change");assert.equal(element("msiCaptureChoice").disabled,false);
  set("msiCurrentUserTask","capture");assert.equal(element("prepareNewMsi").disabled,true);
  set("msiCurrentUserRoot","Vendor");assert.equal(element("prepareNewMsi").disabled,false);
  // Re-selecting the same path must re-inspect it, with no stale hash.
  reply={sha256:"c".repeat(64),packageTemplate:"Intel;1033",platform:"intel"};await click("pickNewMsi");
  assert.match(element("msiIntakePlatform").textContent,/Intel.*Intel;1033/);assert.equal(element("msiInstallOnlyChoice").disabled,true);
  await click("prepareNewMsi");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_new_msi").args.selection)),{inspection:reply,scope:"currentUser",purpose:"capture",captureRootRelativePath:"Vendor"});
  reply={...reply,platform:"unsupported",packageTemplate:"Arm64;1033"};await click("pickNewMsi");
  assert.equal(element("prepareNewMsi").disabled,true);assert.match(element("msiIntakePlatform").textContent,/Unsupported or unknown/);
  fail=true;await click("pickNewMsi");assert.equal(element("prepareNewMsi").disabled,true);assert.match(element("msiIntakePlatform").textContent,/malformed MSI/);
  fail=false;pending=true;const inFlight=click("pickNewMsi");await new Promise(setImmediate);
  assert.equal(typeof pending,"function");assert.equal(element("prepareNewMsi").disabled,true);
  set("assessmentIntakeMode","exeInstaller","change");set("assessmentIntakeMode","msi","change");pending(inspected);await inFlight;
  assert.equal(element("msiIntakeResult").hidden,true);assert.equal(element("prepareNewMsi").disabled,true);
  assert.equal(calls.filter(c=>c.name==="prepare_new_msi").length,1);
  assert.ok(calls.every(c=>["get_state","choose_input","inspect_msi_intake","prepare_new_msi"].includes(c.name)));
});

test("reviewed machine MSI export reuses retained inputs and never prepares or starts a replay", async () => {
  const pin = "a".repeat(64), receipt = "b".repeat(64), evidence = "c".repeat(64);
  let refuseExport = false, pendingExport = null;
  let expectedLaunch = { type: "openAndClose" };
  const candidate = { relativePath: "Vendor\\app.exe", componentCode: "{GUID}", sizeBytes: 3, sha256: pin };
  const selected = { workspace: "C:\\runs", "assessment-project": "C:\\install.json",
    installer: "C:\\app.msi", "package-output": "C:\\packages" };
  const { element, calls } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") return { phase: "idle" };
    if (name === "choose_input") return selected[args.kind];
    if (name === "load_msi_install_discovery") return {
      runId: "source", installerSha256: pin, recordedCleanupVerified: true, receiptSha256: receipt, evidenceRootHash: evidence,
      discovery: { productCode: "{GUID}", beforeInstall: { status: "notRegistered" }, afterInstall: { status: "installed" },
        candidateScanComplete: true, candidates: [candidate] },
    };
    if (name === "review_msi_replay_package") {
      assert.deepEqual({ ...args }, { candidate: "C:\\packages\\demo", expectedManifestSha256: pin });
      return { manifestSha256: pin, manifest: { installScenario: "install", installerSizeBytes: 1200,
        originalSelection: { installerSha256: pin, candidate } } };
    }
    assert.equal(name, "export_reviewed_msi_package");
    if (refuseExport) throw new Error("MSI bytes differ from verified source evidence");
    assert.deepEqual({ ...args.inputs, launch: { ...args.inputs.launch } }, {
      workspace: selected.workspace, runId: "source", project: "C:\\install.json", guestAgentSha256: pin,
      receiptSha256: receipt, evidenceRootHash: evidence, entryPoint: candidate.relativePath, installer: selected.installer,
      launch: expectedLaunch, outputParent: "C:\\packages", packageId: "demo",
    });
    return pendingExport ?? { package: "C:\\packages\\demo", manifestSha256: pin };
  }, true);
  const click = id => element(id).handlers.click();
  const set = (id, value) => { element(id).value = value; element(id).handlers.input(); };
  await click("chooseReviewedMsiWorkspace"); await click("chooseReviewedMsiProject");
  set("reviewedMsiRunId", "source"); set("reviewedMsiGuestHash", pin);
  await click("openMsiDiscovery");
  assert.equal(element("msiExportPanel").hidden, false);
  assert.equal(element("msiExportButton").disabled, true);
  assert.equal(element("msiExportMode").value, "openAndClose");
  assert.equal(element("msiExportCustomProject").hidden, true);
  assert.equal(element("chooseExportProject").disabled, true);
  await click("chooseExportInstaller"); await click("chooseExportParent");
  set("msiExportEntry", candidate.relativePath); set("msiExportName", "demo");
  assert.equal(element("msiExportButton").disabled, false);
  await click("msiExportButton");
  assert.equal(element("msiExportReview").hidden, false);
  assert.ok(element("msiExportStatus").textContent.includes(pin));
  await click("msiExportReview");
  await new Promise(setImmediate);
  assert.equal(calls.filter(call => call.name === "review_msi_replay_package").length, 1);
  assert.equal(element("replayReviewPin").value, pin);
  assert.equal(element("replayReviewResult").hidden, false);
  set("msiExportMode", "custom");
  assert.equal(element("msiExportCustomProject").hidden, false);
  assert.equal(element("msiExportButton").disabled, true);
  assert.equal(element("msiExportReview").hidden, true);
  selected["assessment-project"] = "C:\\launch.json";
  await click("chooseExportProject");
  assert.equal(element("msiExportButton").disabled, true);
  set("msiExportScenario", "edit");
  assert.equal(element("msiExportButton").disabled, false);
  expectedLaunch = { type: "custom", project: selected["assessment-project"], scenario: "edit" };
  await click("msiExportButton");
  assert.equal(element("msiExportReview").hidden, false);

  let finishExport;
  pendingExport = new Promise(resolve => { finishExport = resolve; });
  const pending = click("msiExportButton");
  set("msiExportMode", "openAndClose");
  finishExport({ package: "C:\\packages\\demo", manifestSha256: pin });
  await pending;
  assert.equal(element("msiExportReview").hidden, true);
  assert.equal(element("msiExportStatus").textContent, "");
  pendingExport = null;
  expectedLaunch = { type: "openAndClose" };
  refuseExport = true;
  await click("msiExportButton");
  assert.equal(element("msiExportReview").hidden, true);
  assert.match(element("reviewedMsiStatus").textContent, /MSI bytes differ/);
  set("reviewedMsiRunId", "other");
  assert.equal(element("msiExportPanel").hidden, true);
  assert.equal(element("msiExportReview").hidden, true);
  assert.equal(element("msiExportButton").disabled, true);
  assert.ok(calls.every(call => ["get_state", "choose_input", "load_msi_install_discovery", "export_reviewed_msi_package", "review_msi_replay_package"].includes(call.name)));
});

function completedRetainedResult(workflowId, evidenceStatus, recordedCleanupVerified, gaps, outcome = "incomplete", evidence) {
  return {
    phase: "completed", workflowId,
    result: { outcome, runId: retainedRunId, workspace: retainedWorkspace, canExportDocument: false, reportMarkdown: JSON.stringify({
      schemaVersion: "aiw.dev/generic-application-run-report/v0alpha3", runId: retainedRunId, evidenceStatus, recordedCleanupVerified, gaps, evidence,
    }) },
  };
}

test("generic retained evidence guidance follows the selected report and clears on refusal", async () => {
  let snapshot = { phase: "idle", workflowId: null }, nextSnapshot, loadError;
  const { element, calls, load } = await retainedResultsFixture(name => {
    if (name === "load_retained_report") {
      if (loadError) throw loadError;
      snapshot = nextSnapshot;
    }
    return snapshot;
  });

  const hostileGap = "Descendants <script>inert</script>\u202e";
  nextSnapshot = completedRetainedResult("first", "incompleteOrUnauthenticatedPublication", true, [hostileGap], "incomplete", {
    cleanup: { status: "passed" },
  });
  await load();
  assert.equal(element("retainedAssessmentOverview").hidden, false);
  assert.equal(element("useAssessmentAsBaseline").disabled, false);
  assert.equal(element("retainedAssessmentCleanup").textContent, "Verified");
  assert.equal(element("retainedAssessmentGuestCleanup").textContent, "Unmeasured");
  assert.equal(element("resultBadge").textContent, "Needs review");
  assert.match(element("retainedAssessmentNextStep").textContent, /original preparation record/);
  assert.deepEqual(element("retainedAssessmentGaps").children.map(gap => [gap.tag, gap.textContent]),
    [["li", "Descendants <script>inert</script>\\u202e"]]);
  assert.equal(element("reportMarkdown").textContent, clean(nextSnapshot.result.reportMarkdown));

  nextSnapshot = completedRetainedResult("second", "incompleteStart", null, []);
  await load();
  assert.equal(element("retainedAssessmentCleanup").textContent, "Unmeasured");
  assert.match(element("retainedAssessmentNextStep").textContent, /own preparation and approval/);
  assert.equal(element("retainedAssessmentCoverage").hidden, true);

  nextSnapshot = completedRetainedResult("third", "authenticatedLocalStart", true, ["Descendants unmeasured"], "verified", {
    workflowStatus: "passed", steps: [{ index: 0, kind: "launch", status: "passed", exitCode: 0 }],
  });
  await load();
  assert.equal(element("resultBadge").textContent, "Verified");
  assert.equal(element("export").disabled, true);
  assert.equal(element("retainedAssessmentWorkflowStatus").textContent, "Passed");
  assert.equal(element("retainedAssessmentSteps").hidden, false);
  assert.equal(element("retainedAssessmentStepList").children[0].textContent, "Step 1 · Launch application · Passed (exit code 0)");
  assert.match(element("retainedAssessmentNextStep").textContent, /function results and coverage/);
  assert.equal(element("retainedAssessmentGuestCleanup").textContent, "Unmeasured");

  nextSnapshot = completedRetainedResult("guest-cleanup-failed", "authenticatedLocalStart", true, [], "incomplete", {
    workflowStatus: "passed", cleanup: { status: "failed" },
  });
  await load();
  assert.equal(element("retainedAssessmentWorkflowStatus").textContent, "Passed");
  assert.equal(element("retainedAssessmentCleanup").textContent, "Verified");
  assert.equal(element("retainedAssessmentGuestCleanup").textContent, "Failed");
  assert.equal(element("resultBadge").textContent, "Needs review");

  loadError = new Error("Retained report rejected");
  await load();
  assert.equal(element("retainedAssessmentOverview").hidden, true);
  assert.equal(element("useAssessmentAsBaseline").disabled, true);
  assert.equal(element("retainedAssessmentGaps").children.length, 0);
  assert.equal(element("retainedAssessmentStepList").children.length, 0);
  assert.match(element("errorRemediation").textContent, /Retained report rejected/);
  assert.equal(element("retainedAssessmentGuestCleanup").textContent, "");

  loadError = null;
  nextSnapshot = { phase: "failed", workflowId: "fourth", error: { summary: "Retained verification failed" } };
  await load();
  assert.equal(element("retainedAssessmentOverview").hidden, true);
  assert.equal(element("resultCard").hidden, true);
  assert.equal(element("errorSummary").textContent, "Retained verification failed");

  nextSnapshot = completedRetainedResult("fifth", "authenticatedLocalStart", true, ["Descendants unmeasured"], "verified");
  element("retainedKind").value = "assessment";
  await load();
  assert.equal(element("retainedAssessmentOverview").hidden, true);
  assert.equal(element("reportMarkdown").textContent, nextSnapshot.result.reportMarkdown);
  assert.equal(element("useAssessmentAsCandidate").disabled, true);
  assert.deepEqual(calls.map(call => call.name), [
    "get_state", "load_generic_installer_report", "load_retained_report", "get_state", "load_generic_installer_report", "load_retained_report", "get_state",
    "load_generic_installer_report", "load_retained_report", "get_state", "load_generic_installer_report", "load_retained_report", "get_state",
    "load_generic_installer_report", "load_retained_report", "load_generic_installer_report", "load_retained_report", "get_state",
    "load_retained_report", "get_state",
  ]);
});

test("reuse of a displayed assessment fills only the selected comparison role", async () => {
  const baselineWorkspace = "C:\\retained\\Ordinary\u202e";
  const candidateWorkspace = "C:\\retained\\Classic";
  const baseline = { runId: "assessment-ordinary", mode: "ordinary", workflowStatus: "passed", cleanupVerified: true };
  const candidate = { runId: "assessment-classic", mode: "classicAppContainer", workflowStatus: "passed", cleanupVerified: true };
  let snapshot = { phase: "idle", workflowId: null };
  let failStateRead = false;
  const { element, calls, load, focused, poll } = await retainedResultsFixture((name, args) => {
    if (name === "get_state") {
      if (failStateRead) throw new Error("State read unavailable");
      return snapshot;
    }
    if (name === "choose_input") {
      assert.equal(args.kind, "workspace");
      return baselineWorkspace;
    }
    if (name === "load_retained_report") {
      const { workspace, runId } = args;
      assert.equal(workspace, runId === baseline.runId ? baselineWorkspace : candidateWorkspace);
      snapshot = completedRetainedResult(runId, "authenticatedLocalStart", true, [], "verified");
      const report = JSON.parse(snapshot.result.reportMarkdown);
      Object.assign(snapshot.result, { workspace, runId, reportMarkdown: JSON.stringify({ ...report, runId }) });
      return;
    }
    assert.equal(name, "compare_retained_assessments");
    assert.deepEqual({ ...args }, {
      baselineWorkspace, baselineRunId: baseline.runId, candidateWorkspace, candidateRunId: candidate.runId,
    });
    return { comparable: true, baseline, candidate, gaps: [] };
  });
  const setSelection = async (runId, workspace) => {
    element("retainedRunId").value = runId;
    if (workspace === undefined) {
      await element("chooseWorkspace").handlers.click();
      assert.equal(element("retainedWorkspace").value, clean(baselineWorkspace));
    } else {
      element("retainedWorkspace").value = workspace;
      element("retainedWorkspace").handlers.input();
    }
    await load();
  };
  await setSelection(baseline.runId);
  element("useAssessmentAsBaseline").handlers.click();
  assert.equal(element("comparisonBaselineWorkspace").value, clean(baselineWorkspace));
  assert.equal(element("comparisonBaselineRunId").value, baseline.runId);
  assert.equal(element("comparisonCandidateRunId").value, "");
  assert.equal(element("compareAssessments").disabled, true);
  assert.equal(element("resultsView").getAttribute("aria-pressed"), "true");
  assert.equal(focused(), element("assessment-comparison-title"));

  await setSelection(candidate.runId, candidateWorkspace);
  assert.equal(element("useAssessmentAsCandidate").disabled, false);
  failStateRead = true;
  await poll();
  assert.equal(element("useAssessmentAsBaseline").disabled, true);
  assert.equal(element("useAssessmentAsCandidate").disabled, true);
  assert.match(element("errorRemediation").textContent, /State read unavailable/);
  element("useAssessmentAsCandidate").handlers.click();
  assert.equal(element("comparisonCandidateRunId").value, "");
  failStateRead = false;
  await poll();
  assert.equal(element("errorCard").hidden, true);
  assert.equal(element("useAssessmentAsCandidate").disabled, false);

  element("useAssessmentAsCandidate").handlers.click();
  assert.equal(element("comparisonCandidateWorkspace").value, candidateWorkspace);
  assert.equal(element("comparisonCandidateRunId").value, candidate.runId);
  assert.equal(element("comparisonBaselineRunId").value, baseline.runId);
  assert.ok(calls.every(call => ["get_state", "choose_input", "load_generic_installer_report", "load_retained_report"].includes(call.name)));
  await element("compareAssessments").handlers.click();
  assert.equal(element("assessmentComparisonResult").hidden, false);
  element("useAssessmentAsCandidate").handlers.click();
  assert.equal(element("assessmentComparisonResult").hidden, true);
  assert.equal(element("assessmentComparisonRuns").children.length, 0);

  element("retainedRunId").value = "different";
  element("retainedRunId").handlers.input();
  assert.equal(element("useAssessmentAsBaseline").disabled, true);
  element("useAssessmentAsBaseline").handlers.click();
  assert.equal(element("comparisonBaselineRunId").value, baseline.runId);
  assert.equal(calls.filter(call => call.name === "compare_retained_assessments").length, 1);
});

test("a refused same-locator retry cannot claim a delayed first load", async () => {
  let snapshot = { phase: "idle", workflowId: null }, failFirstPoll = false;
  const { element, calls, load, poll } = await retainedResultsFixture(name => {
    if (name === "load_retained_report") {
      if (snapshot.phase === "preparing") throw new Error("Wait for the current workflow to finish.");
      snapshot = { phase: "preparing", workflowId: "first" };
      failFirstPoll = true;
    } else if (failFirstPoll) {
      failFirstPoll = false;
      throw new Error("State read unavailable");
    }
    return snapshot;
  });

  await load();
  assert.equal(element("phaseBadge").textContent, "Ready");
  assert.match(element("errorRemediation").textContent, /State read unavailable/);
  await load();
  assert.match(element("errorRemediation").textContent, /Wait for the current workflow to finish/);

  snapshot = completedRetainedResult("first", "authenticatedLocalStart", true, ["Descendants unmeasured"], "verified");
  await poll();
  assert.equal(element("reportMarkdown").textContent, snapshot.result.reportMarkdown);
  assert.equal(element("retainedAssessmentOverview").hidden, true);
  assert.equal(element("useAssessmentAsCandidate").disabled, true);
  assert.match(element("errorRemediation").textContent, /Wait for the current workflow to finish/);
  assert.deepEqual(calls.map(call => call.name), ["get_state", "load_generic_installer_report", "load_retained_report", "get_state", "load_generic_installer_report", "load_retained_report", "get_state"]);
});

test("retained guidance waits for a state read issued after acknowledgement", async () => {
  let reads = 0, acknowledge, resolveEarlierRead, resolveLaterRead;
  const { element, calls, load, poll } = await retainedResultsFixture(name => {
    if (name === "load_retained_report") return new Promise(resolve => { acknowledge = resolve; });
    reads += 1;
    if (reads === 1) return { phase: "idle", workflowId: null };
    if (reads === 2) return new Promise(resolve => { resolveEarlierRead = resolve; });
    return new Promise(resolve => { resolveLaterRead = resolve; });
  });

  const loading = load();
  await new Promise(setImmediate);
  const earlierRead = poll();
  acknowledge();
  await new Promise(setImmediate);
  assert.deepEqual(calls.map(call => call.name), ["get_state", "load_generic_installer_report", "load_retained_report", "get_state"]);

  resolveEarlierRead(completedRetainedResult("older", "incompleteStart", null, []));
  await earlierRead;
  await new Promise(setImmediate);
  assert.equal(element("retainedAssessmentOverview").hidden, true);
  assert.equal(element("useAssessmentAsCandidate").disabled, true);
  assert.equal(reads, 3);

  resolveLaterRead(completedRetainedResult("accepted", "authenticatedLocalStart", true, [], "verified"));
  await loading;
  assert.equal(element("retainedAssessmentOverview").hidden, false);
  assert.equal(element("useAssessmentAsCandidate").disabled, false);
  assert.match(element("retainedAssessmentEvidence").textContent, /authenticated against the local Start/);
});

test("editing a retained selection while it opens revokes reuse even after restoring the fields", async () => {
  let snapshot = { phase: "idle", workflowId: null }, acknowledge;
  const { element, load } = await retainedResultsFixture(name => {
    if (name === "load_retained_report") return new Promise(resolve => { acknowledge = resolve; });
    return snapshot;
  });
  const loading = load();
  await new Promise(setImmediate);
  const workspace = element("retainedWorkspace");
  workspace.value = "C:\\retained\\another";
  workspace.handlers.input();
  workspace.value = retainedWorkspace;
  workspace.handlers.input();
  snapshot = completedRetainedResult("accepted", "authenticatedLocalStart", true, [], "verified");
  acknowledge();
  await loading;
  assert.equal(element("useAssessmentAsCandidate").disabled, true);
  element("useAssessmentAsCandidate").handlers.click();
  assert.equal(element("comparisonCandidateRunId").value, "");
});

test("historical VM MSIX reopens and requests only explicit exact recovery", async () => {
  const elements=new Map();
  const element=id=>{if(!elements.has(id))elements.set(id,{value:"",textContent:"",disabled:false,handlers:{},classList:{toggle(){}},scrollIntoView(){},addEventListener(event,handler){this.handlers[event]=handler;}});return elements.get(id);};
  const calls=[],intervals=[];let snapshot={phase:"idle",workflowId:null};
  const workspace="C:\\retained\\msix", runId="msix-history";
  const context={document:{getElementById:element,querySelector:()=>null,querySelectorAll:()=>[]},window:{AiwOperatorArtifactForm:require("../ui/operator-artifact.js"), AiwDisplay:display,__TAURI__:{core:{invoke:async(name,args)=>{
    calls.push({name,args});
    if(name==="choose_input")return workspace;
    if(name==="load_retained_report") snapshot={phase:"completed",workflowId:"history",result:{outcome:"incomplete",canExportDocument:false}};
    if(name==="recover_msix_worker") snapshot={phase:"running",workflowId:"recovery",progress:"Recovering only the recorded worker"};
    return snapshot;
  }}}},setInterval:callback=>intervals.push(callback)};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"),"utf8"),context);
  await new Promise(setImmediate);
  element("retainedKind").value="msix";element("retainedKind").handlers.change();
  await element("chooseWorkspace").handlers.click();
  assert.equal(calls.find(c=>c.name==="choose_input").args.kind,"workspace");
  element("retainedRunId").value=runId;await element("loadRetained").handlers.click();
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="load_retained_report").args)),{kind:"msix",workspace,runId});
  assert.equal(calls.some(c=>c.name==="recover_msix_worker"),false);
  assert.equal(element("recoverMsix").disabled,false);
  await element("recoverMsix").handlers.click();
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="recover_msix_worker").args)),{workspace,runId});
  assert.equal(element("progressSummary").textContent,snapshot.progress);
  assert.equal(element("recoverMsix").disabled,true);
  assert.equal(element("export").disabled,true);
  assert.ok(!calls.some(c=>/^(prepare_|analyze_package|create_package|submit_approval|start_approved_workflow)/.test(c.name)));
});

test("historical verified transfer restores destination selection after a read-only load", async () => {
  const elements=new Map(),calls=[],intervals=[];
  const element=id=>{if(!elements.has(id))elements.set(id,{value:"",textContent:"",disabled:false,handlers:{},classList:{toggle(){}},scrollIntoView(){},addEventListener(event,handler){this.handlers[event]=handler;}});return elements.get(id);};
  let snapshot={phase:"idle",workflowId:null};
  const context={document:{getElementById:element,querySelector:()=>null,querySelectorAll:()=>[]},window:{AiwOperatorArtifactForm:require("../ui/operator-artifact.js"),AiwDisplay:display,__TAURI__:{core:{invoke:async(name,args)=>{
    calls.push({name,args});
    if(name==="load_retained_report")snapshot={phase:"preparing",workflowId:"history"};
    return snapshot;
  }}}},setInterval:callback=>intervals.push(callback)};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"),"utf8"),context);
  await new Promise(setImmediate);
  element("retainedKind").value="interactive";element("retainedWorkspace").value="C:\\retained\\document";element("retainedRunId").value="document-history";
  await element("loadRetained").handlers.click();
  assert.equal(element("chooseDestination").disabled,true);
  snapshot={phase:"completed",workflowId:"history",result:{outcome:"verified",canExportDocument:true}};
  await intervals.find(callback=>callback.name==="poll")();
  assert.equal(element("chooseDestination").disabled,false);
  assert.equal(element("export").disabled,false);
  element("destination").value="C:\\export\\edited.txt";
  await element("export").handlers.click();
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="export_document").args)),{destination:"C:\\export\\edited.txt"});
  snapshot.result.canExportDocument=false;
  await intervals.find(callback=>callback.name==="poll")();
  assert.equal(element("chooseDestination").disabled,true);
  assert.equal(element("export").disabled,true);
  assert.ok(!calls.some(c=>/^(prepare_|submit_approval|start_approved_workflow)/.test(c.name)));
});

test("review overview stays inert, preserves expanded details, and resets on a new challenge", async () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, {
      value: "", textContent: "", innerHTML: "untouched", open: false, disabled: false, hidden: false, handlers: {},
      classList: { toggle(name, on) { if (name === "hidden") element(id).hidden = on; } },
      scrollIntoView() {}, addEventListener(event, handler) { this.handlers[event] = handler; },
    });
    return elements.get(id);
  };
  const recipe = { schemaVersion: "aiw.dev/admin-bambu-recipe/v0alpha1", executionIdentity: "<img src=x>\u202eexecution", dataLifetime: "Export is explicit", limits: "No printing", runPlan: { trustDeltas: ["Tools read-only; output untrusted"] } };
  let snapshot = { phase: "review", workflowId: "fixed", review: { challengeId: "one", recipeJson: JSON.stringify(recipe), planJson: '{"fixed":true}', approvalJson: "{}", exactConfirmation: "approve exact-hash", planHash: "exact-hash" } };
  const intervals = [], calls = [];
  const context = {
    document: { getElementById: element, querySelector: () => ({ value: "bambu" }), querySelectorAll: () => [] },
    window: { AiwOperatorArtifactForm:require("../ui/operator-artifact.js"), AiwDisplay: display, __TAURI__: { core: { invoke: async (name, args) => { calls.push({ name, args }); return snapshot; } } } },
    setInterval: (callback) => intervals.push(callback),
  };
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"), "utf8"), context);
  await new Promise(setImmediate);
  const poll = intervals.find((callback) => callback.name === "poll");
  assert.equal(element("reviewDetails").open, false);
  assert.equal(element("reviewExecution").textContent, "<img src=x>\\u202eexecution");
  assert.equal(element("reviewExecution").innerHTML, "untouched");
  assert.equal(element("exactConfirmation").textContent, "approve exact-hash");
  element("reviewDetails").open = true;
  element("confirmation").value = "approve exact-hash";
  await poll();
  assert.equal(element("reviewDetails").open, true);
  assert.equal(element("confirmation").value, "approve exact-hash");
  await element("approve").handlers.click();
  const approval = calls.find((call) => call.name === "submit_approval");
  assert.equal(approval.args.confirmation, "approve exact-hash");
  assert.equal(approval.args.challengeId, "one");
  assert.equal(calls.some((call) => call.name === "start_approved_workflow"), false);
  snapshot.review = { ...snapshot.review, challengeId: "two", recipeJson: "{}" };
  await poll();
  assert.equal(element("reviewDetails").open, true);
  assert.equal(element("reviewSummary").hidden, true);
  assert.equal(element("reviewSummaryUnavailable").hidden, false);
  assert.equal(element("reviewExecution").textContent, "");
  assert.equal(element("confirmation").value, "");
  assert.match(element("planJson").textContent, /"fixed": true/);

  for (const [installScope, installTimeoutSeconds, expected, source] of [
    ["machine", 420, /machine installation registration.*eligible executable components/, { packageManifestSha256: "replay" }],
    ["currentUser", 300, /registration for that user only.*no machine registration/, { requestedInstallScope: "machine" }],
  ]) {
    snapshot.review = {
      ...snapshot.review,
      challengeId: installScope,
      recipeJson: JSON.stringify({ ...source, schemaVersion: "aiw.dev/msi-install-review/v0alpha1", installScope, installTimeoutSeconds }),
      approvalJson: JSON.stringify({ trustDeltas: ["Approved <mapping>"] }),
    };
    await poll();
    assert.equal(element("reviewSummary").hidden, false);
    assert.equal(element("reviewSummaryUnavailable").hidden, true);
    assert.equal(element("reviewDetails").open, false);
    assert.match(element("reviewExecution").textContent, /networking blocked.*will not launch/);
    assert.match(element("reviewExecution").textContent, new RegExp(`up to ${installTimeoutSeconds} seconds`));
    assert.match(element("reviewExecution").textContent, expected);
    assert.equal(element("reviewChanges").textContent, "Approved <mapping>");
    assert.match(element("reviewLifetime").textContent, /temporary.*collected evidence stay/);
    assert.equal(element("reviewExecution").innerHTML, "untouched");
    assert.equal(element("exactConfirmation").textContent, "approve exact-hash");
    assert.equal(element("confirmation").value, "");
  }
  for(const [scope,expected] of [[undefined,/as administrator.*fresh offline disposable Sandbox/],["currentUserLocalAppDataPrograms",/fresh ordinary user \(no elevation\)/]]){
    snapshot.review={...snapshot.review,challengeId:"exe-"+scope,recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-install-capture-review/v0alpha1",
      capture:{scope,installerSha256:"a".repeat(64),installerSizeBytes:1024,rootRelativePath:"Vendor\\Application",arguments:["/literal with spaces"],timeoutSeconds:300},
      maxEntries:2048,maxBytes:268435456,downloadMetadataArchived:true}),approvalJson:JSON.stringify({trustDeltas:["Approved mapping"]})};
    await poll();
    assert.equal(element("reviewSummary").hidden,false);
    assert.match(element("reviewExecution").textContent,expected);
    assert.match(element("reviewExecution").textContent,/Exact arguments: \["\/literal with spaces"\]/);
    if(scope){assert.match(element("reviewExecution").textContent,/LocalAppData\\Programs\\Vendor\\Application/);assert.match(element("reviewExecution").textContent,/no elevation fallback.*account deletion must be verified/);}
    else assert.match(element("reviewExecution").textContent,/Program Files\\Vendor\\Application/);
    assert.match(element("reviewExecution").textContent,/metadata is archived on this computer/);
  }
  snapshot.review={...snapshot.review,challengeId:"unknown-exe-scope",recipeJson:JSON.stringify({...JSON.parse(snapshot.review.recipeJson),capture:{...JSON.parse(snapshot.review.recipeJson).capture,scope:"invalid"}})};
  await poll();assert.equal(element("reviewSummary").hidden,true);
  snapshot.review = {...snapshot.review,challengeId:"interactive-msi",recipeJson:JSON.stringify({
    schemaVersion:"aiw.dev/msi-launch-review/v0alpha1",entryPoint:"Vendor\\app.exe",launchMode:"useItMyself",
    installTimeoutSeconds:300,processWaitTimeoutSeconds:30,interactiveSessionSeconds:120,operatorTask:"Try <literal> task"}),
    approvalJson:JSON.stringify({trustDeltas:["Approved mapping"]})};
  await poll();
  assert.equal(element("reviewSummary").hidden,false);
  assert.match(element("reviewExecution").textContent,/fresh disposable Windows Sandbox/);
  assert.match(element("reviewExecution").textContent,/ordinary user, with no arguments: Vendor\\app.exe/);
  assert.match(element("reviewExecution").textContent,/within 120 seconds.*not independently measured.*Try <literal> task/);
  assert.equal(element("reviewExecution").innerHTML,"untouched");
  const artifactRecipe = JSON.parse(snapshot.review.recipeJson);
  artifactRecipe.operatorArtifact={input:{leaf:"source.bin",sizeBytes:7,sha256:"b".repeat(64)},output:{leaf:"result.bin",sizeBytes:3,sha256:"a".repeat(64)}};
  snapshot.review={...snapshot.review,challengeId:"artifact-msi",recipeJson:JSON.stringify(artifactRecipe)};
  await poll();
  assert.match(element("reviewExecution").textContent,/Open the selected input.*source.bin/);
  assert.match(element("reviewExecution").textContent,/Save the expected output.*result.bin/);
  assert.match(element("reviewExecution").textContent,/reference is measured on the host, not separately transferred/);
  assert.equal(element("reviewExecution").innerHTML,"untouched");
  snapshot.review = { ...snapshot.review, challengeId: "invalid-msi", approvalJson: "{}" };
  await poll();
  assert.equal(element("reviewSummary").hidden, true);
  assert.equal(element("reviewDetails").open, true);
  assert.equal(element("reviewLifetime").textContent, "");
});

test("historical Bambu report reopens read-only without authoring or document export", async () => {
  const elements=new Map(),calls=[];
  const element=id=>{if(!elements.has(id))elements.set(id,{value:"",textContent:"",disabled:false,handlers:{},classList:{toggle(){}},scrollIntoView(){},addEventListener(event,handler){this.handlers[event]=handler;}});return elements.get(id);};
  let snapshot={phase:"idle",workflowId:null};
  const context={document:{getElementById:element,querySelector:()=>null,querySelectorAll:()=>[]},window:{AiwOperatorArtifactForm:require("../ui/operator-artifact.js"),AiwDisplay:display,__TAURI__:{core:{invoke:async(name,args)=>{
    calls.push({name,args});
    if(name==="load_retained_report")snapshot={phase:"completed",workflowId:"bambu-history",result:{outcome:"verified",canExportDocument:false}};
    return snapshot;
  }}}},setInterval(){}};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"),"utf8"),context);
  await new Promise(setImmediate);
  element("retainedKind").value="bambu";element("retainedWorkspace").value="C:\\retained\\bambu";element("retainedRunId").value="bambu-history";
  await element("loadRetained").handlers.click();
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="load_retained_report").args)),{kind:"bambu",workspace:"C:\\retained\\bambu",runId:"bambu-history"});
  assert.equal(element("chooseDestination").disabled,true);
  assert.equal(element("export").disabled,true);
  assert.ok(calls.every(c=>["get_state","load_retained_report"].includes(c.name)));
});

test("existing owned paired run fences stale polling and serializes explicit cancellation/recovery", async () => {
  const elements=new Map(),calls=[],intervals=[];
  const element=id=>{if(!elements.has(id))elements.set(id,{value:"",textContent:"",disabled:false,hidden:false,handlers:{},classList:{toggle(name,on){if(name==="hidden") element(id).hidden=on;}},scrollIntoView(){},focus(){},addEventListener(event,handler){this.handlers[event]=handler;}});return elements.get(id);};
  let snapshot={phase:"running",workflowId:"owned-pair",pairedCancelAvailable:true},heldPoll=null;
  const context={document:{getElementById:element,querySelector:()=>null,querySelectorAll:()=>[]},window:{AiwOperatorArtifactForm:require("../ui/operator-artifact.js"),AiwDisplay:display,__TAURI__:{core:{invoke:async(name,args)=>{
    calls.push({name,args});
    if(name==="get_state"){if(heldPoll){const held=heldPoll;heldPoll=null;return held.promise;}return snapshot;}
    if(name==="cancel_paired_workflow")snapshot={phase:"running",workflowId:"owned-pair",pairedCancelRequested:true};
    if(name==="recover_paired_workflow")snapshot={phase:"running",workflowId:"owned-pair",pairedRecoveryRequired:true};
  }}}},setInterval:callback=>intervals.push(callback)};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"),"utf8"),context);
  await new Promise(setImmediate);
  let releasePoll;
  heldPoll={promise:new Promise(resolve=>releasePoll=resolve)};
  const poll=intervals.find(callback=>callback.name==="poll");
  const oldPoll=poll();
  const cancelling=element("cancel").handlers.click();
  element("cancel").handlers.click();
  assert.equal(calls.filter(c=>c.name==="cancel_paired_workflow").length,1);
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="cancel_paired_workflow").args)),{workflowId:"owned-pair"});
  releasePoll({phase:"completed",workflowId:"stale",result:{outcome:"verified",canExportDocument:true}});
  await oldPoll;await cancelling;
  assert.equal(element("export").disabled,true);
  assert.match(element("cancel").textContent,/waiting for cleanup/);
  snapshot={phase:"failed",workflowId:"owned-pair",pairedRecoveryRequired:true};await poll();
  assert.equal(element("prepareAssessment").disabled,true);
  assert.equal(element("recoverPaired").disabled,false);
  assert.equal(calls.some(c=>c.name==="recover_paired_workflow"),false);
  element("recoverPaired").handlers.click();element("recoverPaired").handlers.click();await new Promise(setImmediate);
  assert.equal(calls.filter(c=>c.name==="recover_paired_workflow").length,1);
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="recover_paired_workflow").args)),{workflowId:"owned-pair"});
  snapshot={phase:"completed",workflowId:"owned-pair",pairedCancelRequested:false,pairedRecoveryRequired:false};await poll();
  assert.equal(element("cancel").hidden,true);assert.equal(element("recoverPaired").hidden,true);
  assert.ok(!calls.some(c=>/^(prepare_|submit_approval|start_approved_workflow)/.test(c.name)));
});

test("phase transitions focus their destination without stealing focus on repeated polls", async () => {
  const elements=new Map(),intervals=[];let focused=null,snapshot={phase:"idle",workflowId:null},fail=false,view="workflowView";
  const element=id=>{if(!elements.has(id))elements.set(id,{value:"",textContent:"",disabled:false,handlers:{},classList:{toggle(){}},scrollIntoView(){},focus(){focused=id;},click(){if(id==="workflowView"||id==="resultsView")view=id;},addEventListener(event,handler){this.handlers[event]=handler;}});return elements.get(id);};
  const context={document:{getElementById:element,querySelector:()=>({value:"paired"}),querySelectorAll:()=>[]},window:{AiwOperatorArtifactForm:require("../ui/operator-artifact.js"), AiwDisplay:display,__TAURI__:{core:{invoke:async()=>{if(fail)throw new Error("synthetic failure");return snapshot;}}}},setInterval:callback=>intervals.push(callback)};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/app.js"),"utf8"),context);await new Promise(setImmediate);
  const poll=intervals.find(callback=>callback.name==="poll");
  snapshot={phase:"review",workflowId:"owned",review:{challengeId:"exact",recipeJson:"{}",planJson:"{}",approvalJson:"{}",exactConfirmation:"approve exact"}};
  await poll();assert.equal(focused,"reviewCard");focused="confirmation";await poll();assert.equal(focused,"confirmation");
  snapshot={...snapshot,phase:"approved",startChallengeId:"start"};await poll();assert.equal(focused,"startBox");
  snapshot={...snapshot,phase:"running"};await poll();assert.equal(focused,"progressCard");
  snapshot={phase:"completed",workflowId:"owned",result:{outcome:"incomplete",canExportDocument:false}};await poll();assert.equal(focused,"resultCard");assert.equal(view,"resultsView");
  view="workflowView";focused="assessmentIntakeMode";await poll();assert.equal(view,"workflowView");assert.equal(focused,"assessmentIntakeMode");
  snapshot={...snapshot,workflowId:"another-retained-report"};await poll();assert.equal(view,"resultsView");assert.equal(focused,"resultCard");
  snapshot={phase:"review",workflowId:"new-plan",review:{challengeId:"next",recipeJson:"{}",planJson:"{}",approvalJson:"{}",exactConfirmation:"approve next"}};await poll();
  assert.equal(view,"workflowView");assert.equal(focused,"reviewCard");
  fail=true;await poll();assert.equal(focused,"errorCard");
});

test("owned recovery stays in Workflow and blocked close remains visible across views", async () => {
  const html=fs.readFileSync(require.resolve("../ui/index.html"),"utf8");
  assert.ok(html.indexOf('id="closeWarning"') >= 0);
  assert.ok(html.indexOf('id="closeWarning"') < html.indexOf('id="resultsPanel"'));
  const calls=[];
  let snapshot={phase:"idle",workflowId:null};
  const {element,poll,focused}=await retainedResultsFixture((name)=>{
    calls.push(name);
    assert.equal(name,"get_state");
    return snapshot;
  });
  element("resultsView").click();
  snapshot={phase:"completed",workflowId:"retained-pair",pairedRecoveryRequired:true,result:{outcome:"incomplete",canExportDocument:false}};
  await poll();
  assert.equal(element("resultsView").getAttribute("aria-pressed"),"false");
  assert.equal(element("recoverPaired").hidden,false);
  assert.equal(element("recoverPaired").disabled,false);
  assert.equal(focused(),element("progressCard"));
  assert.equal(element("resultCard").hidden,false); // still available read-only
  element("resultsView").click();
  await poll();
  assert.equal(element("resultsView").getAttribute("aria-pressed"),"true");
  snapshot={...snapshot,closeRefused:true};
  await poll();
  assert.equal(element("resultsView").getAttribute("aria-pressed"),"true");
  assert.equal(element("closeWarning").hidden,false);
  assert.equal(focused(),element("closeWarning"));
  snapshot={...snapshot,closeRefused:false,pairedRecoveryRequired:false};
  await poll();
  assert.equal(element("closeWarning").hidden,true);
  assert.equal(element("recoverPaired").hidden,true);
  assert.equal(element("resultsView").getAttribute("aria-pressed"),"true");
  snapshot={...snapshot,pairedRecoveryRequired:true};
  await poll(); // backend can settle the worker without a distinct phase or run ID
  assert.equal(element("resultsView").getAttribute("aria-pressed"),"false");
  assert.equal(focused(),element("progressCard"));
  assert.ok(calls.length>=6 && calls.every(name=>name==="get_state"));
});

test("View install results rechecks only the completed MSI selection and refuses stale evidence", async () => {
  const workspace = "C:\\evidence\\install", project = "C:\\inputs\\install.jsn";
  const guestAgentSha256 = "a".repeat(64), receiptSha256 = "b".repeat(64), evidenceRootHash = "c".repeat(64);
  const result = { outcome: "verified", runId: "msi-install-10", workspace,
    msiDiscovery: { project, guestAgentSha256, receiptSha256, evidenceRootHash } };
  const completed = { phase: "completed", workflowId: "first", result };
  let snapshot = completed, response, pending;
  const { element, calls, poll } = await retainedResultsFixture(async (name, args) => {
    if (name === "get_state") return snapshot;
    assert.equal(name, "load_msi_install_discovery");
    assert.deepEqual({ ...args }, { workspace, project, runId: result.runId, guestAgentSha256 });
    return pending ?? response;
  });
  const open = element("viewInstallResults");
  const report = { runId: result.runId, receiptSha256, evidenceRootHash, recordedCleanupVerified: true,
    discovery: { beforeInstall: { status: "notRegistered" }, afterInstall: { status: "installed" }, candidates: [], candidateScanComplete: true } };
  assert.equal(open.hidden, false);
  response = report;
  await open.handlers.click();
  assert.equal(element("msiDiscoveryResult").hidden, false);
  assert.equal(element("reviewedMsiProject").value, project);
  assert.equal(element("reviewedMsiStatus").textContent, "Retained install discovery verified.");
  response = { ...report, receiptSha256: "d".repeat(64) };
  await open.handlers.click();
  assert.equal(element("msiDiscoveryResult").hidden, true);
  assert.match(element("reviewedMsiStatus").textContent, /no longer matches/);
  let finish;
  pending = new Promise(resolve => { finish = resolve; });
  const flight = open.handlers.click();
  snapshot = { phase: "cancelled", workflowId: "second", result: { ...result, outcome: "notRun" } };
  await poll();
  finish(report);
  await flight;
  assert.equal(element("msiDiscoveryResult").hidden, true);
  assert.match(element("reviewedMsiStatus").textContent, /workflow changed/);
  for (const replacement of [snapshot, { ...completed, phase: "failed" },
    { ...completed, result: { ...result, msiDiscovery: undefined } }]) {
    snapshot = replacement;
    await poll();
    assert.equal(open.hidden, true);
    await open.handlers.click();
  }
  assert.equal(calls.filter(c => c.name === "load_msi_install_discovery").length, 3);
  assert.ok(calls.every(c => ["get_state", "load_msi_install_discovery"].includes(c.name)));
});
test("basic portable check uses the explicit session evidence parent and keeps a deliberate replacement",async()=>{
  const sha="a".repeat(64),agent="C:\\agent.exe",folder="C:\\Portable",shared="C:\\Evidence",local="D:\\LocalEvidence";
  let selectedFolder=shared;
  const {element,calls}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return {phase:"idle"};
    if(name==="choose_input")return args.kind==="assessment-agent"?agent:selectedFolder;
    if(name==="inspect_portable_executables")return {manifestSha256:sha,executables:["control.exe"],architectures:{"control.exe":"x64"}};
    if(name==="save_basic_portable_check")return {project:args.destination+"\\draft\\project.json",settings:args.destination+"\\draft\\settings.json"};
    if(name==="preview_application_assessment")return {applicationDisplayName:"Portable check",compiled:{steps:[],settings:{},inputs:[],assertions:[],mode:"ordinary",semanticSha256:sha},blockers:[]};
    if(name==="prepare_application_assessment")return null;
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click(),set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  await click("chooseSessionGuestAgent");await click("chooseSessionEvidenceParent");set("sessionGuestAgentSha256",sha);set("sessionOperator","Admin");await click("applyAssessmentSessionSetup");
  selectedFolder=folder;set("assessmentIntakeMode","portable","change");await click("chooseAssessmentFolder");await click("inspectPortable");set("portableEntry","control.exe","change");set("portableCheckKind","basic","change");set("portableMode","ordinary","change");
  assert.equal(element("assessmentEvidenceField").hidden,false);
  assert.equal(element("assessmentEvidence").value,shared);assert.match(element("savePortableCheck").textContent,/^Save check/);
  const pickCount=()=>calls.filter(c=>c.name==="choose_input").length;
  let before=pickCount();await click("savePortableCheck");assert.equal(pickCount(),before);
  const preparedInputs=()=>[element("assessmentAgent").value,element("assessmentAgentSha256").value,element("assessmentEvidence").value,element("assessmentOperator").value];
  const priorInputs=preparedInputs(),priorProject=element("assessmentProject").value;
  assert.equal(element("assessmentPreviewResult").hidden,false);
  set("portableCheckKind","package","change");
  assert.equal(element("assessmentPreviewResult").hidden,true);assert.equal(element("assessmentPreparation").hidden,true);
  assert.equal(element("assessmentEvidenceField").hidden,true);assert.equal(element("prepareAssessment").disabled,true);
  const beforeNoRun=calls.length;await click("prepareAssessment");await click("savePortableCheck");await click("previewAssessment");await click("chooseAssessmentAgent");await click("chooseAssessmentEvidence");
  assert.equal(calls.length,beforeNoRun);assert.deepEqual(preparedInputs(),priorInputs);
  set("portableCheckKind","basic","change");
  assert.equal(element("assessmentPreviewResult").hidden,false);assert.equal(element("assessmentPreparation").hidden,false);
  assert.equal(element("assessmentProject").value,priorProject);assert.deepEqual(preparedInputs(),priorInputs);
  assert.equal(element("prepareAssessment").disabled,false);
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="save_basic_portable_check").args)),{source:folder,kind:"folder",manifestSha256:sha,entry:"control.exe",mode:"ordinary",destination:shared});
  await click("prepareAssessment");
  const prepared=calls.find(c=>c.name==="prepare_application_assessment").args;assert.equal(prepared.evidenceParent,shared);assert.equal(prepared.operator,"Admin");assert.equal(prepared.guestAgentSha256,sha);
  selectedFolder=local;await click("chooseAssessmentEvidence");before=pickCount();await click("savePortableCheck");assert.equal(pickCount(),before);
  assert.equal(calls.filter(c=>c.name==="save_basic_portable_check").at(-1).args.destination,local);
  await click("clearAssessmentSessionSetup");assert.equal(element("assessmentEvidence").value,local);assert.equal(element("assessmentAgentSha256").value,"");
  assert.ok(!calls.some(c=>c.name.includes("approval")||c.name.startsWith("start_")));
});
test("guided portable intake binds a deliberate entry to inspected bytes and reuses normal preview", async () => {
  const sha = "a".repeat(64), folder="C:\\Portable", destination="C:\\Evidence";
  let modified = false;
  const {element,calls} = await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return {phase:"idle"};
    if(name==="choose_input")return {workspace:folder,evidence:destination}[args.kind];
    if(name==="inspect_portable_executables")return {manifestSha256:sha,executables:["main.exe","tools/other.exe"],architectures:{"main.exe":"x64","tools/other.exe":"x64"}};
    if(name==="save_basic_portable_check"){
      assert.deepEqual({...args},{source:folder,kind:"folder",manifestSha256:sha,entry:"tools/other.exe",mode:"classicAppContainer",destination});
      if(modified)throw new Error("The application changed.");
      return {project:destination+"\\draft\\project.json",settings:destination+"\\draft\\settings.json"};
    }
    assert.equal(name,"preview_application_assessment");
    assert.equal(args.source,folder);assert.equal(args.project,destination+"\\draft\\project.json");
    return {applicationDisplayName:"Portable check",compiled:{steps:[],settings:{},inputs:[],assertions:[],mode:"classicAppContainer",semanticSha256:sha},blockers:[]};
  });
  const change=async(id,v)=>{element(id).value=v;await element(id).handlers.change();};
  const click=id=>element(id).handlers.click();
  await change("assessmentIntakeMode","portable"); await click("chooseAssessmentFolder"); await click("inspectPortable");
  assert.equal(element("savePortableCheck").disabled,true);assert.equal(element("portableEntry").value,"");
  await change("portableEntry","tools/other.exe");await change("portableMode","classicAppContainer");
  await click("savePortableCheck");
  assert.equal(element("assessmentEvidence").value,destination);assert.equal(element("assessmentPreparation").hidden,false);
  modified=true;await click("savePortableCheck");assert.equal(element("assessmentPreparation").hidden,true);
  assert.match(element("assessmentPreviewStatus").textContent,/changed/i);
  await change("assessmentIntakeMode","authored");assert.equal(element("assessmentSource").value,"");assert.equal(element("previewAssessment").disabled,true);
  assert.ok(!calls.some(({name})=>name.includes("prepare_")||name.includes("approval")||name.includes("start_")));
});

test("verified MSI discovery prepares a basic or operator-use test with exact source and separate approval", async () => {
  const pin = "a".repeat(64), receipt = "b".repeat(64), evidence = "c".repeat(64);
  const candidate = { relativePath: "Vendor\\app.exe", componentCode: "{GUID}", sizeBytes: 3, sha256: pin };
  const selected = { workspace:"C:\\runs\\source", "assessment-project":"C:\\install.json" };
  let snapshot = { phase:"idle" }, refuse = false, artifactFile = null;
  const {element,calls,poll} = await retainedResultsFixture((name,args) => {
    if (name === "get_state") return snapshot;
    if (name === "choose_input") return args.kind === "assessment-input" ? artifactFile : selected[args.kind];
    if (name === "load_msi_install_discovery") {
      if (refuse) throw new Error("Stale result");
      return {runId:"source",installerSha256:pin,recordedCleanupVerified:true,
        receiptSha256:receipt,evidenceRootHash:evidence,
        discovery:{productCode:"{GUID}",beforeInstall:{status:"notRegistered"},afterInstall:{status:"installed"},
          candidateScanComplete:true,candidates:[candidate]}};
    }
    assert.equal(name,"prepare_reviewed_msi_launch");
  });
  const click = id => element(id).handlers.click();
  const set = (id,value) => {element(id).value=value;element(id).handlers.input();};
  await click("chooseReviewedMsiWorkspace"); await click("chooseReviewedMsiProject");
  set("reviewedMsiRunId","source"); set("reviewedMsiGuestHash",pin);
  assert.equal(element("prepareMsiTest").disabled,true);
  await click("openMsiDiscovery");
  set("msiExportEntry",candidate.relativePath); set("msiTestOperator","operator");
  assert.equal(element("msiTestMode").value,"openAndClose");
  assert.equal(element("prepareMsiTest").disabled,false);
  await click("prepareMsiTest");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.filter(c=>c.name==="prepare_reviewed_msi_launch").at(-1).args.inputs)),{
    workspace:selected.workspace,runId:"source",project:selected["assessment-project"],guestAgentSha256:pin,
    receiptSha256:receipt,evidenceRootHash:evidence,entryPoint:candidate.relativePath,check:{type:"openAndClose"},operator:"operator"
  });
  set("msiTestMode","useItMyself");
  assert.equal(element("msiTestInteractive").hidden,false);
  assert.equal(element("prepareMsiTest").disabled,true);
  set("msiTestTask","Inspect menus <literal>"); set("msiTestMinutes","0.25");
  assert.equal(element("prepareMsiTest").disabled,true);
  set("msiTestMinutes","2");
  assert.equal(element("prepareMsiTest").disabled,false);
  await click("prepareMsiTest");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.filter(c=>c.name==="prepare_reviewed_msi_launch").at(-1).args.inputs.check)),
    {type:"useItMyself",timeoutSeconds:120,task:"Inspect menus <literal>"});
  element("msiTestArtifactEnabled").checked=true; element("msiTestArtifactEnabled").handlers.input();
  assert.equal(element("prepareMsiTest").disabled,true);
  artifactFile="C:\\Reference\\result.bin";
  await click("chooseMsiTestArtifactReference");
  assert.equal(element("msiTestArtifactLeaf").value,"result.bin");
  assert.equal(element("prepareMsiTest").disabled,false);
  artifactFile="C:\\Inputs\\input.bin";
  await click("chooseMsiTestArtifactInput");
  await click("prepareMsiTest");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.filter(c=>c.name==="prepare_reviewed_msi_launch").at(-1).args.inputs.artifact)),
    {input:"C:\\Inputs\\input.bin",expectedReference:"C:\\Reference\\result.bin",outputLeaf:"result.bin"});
  await click("clearMsiTestArtifactInput");
  await click("prepareMsiTest");
  assert.equal(calls.filter(c=>c.name==="prepare_reviewed_msi_launch").at(-1).args.inputs.artifact.input,null);
  assert.equal(calls.filter(c=>["submit_approval","start_approved_workflow","export_reviewed_msi_package"].includes(c.name)).length,0);
  snapshot={phase:"idle",pairedRecoveryRequired:true}; await poll();
  assert.equal(element("prepareMsiTest").disabled,true);
  snapshot={phase:"idle"}; await poll();
  assert.equal(element("prepareMsiTest").disabled,false);
  refuse=true; await click("openMsiDiscovery");
  assert.equal(element("prepareMsiTest").disabled,true);
});
test("portable Use it myself prepares the selected restricted operator session without CLI JSON or Start", async () => {
  const source="C:\\apps\\portable", pin="ab".repeat(32), agent="C:\\tools\\agent.exe", evidence="C:\\evidence";
  let snapshot={phase:"idle"};
  const {element,calls}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {workspace:source,"assessment-agent":agent,evidence}[args.kind];
    if(name==="inspect_portable_executables")return {manifestSha256:pin,executables:["app.exe"],architectures:{"app.exe":"x64"}};
    assert.equal(name,"prepare_portable_operator_session");
    assert.deepEqual({...args},{source,kind:"folder",manifestSha256:pin,entry:"app.exe",seconds:120,task:"Use the application",mode:"classicAppContainer",guestAgent:agent,guestAgentSha256:pin,evidenceParent:evidence,operator:"Lab Admin"});
    snapshot={phase:"preparing",workflowId:"owned"};
    return null;
  });
  const change=(id,v,event="change")=>{element(id).value=v;element(id).handlers[event]();};
  const click=id=>element(id).handlers.click();
  change("assessmentIntakeMode","portable");await click("chooseAssessmentFolder");await click("inspectPortable");
  change("portableEntry","app.exe");change("portableMode","classicAppContainer");change("portableCheckKind","operator");
  change("portableOperatorSeconds","120","input");change("portableOperatorTask","Use the application","input");
  assert.equal(element("portableRunAs").hidden,false);assert.equal(element("portableMode").disabled,false);assert.equal(element("savePortableCheck").hidden,true);
  assert.equal(element("assessmentPreparation").hidden,false);
  await click("chooseAssessmentAgent");await click("chooseAssessmentEvidence");
  change("assessmentAgentSha256",pin,"input");change("assessmentOperator","Lab Admin","input");
  assert.equal(element("prepareAssessment").disabled,false);
  change("portableOperatorSeconds","601","input");assert.equal(element("prepareAssessment").disabled,true);
  change("portableOperatorSeconds","120","input");await click("prepareAssessment");
  assert.equal(calls.filter(c=>c.name==="prepare_portable_operator_session").length,1);
  assert.ok(!calls.some(c=>["save_basic_portable_check","preview_application_assessment","prepare_application_assessment","submit_approval","start_approved_workflow"].includes(c.name)));
});

test("portable operator file task requires a reference, stages only selected inputs and shows exact reviewed instructions", async () => {
  const source="C:\\apps\\portable", pin="ab".repeat(32), agent="C:\\tools\\agent.exe", evidence="C:\\evidence";
  const input="C:\\examples\\input.txt", reference="C:\\examples\\expected.txt";
  let snapshot={phase:"idle"}, selected=[input,reference], sent;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return args.kind==="assessment-input" ? selected.shift() : {workspace:source,"assessment-agent":agent,evidence}[args.kind];
    if(name==="inspect_portable_executables")return {manifestSha256:pin,executables:["app.exe"],architectures:{"app.exe":"x64"}};
    assert.equal(name,"prepare_portable_operator_session"); sent=args;
    snapshot={phase:"preparing",workflowId:"measured"};return null;
  });
  const change=(id,v,event="change")=>{element(id).value=v;element(id).handlers[event]();};
  const click=id=>element(id).handlers.click();
  change("assessmentIntakeMode","portable");await click("chooseAssessmentFolder");await click("inspectPortable");
  change("portableEntry","app.exe");change("portableMode","classicAppContainer");change("portableCheckKind","operator");
  change("portableOperatorSeconds","120","input");change("portableOperatorTask","Save the reviewed example","input");
  await click("chooseAssessmentAgent");await click("chooseAssessmentEvidence");
  change("assessmentAgentSha256",pin,"input");change("assessmentOperator","Lab Admin","input");
  element("portableArtifactEnabled").checked=true;element("portableArtifactEnabled").handlers.input();
  assert.equal(element("portableArtifactPanel").hidden,false);assert.equal(element("prepareAssessment").disabled,true);
  await click("choosePortableArtifactInput");assert.equal(element("prepareAssessment").disabled,true);
  await click("choosePortableArtifactReference");assert.equal(element("portableArtifactLeaf").value,"expected.txt");
  change("portableArtifactLeaf","saved.txt","input");assert.equal(element("prepareAssessment").disabled,false);
  change("portableCheckKind","package");
  assert.equal(element("portableOperatorFields").hidden,true);assert.equal(element("portableArtifactPanel").hidden,true);
  assert.equal(element("portableStateEnabled").disabled,true);assert.equal(element("choosePortableArtifactInput").disabled,true);
  assert.equal(element("assessmentPreparation").hidden,true);assert.equal(element("prepareAssessment").disabled,true);
  assert.equal(element("portableModeLabel").textContent,"Package intent");
  change("portableCheckKind","operator");
  assert.equal(element("portableOperatorFields").hidden,false);assert.equal(element("portableArtifactPanel").hidden,false);
  assert.equal(element("portableOperatorTask").value,"Save the reviewed example");assert.equal(element("portableArtifactLeaf").value,"saved.txt");
  assert.equal(element("assessmentAgentSha256").value,pin);assert.equal(element("assessmentOperator").value,"Lab Admin");
  assert.equal(element("prepareAssessment").disabled,false);
  await click("prepareAssessment");
  assert.deepEqual({...sent.artifact},{input,expectedReference:reference,outputLeaf:"saved.txt"});
  const reviewed={input:{leaf:"input.txt",sizeBytes:3,sha256:pin},output:{leaf:"saved.txt",sizeBytes:4,sha256:"c".repeat(64)}};
  snapshot={phase:"review",workflowId:"measured",review:{challengeId:"review",exactConfirmation:"approve hash",
    recipeJson:JSON.stringify({schemaVersion:"aiw.dev/portable-operator-session-review/v0alpha1",session:{path:"app.exe",mode:"classicAppContainer",windowWaitSeconds:30,operatorSessionSeconds:120,operatorArtifact:reviewed},operatorTask:"Save the reviewed example",artifactGuestRoot:"C:\\AIW\\Assessment\\Work\\AIW\\Scenario"}),
    approvalJson:JSON.stringify({trustDeltas:["exact measured file"]})}};
  await poll();
  assert.match(element("reviewExecution").textContent,/AIW\\Assessment\\Work\\AIW\\Scenario\\input.txt/);
  assert.match(element("reviewExecution").textContent,/AIW\\Assessment\\Work\\AIW\\Scenario\\saved.txt/);
  assert.match(element("reviewExecution").textContent,/reference is measured on the host, not separately transferred/);
  assert.ok(!element("reviewExecution").textContent.includes(reference));
  assert.ok(!calls.some(c=>["submit_approval","start_approved_workflow"].includes(c.name)));
});

test("portable operator repeat carries only verified locator into fresh preparation and compares opposite actual modes", async () => {
  const baseline={runId:"ordinary",workspace:"C:\\evidence\\ordinary\\run",mode:"ordinary",workflowStatus:"passed",cleanupVerified:true,observedDetail:"Ordinary root token observed"};
  const candidate={runId:"restricted",workspace:"C:\\evidence\\restricted\\run",mode:"classicAppContainer",workflowStatus:"passed",cleanupVerified:true,observedDetail:"AppContainer root token observed"};
  const result=run=>({phase:"completed",workflowId:run.runId,result:{outcome:"verified",runId:run.runId,workspace:run.workspace,liveGenericAssessment:true,portableOperatorMode:run.mode,reportMarkdown:JSON.stringify({schemaVersion:run.mode==="ordinary"?"aiw.dev/wsb-portable-operator-session-report/v1":"aiw.dev/wsb-portable-operator-session-report/v2"})}});
  let snapshot={phase:"idle"}, comparable=true, measuredFileCheck=false;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return args.kind==="assessment-agent"?"C:\\agent.exe":"C:\\evidence";
    if(name==="repeat_portable_operator"){
      assert.deepEqual({...args},{workspace:baseline.workspace,runId:baseline.runId,operator:"Lab Admin"});
      snapshot={phase:"preparing",workflowId:"fresh"};return null;
    }
    assert.equal(name,"compare_retained_assessments");
    assert.deepEqual({...args},{baselineWorkspace:baseline.workspace,baselineRunId:baseline.runId,candidateWorkspace:candidate.workspace,candidateRunId:candidate.runId});
    return {comparable,comparisonKind:"portableOperator",measuredFileCheck,baseline,candidate,gaps:[comparable?"Operator task not independently measured.":"Ordinary baseline incomplete."]};
  });
  await element("chooseSessionGuestAgent").handlers.click();await element("chooseSessionEvidenceParent").handlers.click();
  element("sessionGuestAgentSha256").value="a".repeat(64);element("sessionGuestAgentSha256").handlers.input();
  element("sessionOperator").value="Lab Admin";element("sessionOperator").handlers.input();await element("applyAssessmentSessionSetup").handlers.click();
  snapshot=result(baseline);await poll();
  assert.equal(element("portableOperatorRepeat").hidden,false);
  assert.equal(element("useAssessmentAsBaseline").disabled,false);
  assert.equal(element("useAssessmentAsCandidate").disabled,true);
  assert.equal(element("repeatPortableOperatorIdentity").value,"Lab Admin");
  assert.equal(element("repeatPortableOperator").disabled,false);
  await element("repeatPortableOperator").handlers.click();
  assert.equal(calls.filter(c=>c.name==="repeat_portable_operator").length,1);
  assert.equal(element("comparisonBaselineRunId").value,baseline.runId);
  snapshot=result(candidate);await poll();
  assert.equal(element("useAssessmentAsBaseline").disabled,true);
  assert.equal(element("useAssessmentAsCandidate").disabled,false);
  element("useAssessmentAsCandidate").handlers.click();
  await element("compareAssessments").handlers.click();
  assert.match(element("assessmentComparisonStatus").textContent,/same reviewed portable task/);
  assert.match(element("assessmentComparisonRuns").children[1].children[3].textContent,/AppContainer root token/);
  measuredFileCheck=true;await element("compareAssessments").handlers.click();
  assert.match(element("assessmentComparisonStatus").textContent,/same reviewed saved-file check/);
  comparable=false;await element("compareAssessments").handlers.click();
  assert.match(element("assessmentComparisonStatus").textContent,/^Inconclusive/);
  assert.equal(element("assessmentComparisonRuns").children.length,2);
  assert.match(element("assessmentComparisonGaps").children[0].textContent,/baseline incomplete/);
  assert.ok(!calls.some(c=>["submit_approval","start_approved_workflow"].includes(c.name)));
});

test("settled portable operator Results export only the retained locator and open existing unsigned MSIX review", async () => {
  const previous={runId:"restricted",workspace:"C:\\evidence\\restricted\\run",mode:"classicAppContainer"};
  const outputParent="C:\\packages", packageId="test-source", pin="a".repeat(64), pkg=outputParent+"\\"+packageId;
  const result=run=>({phase:"completed",workflowId:run.runId,result:{outcome:"verified",runId:run.runId,workspace:run.workspace,liveGenericAssessment:true,portableOperatorMode:run.mode,reportMarkdown:JSON.stringify({schemaVersion:"aiw.dev/wsb-portable-operator-session-report/v2"})}});
  let snapshot={phase:"idle"}, cancelled=true, refusal=false;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input"){
      assert.equal(args.kind,"package-output");return cancelled?null:outputParent;
    }
    if(name==="export_operator_packaging_source"){
      assert.deepEqual({...args},{workspace:previous.workspace,runId:previous.runId,outputParent,packageId});
      if(refusal)throw new Error("retained source drift");
      return {package:pkg,packageManifestSha256:pin};
    }
    assert.equal(name,"review_replay_packages");
    assert.deepEqual({...args},{candidate:pkg,baseline:null});
    return {packageManifestSha256:pin,scenarioId:"basic",mode:"classicAppContainer",steps:[{type:"launch",relativePath:"payload.exe",argumentCount:0}],inputs:[],expectedOutputs:[]};
  }, true);
  assert.equal(element("portableOperatorPackaging").hidden,true);
  snapshot=result(previous);await poll();
  assert.equal(element("portableOperatorPackaging").hidden,false);
  element("portableOperatorPackageId").value=packageId;element("portableOperatorPackageId").handlers.input();
  assert.equal(element("exportOperatorPackagingSource").disabled,false);
  await element("exportOperatorPackagingSource").handlers.click();
  assert.equal(calls.filter(c=>c.name==="export_operator_packaging_source").length,0);
  cancelled=false;refusal=true;
  await element("exportOperatorPackagingSource").handlers.click();
  assert.match(element("portableOperatorPackageStatus").textContent,/retained source drift/);
  assert.equal(calls.filter(c=>c.name==="review_replay_packages").length,0);
  refusal=false;await element("exportOperatorPackagingSource").handlers.click();
  assert.equal(element("replayCandidate").value,pkg);
  assert.equal(element("replayExpectedHash").value,pin);
  assert.equal(element("msixBridge").open,true);
  assert.equal(element("msixPackageMode").value,"AppContainer");
  assert.equal(element("buildMsix").disabled,true);
  assert.equal(calls.filter(c=>c.name==="review_replay_packages").length,1);
  assert.ok(!calls.some(c=>/approve|start|prepare_|build_|review_portable_msix/.test(c.name)));
});

test("verified portable saved-file task is offered explicitly for matching signed Test Package without reselecting files",async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),sourcePin="d".repeat(64),planPin="e".repeat(64),unsignedPin="1".repeat(64),contentPin="2".repeat(64),signedPin="3".repeat(64),requestPin="4".repeat(64);
  const workspace="C:\evidence\prior\run",runId="prior-saved-task",source="C:\packages\candidate",output="C:\packages\control.msix",signed="C:\packages\signed.msix",worker="12345678-1234-4321-8765-012345abcdef";
  const file={leaf:"sample.txt",sha256:"5".repeat(64),sizeBytes:7},expected={leaf:"result.txt",sha256:"6".repeat(64),sizeBytes:11};
  const operatorUse={task:"Open the sample and save the edited file",timeoutSeconds:120};
  const locator={workspace,runId,receiptSha256:receipt,evidenceRootHash:evidence};
  let snapshot={phase:"idle"},selection=output,signedPair=null,wrong=null,priorInput=file;
  const report=()=>({schemaVersion:"aiw.dev/wsb-portable-operator-session-report/v3",runId,evidenceStatus:"receiptBound",recordedCleanupVerified:true,recordedOutcome:"insufficientEvidence",receiptSha256:receipt,evidenceRootHash:wrong==="priorMissing"?null:evidence,
    sourceManifestSha256:sourcePin,requestedTask:operatorUse.task,requestedUseSeconds:operatorUse.timeoutSeconds,requestedWindowWaitSeconds:45,requestedArtifact:{input:priorInput,output:expected}});
  const prior=()=>({phase:"completed",workflowId:"retained",result:{outcome:"verified",runId,workspace,liveGenericAssessment:true,portableOperatorMode:"ordinary",reportMarkdown:JSON.stringify(report())}});
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return args.kind==="package-output"?"C:\packages":selection;
    if(name==="export_operator_packaging_source"){assert.deepEqual({...args},{workspace,runId,outputParent:"C:\packages",packageId:"candidate"});return {package:source,packageManifestSha256:pin};}
    if(name==="review_replay_packages")return {packageManifestSha256:pin,scenarioId:"basic",mode:"ordinary",steps:[{type:"launch",relativePath:"control.exe",argumentCount:0}]};
    if(name==="review_portable_msix")return {status:"review",planSha256:planPin,makeAppxVersion:"10.0.28000.3231",plan:{...args.request,sourcePackage:source,sourcePackageSha256:wrong==="differentSource"?"7".repeat(64):pin,fullTrust:true,payload:[{}]}};
    if(name==="build_portable_msix")return {status:"pre-sign candidate",planSha256:planPin,signed:false,path:output,sha256:unsignedPin,contentSha256:contentPin};
    if(name==="save_portable_msix_receipts"){signedPair=args.receipts;return "C:\packages\receipts.json";}
    if(name==="load_portable_msix_receipts")return signedPair;
    if(name==="verify_signed_portable_msix")return {status:"verified signed candidate",verified:true,planSha256:planPin,unsignedSha256:unsignedPin,contentSha256:contentPin,signedSha256:signedPin,packageName:"Example.Control",version:"1.0.0.0",publisher:"CN=Lab"};
    if(name==="export_signed_msix_test"){
      assert.equal(args.workerId,worker);assert.equal(args.expectedSignedSha256,signedPin);
      if(!args.retainedTask){assert.equal(args.operatorUse?.task,"My locally entered task");return {folder:"C:\packages\manual-test",requestSha256:requestPin,signedSha256:signedPin,workerId:worker,packageName:"Example.Control",fullTrust:true,operatorUse:args.operatorUse};}
      assert.deepEqual(JSON.parse(JSON.stringify(args.retainedTask)),locator);assert.equal(args.operatorUse,null);assert.equal(args.artifact,undefined);
      if(wrong==="backendRefusal")throw new Error("retained task or package source changed");
      return {folder:"C:\packages\new-test",requestSha256:requestPin,signedSha256:signedPin,workerId:worker,packageName:"Example.Control",fullTrust:true,operatorUse,
        operatorArtifact:{input:priorInput,output:wrong==="returnedHash"?{...expected,sha256:pin}:expected},operatorArtifactDataSubpath:"LocalState\\AIW\\Scenario",
        ...(wrong==="returnedLocator"?{}:{retainedTask:{runId,receiptSha256:receipt,evidenceRootHash:evidence,sourceManifestSha256:sourcePin,priorWindowWaitSeconds:45}})};
    }
    throw new Error("Unexpected "+name);
  },true);
  const click=id=>element(id).handlers.click();
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  const optIn=checked=>{element("msixReuseRetainedTask").checked=checked;element("msixReuseRetainedTask").handlers.input();};
  async function verifyExport(){
    snapshot=prior();await poll();set("portableOperatorPackageId","candidate");await click("exportOperatorPackagingSource");
    assert.equal(element("msixBridge").open,true);assert.equal(element("msixRetainedTaskPanel").hidden,true);
    set("msixExecutable","control.exe");set("msixName","Example.Control");set("msixPublisher","CN=Lab");selection=output;await click("chooseMsixOutput");
    await click("reviewMsix");await click("buildMsix");await click("saveBuiltMsixReceipts");selection=signed;await click("chooseSignedMsixCopy");await click("verifySignedMsix");
  }
  await verifyExport();
  assert.equal(element("msixRetainedTaskPanel").hidden,false);assert.equal(element("msixReuseRetainedTask").checked,false);
  assert.match(element("msixRetainedTaskPreview").textContent,/Prior window wait: 45s; signed worker window wait: 30s/);
  assert.match(element("msixRetainedTaskPreview").textContent,/sample.txt \(7 bytes, SHA-256/);assert.match(element("msixRetainedTaskPreview").textContent,/result.txt \(11 bytes, SHA-256/);
  set("msixTestMode","operator","change");set("msixTestOperatorSeconds","90");set("msixTestOperatorTask","My locally entered task");
  const count=calls.length;optIn(true);assert.equal(calls.length,count);assert.equal(element("prepareMsixTestPackage").disabled,true);assert.equal(element("msixTestOperatorFields").hidden,true);
  optIn(false);assert.equal(element("msixTestOperatorTask").value,"My locally entered task");assert.equal(element("msixTestOperatorSeconds").value,"90");assert.equal(element("msixTestOperatorFields").hidden,false);
  set("msixTestWorkerId",worker);assert.equal(element("prepareMsixTestPackage").disabled,false);
  await click("prepareMsixTestPackage");assert.match(element("msixTestPackageTask").textContent,/My locally entered task/);
  optIn(true);const picks=calls.filter(c=>c.name==="choose_input").length;await click("prepareMsixTestPackage");
  assert.equal(calls.filter(c=>c.name==="choose_input").length,picks);
  assert.match(element("msixTestPackageTask").textContent,/verified matching application source lineage/);assert.match(element("msixTestPackageTask").textContent,/Different execution context; no compatibility or isolation equivalence/);
  assert.match(element("msixTestPackageTask").textContent,/Save result.txt/);assert.match(element("msixTestPackageStatus").textContent,/No installation or execution/);
  for(const invalid of ["returnedHash","returnedLocator","backendRefusal"]){wrong=invalid;await click("prepareMsixTestPackage");assert.equal(element("msixTestPackageHandoff").hidden,true);}
  wrong=null;selection=signed;await click("chooseSignedMsixCopy");assert.equal(element("msixReuseRetainedTask").checked,false);await click("verifySignedMsix");
  assert.equal(element("msixRetainedTaskPanel").hidden,false);assert.equal(element("msixReuseRetainedTask").checked,false);
  optIn(true);set("replayExpectedHash",pin);assert.equal(element("msixRetainedTaskPanel").hidden,true);assert.equal(element("msixReuseRetainedTask").checked,false);
  const requestsBeforeStale=calls.filter(c=>c.name==="export_signed_msix_test").length;element("msixReuseRetainedTask").checked=true;await click("prepareMsixTestPackage");
  assert.equal(calls.filter(c=>c.name==="export_signed_msix_test").length,requestsBeforeStale);assert.match(element("msixTestPackageStatus").textContent,/no longer matches/);
  priorInput=null;await verifyExport();assert.match(element("msixRetainedTaskPreview").textContent,/No input file/);optIn(true);await click("prepareMsixTestPackage");assert.match(element("msixTestPackageTask").textContent,/Save result.txt/);
  selection="C:\packages\receipts.json";await click("loadMsixReceipts");assert.equal(element("msixRetainedTaskPanel").hidden,true);assert.equal(element("msixReuseRetainedTask").checked,false);
  wrong="differentSource";await verifyExport();assert.equal(element("msixRetainedTaskPanel").hidden,true);
  wrong="priorMissing";await verifyExport();assert.equal(element("msixRetainedTaskPanel").hidden,true);
  assert.ok(!calls.some(c=>["submit_approval","start_approved_workflow","prepare_portable_replay"].includes(c.name)));
});

test("MSI capture chooses a reviewed ancestor, verifies retained output, exports and hands off to ordinary portable intake", async () => {
  const pin="a".repeat(64), receipt="b".repeat(64), evidence="c".repeat(64), manifest="d".repeat(64);
  const candidate={relativePath:"Vendor\\Tools\\app.exe",componentCode:"{GUID}",sizeBytes:3,sha256:pin};
  let snapshot={phase:"idle"}, drift=false, captureFailure=false;
  const selected={workspace:"C:\\source","assessment-project":"C:\\install.json","package-output":"C:\\export"};
  const exported={sourcePath:"C:\\export\\candidate",manifestSha256:manifest,entrypointRelativePath:"Tools/app.exe"};
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return selected[args.kind];
    if(name==="load_msi_install_discovery")return {runId:"original",installerSha256:pin,recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,
      discovery:{productCode:"{GUID}",beforeInstall:{status:"notRegistered"},afterInstall:{status:"installed"},candidateScanComplete:true,candidates:[candidate]}};
    if(name==="prepare_reviewed_msi_capture")return null;
    if(name==="load_msi_capture")return captureFailure ? {runId:"capture", reportKind:"unsuccessfulAttempt", outcomeRecorded:"failed", recordedCleanupVerified:true, diagnostic:{receiptBound:false,summary:"Capture scope was occupied."}} : {runId:"capture",reportKind:"completedCapture",receiptSha256:receipt,evidenceRootHash:drift?"e".repeat(64):evidence,
      recordedCleanupVerified:true,entrypointRelativePath:exported.entrypointRelativePath,capturedPayload:{rootRelativePath:"Vendor",archiveSha256:pin,manifest:{entries:[{}],totalSizeBytes:42}}};
    if(name==="export_msi_capture")return exported;
    if(name==="inspect_portable_executables")return {manifestSha256:manifest,executables:[exported.entrypointRelativePath],architectures:{[exported.entrypointRelativePath]:"x64"}};
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();
  const set=(id,value)=> {element(id).value=value;element(id).handlers.input();};
  await click("chooseReviewedMsiWorkspace");await click("chooseReviewedMsiProject");
  set("reviewedMsiRunId","original");set("reviewedMsiGuestHash",pin);
  await click("openMsiDiscovery");set("msiExportEntry",candidate.relativePath);set("msiTestOperator","Operator");
  set("msiTestMode","capture");
  assert.equal(element("msiCaptureRoot").value,"Vendor\\Tools");
  set("msiCaptureRoot","Vendor");await click("prepareMsiTest");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_reviewed_msi_capture").args.inputs)),{
    workspace:selected.workspace,runId:"original",project:selected["assessment-project"],guestAgentSha256:pin,
    receiptSha256:receipt,evidenceRootHash:evidence,entryPoint:candidate.relativePath,captureRootRelativePath:"Vendor",operator:"Operator"});
  snapshot={phase:"completed",workflowId:"capture-workflow",result:{outcome:"verified",runId:"capture",workspace:"C:\\capture",
    msiCapture:{project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  assert.equal(element("viewCaptureResults").hidden,false);
  drift=true;await click("viewCaptureResults");
  assert.equal(element("msiCaptureResult").hidden,true);
  drift=false;await click("viewCaptureResults");
  assert.equal(element("msiCaptureResult").hidden,false);
  await click("chooseMsiCaptureParent");set("msiCaptureName","candidate");await click("exportMsiCapture");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="export_msi_capture").args.inputs)),{
    workspace:"C:\\capture",runId:"capture",project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,
    destinationParent:selected["package-output"],destinationLeaf:"candidate"});
  await click("assessMsiCapture");
  assert.equal(element("assessmentSource").value,exported.sourcePath);
  assert.equal(element("portableEntry").value,exported.entrypointRelativePath);
  captureFailure=true; await click("openMsiCapture");
  assert.equal(element("msiCaptureResult").hidden,false);
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  assert.equal(element("exportMsiCapture").disabled,true);
  assert.equal(element("assessMsiCapture").hidden,true);
  assert.match(element("msiCaptureSummary").textContent,/Failed attempt.*Historical cleanup verified.*Unverified guest diagnostic.*No exportable capture/);
  assert.equal(calls.filter(c=>c.name==="export_msi_capture").length,1);
  assert.equal(calls.filter(c=>c.name.startsWith("prepare_")).length,1);
  assert.ok(!calls.some(c=>c.name.includes("approval")||c.name.startsWith("start_")));
});

test("unknown machine EXE location discovery prepares without a root and reuses exact retained context in a separate capture review",async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),source="C:\\installer.exe",agent="C:\\agent.exe",parent="C:\\runs",root="Vendor\\Control",args=["literal"];
  let snapshot={phase:"idle"},absence=true,scan=true,duplicate=false,evidenceStatus="receiptBound",arch="x86",rootToken=true;
  const {element,calls,poll}=await retainedResultsFixture((name,request)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {"assessment-exe":source,"assessment-agent":agent,workspace:parent}[request.kind];
    if(name==="prepare_exe_install_capture"||name==="prepare_discovered_exe_capture")return null;
    if(name==="load_exe_install_capture"){
      const location={rootRelativePath:root,absenceConfirmed:absence,candidateScanComplete:scan,candidates:[{relativePath:"control.exe",architecture:"x86",sha256:pin,sizeBytes:3}],diagnostic:scan?null:"Candidate scan limit"};
      const roots=[{anchor:"programFiles",preScanComplete:false,postScanComplete:false,diagnostic:"Unrelated blocked directory",locations:[{rootRelativePath:"Unrelated",absenceConfirmed:true,candidateScanComplete:true,candidates:[{relativePath:"x.exe",architecture:"x64",sha256:pin,sizeBytes:3}]}]},{anchor:"programFilesX86",preScanComplete:true,postScanComplete:true,locations:[location,...(duplicate?[location]:[]),{rootRelativePath:"Unconfirmed",absenceConfirmed:false,candidateScanComplete:true,candidates:[{relativePath:"other.exe",architecture:"x86",sha256:pin,sizeBytes:3}]}]}];
      return {runId:"discovery",requestedScope:"machineProgramFilesDiscovery",requestedInstallerArchitecture:arch,requestedRootRelativePath:"",recordedOutcome:"insufficientEvidence",recordedCleanupVerified:true,evidenceStatus,receiptSha256:receipt,evidenceRootHash:evidence,observation:{scope:"machineProgramFilesDiscovery",sourceStaged:true,exitCode:0,jobEmpty:true,process:{processSessionId:2,tokenSessionId:2,agentSessionId:2,wow64Architecture:{processMachine:332,nativeMachine:34404},token:{isElevated:rootToken,isAppContainer:false}},locationDiscovery:{locationsComplete:false,roots}}};
    }
    throw new Error("Unexpected "+name);
  });
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};const click=id=>element(id).handlers.click();
  await click("chooseSessionGuestAgent");await click("chooseSessionEvidenceParent");set("sessionGuestAgentSha256",pin);set("sessionOperator","Operator");await click("applyAssessmentSessionSetup");
  set("assessmentIntakeMode","exeInstaller","change");await click("pickNewMsi");set("exeInstallerArguments",JSON.stringify(args));set("exeInstallerTimeout","300");
  set("exeInstallerScope","machineProgramFiles","change");assert.equal(element("prepareNewMsi").disabled,true);
  set("exeInstallerRoot","not-a-discovery-root");set("exeInstallerScope","machineProgramFilesDiscovery","change");
  assert.equal(element("exeInstallerRootField").hidden,true);assert.equal(element("prepareNewMsi").disabled,false);
  await click("prepareNewMsi");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_exe_install_capture").args.inputs)),{source,arguments:args,rootRelativePath:"",timeoutSeconds:300,scope:"machineProgramFilesDiscovery",guestAgent:agent,guestAgentSha256:pin,evidenceParent:parent,operator:"Operator"});
  snapshot={phase:"review",workflowId:"discovery",review:{challengeId:"r",exactConfirmation:"approve",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-installer-location-discovery-review/v0alpha1",capture:{scope:"machineProgramFilesDiscovery",rootRelativePath:"",installerArchitecture:"x86",installerSha256:pin,arguments:args,timeoutSeconds:300},guestAgentSha256:pin,maxDepth:8,maxDirectories:4096,maxMetadataEntries:32768,phaseSeconds:30,maxLocations:64,maxCandidates:128}),approvalJson:JSON.stringify({trustDeltas:["Bounded directory inventory"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/Program Files and Program Files \(x86\).*maximum 8 levels/);assert.match(element("reviewExecution").textContent,/No selected root, file archive/);
  snapshot={phase:"completed",workflowId:"discovery",result:{outcome:"verified",runId:"discovery",workspace:"C:\\discovery",exeInstallCapture:{project:"C:\\discovery.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  for(const bad of ["absence","scan","duplicate","evidence","token"]){
    absence=bad!=="absence";scan=bad!=="scan";duplicate=bad==="duplicate";evidenceStatus=bad==="evidence"?"unverified":"receiptBound";rootToken=bad!=="token";
    await click("viewExeCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true);assert.equal(element("exeInstalledOperatorPanel").hidden,true);assert.equal(element("prepareDiscoveredExeCapture").disabled,true);
    assert.equal(element("exeLocationChoice").children.length,1);
  }
  absence=true;scan=true;duplicate=false;evidenceStatus="receiptBound";rootToken=true;
  await click("viewExeCaptureResults");assert.equal(element("exeLocationDiscoveryPanel").hidden,false);assert.equal(element("exeLocationChoice").children.length,2);assert.match(element("msiCaptureSummary").textContent,/partial/);assert.match(element("exeLocationDiscoveryRows").children.map(c=>c.textContent).join(" "),/Unrelated blocked directory.*control.exe \(x86\)/);
  assert.equal(element("exeInstalledOperatorPanel").hidden,true);assert.equal(element("msiCaptureExportPanel").hidden,true);assert.equal(element("exeInstalledOperator").value,"Operator");
  assert.equal(element("prepareDiscoveredExeCapture").disabled,true);set("exeLocationChoice","1","change");assert.equal(element("prepareDiscoveredExeCapture").disabled,false);
  const pickCount=calls.filter(c=>c.name==="choose_input").length;await click("prepareDiscoveredExeCapture");assert.equal(calls.filter(c=>c.name==="choose_input").length,pickCount);
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_discovered_exe_capture").args.inputs)),{workspace:"C:\\discovery",runId:"discovery",project:"C:\\discovery.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,anchor:"programFilesX86",rootRelativePath:root,operator:"Operator"});
  snapshot={phase:"review",workflowId:"new-capture",review:{challengeId:"new",exactConfirmation:"approve",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-install-capture-review/v0alpha1",capture:{scope:"machineProgramFilesX86",rootRelativePath:root,installerArchitecture:"x86",installerSha256:pin,installerSizeBytes:300,args,arguments:args,timeoutSeconds:300},guestAgentSha256:pin,sourceDiscovery:{runId:"discovery",receiptSha256:receipt,evidenceRootHash:evidence,anchor:"programFilesX86",rootRelativePath:root},maxBytes:268435456,maxEntries:2048}),approvalJson:JSON.stringify({trustDeltas:["Fresh capture"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/Fresh capture derived from verified prior discovery discovery/);assert.match(element("reviewExecution").textContent,/new Review and Start/);
  assert.ok(!calls.some(c=>/^(start_|submit_approval|export_exe_install_capture|prepare_installed_exe_operator)/.test(c.name)));
});
test("EXE installer uses the existing Assess card and exact argv, then reopens, selects and exports a measured candidate",async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),manifest="d".repeat(64);
  const source="C:\\setup.exe",agent="C:\\agent.exe",parent="C:\\evidence",output="C:\\export";
  let snapshot={phase:"idle"},drift=false,reportMode="machine";
  const userScope="currentUserLocalAppDataPrograms";
  const profile="C:\\Users\\AiwStandardUser",localAppData=profile+"\\AppData\\Local";
  const exported={sourcePath:output+"\\candidate",manifestSha256:manifest,entrypointRelativePath:"bin/tool.exe"};
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {"assessment-exe":source,"assessment-agent":agent,workspace:parent,"package-output":output}[args.kind];
    if(name==="prepare_exe_install_capture")return null;
    if(name==="load_exe_install_capture")return {runId:"exe-capture",recordedOutcome:"insufficientEvidence",evidenceStatus:"receiptBound",
      recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:drift?"e".repeat(64):evidence,
      ...(reportMode==="machine"?{}:{requestedScope:userScope}),
      observation:{sourceStaged:true,rootAbsentBefore:true,process:{processId:1,token:reportMode==="machine"?{isElevated:true,integrity:{level:"high",rid:12288}}:{isElevated:false,isAppContainer:false,userSid:"S-1-5-21-1-2-3-1001",integrity:{level:"medium",rid:8192}}},exitCode:0,jobEmpty:true,candidateScanComplete:true,error:null,
        ...(reportMode==="machine"?{}:{scope:reportMode==="scopeMismatch"?"machineProgramFiles":userScope,standardContext:{localAppData,profilePath:profile,userSid:"S-1-5-21-1-2-3-1001",administratorsEnabled:false},
          accountCleanup:{environmentDestroyed:true,profileUnloaded:true,accountDeleted:reportMode!=="failedCleanup",errors:[]}}),
        capturedPayload:{rootRelativePath:"Vendor",archiveSha256:pin,manifest:{entries:[{},{}]}},
        candidates:[{relativePath:"app.exe"},{relativePath:"bin/tool.exe"}]}};
    if(name==="export_exe_install_capture")return exported;
    if(name==="inspect_portable_executables")return {manifestSha256:manifest,executables:[exported.entrypointRelativePath],architectures:{[exported.entrypointRelativePath]:"x64"}};
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  set("assessmentIntakeMode","exeInstaller","change");
  assert.equal(element("assessmentMsiForm").hidden,false);assert.equal(element("assessmentPortableForm").hidden,true);
  await click("pickNewMsi");await click("pickNewMsiAgent");await click("pickNewMsiEvidence");
  set("newMsiPin",pin);set("newMsiOperator","labadmin");set("exeInstallerRoot","Vendor");set("exeInstallerTimeout","300");
  set("exeInstallerArguments","not a JSON array");assert.equal(element("prepareNewMsi").disabled,true);
  set("exeInstallerArguments",JSON.stringify(["/argument","literal with spaces"]));assert.equal(element("prepareNewMsi").disabled,false);
  await click("prepareNewMsi");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_exe_install_capture").args.inputs)),{
    source,guestAgent:agent,evidenceParent:parent,guestAgentSha256:pin,operator:"labadmin",rootRelativePath:"Vendor",timeoutSeconds:300,scope:"machineProgramFiles",
    arguments:["/argument","literal with spaces"]});
  set("exeInstallerScope","invalid","change");assert.equal(element("prepareNewMsi").disabled,true);
  set("exeInstallerScope",userScope,"change");
  assert.match(element("exeInstallerRootLabel").textContent,/fresh user.*LocalAppData\\Programs/);
  assert.match(element("exeInstallerRootHint").textContent,/do not enter your own profile path or elevate/);
  assert.equal(element("prepareNewMsi").disabled,false);
  await click("prepareNewMsi");assert.equal(calls.filter(c=>c.name==="prepare_exe_install_capture").at(-1).args.inputs.scope,userScope);
  snapshot={phase:"completed",workflowId:"exe-capture-id",result:{outcome:"verified",runId:"exe-capture",workspace:"C:\\capture",
    exeInstallCapture:{project:"C:\\project.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  assert.equal(element("viewExeCaptureResults").hidden,false);
  drift=true;await click("viewExeCaptureResults");assert.equal(element("msiCaptureResult").hidden,true);
  drift=false;await click("viewExeCaptureResults");assert.equal(element("msiCaptureResult").hidden,false);assert.equal(element("exeCaptureEntryField").hidden,false);
  assert.match(element("msiCaptureSummary").textContent,/Program Files\\Vendor.*Requested scope: for everyone.*elevated: yes/);
  reportMode="scopeMismatch";await click("viewExeCaptureResults");assert.match(element("msiCaptureSummary").textContent,/No exportable EXE capture/);assert.equal(element("msiCaptureExportPanel").hidden,true);
  reportMode="failedCleanup";await click("viewExeCaptureResults");assert.match(element("msiCaptureSummary").textContent,/account deleted not verified/);assert.equal(element("msiCaptureExportPanel").hidden,true);
  reportMode="currentUser";await click("viewExeCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,false);
  assert.match(element("msiCaptureSummary").textContent,/LocalAppData\\Programs\\Vendor.*Requested scope: for this user.*elevated: no/);
  assert.match(element("msiCaptureSummary").textContent,/account deleted verified/);
  await click("chooseMsiCaptureParent");set("msiCaptureName","candidate");
  assert.equal(element("exportMsiCapture").disabled,true);
  set("exeCaptureEntry","bin/tool.exe");assert.equal(element("exportMsiCapture").disabled,false);
  await click("exportMsiCapture");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="export_exe_install_capture").args.inputs)),{
    workspace:"C:\\capture",runId:"exe-capture",project:"C:\\project.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,
    entryPoint:"bin/tool.exe",destinationParent:output,destinationLeaf:"candidate"});
  await click("assessMsiCapture");assert.equal(element("assessmentSource").value,exported.sourcePath);assert.equal(element("portableEntry").value,"bin/tool.exe");
  assert.equal(calls.filter(c=>c.name.startsWith("prepare_")).length,2);
  assert.ok(!calls.some(c=>c.name.includes("approval")||c.name.startsWith("start_")));
});

for(const scope of ["machineProgramFilesX86","currentUserLocalAppDataProgramsMixedPe"]) test(`measured ${scope} EXE capture selects measured candidates and remeasures the protected export`, async()=>{
  const source="C:\\installer.exe",agent="C:\\agent.exe",parent="C:\\evidence",output="C:\\export";
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),manifest="d".repeat(64);
  const currentUser=scope==="currentUserLocalAppDataProgramsMixedPe",entry="bin/legacy.exe",exported={sourcePath:"C:\\export\\candidate",entrypointRelativePath:entry,manifestSha256:manifest};
  let snapshot={phase:"idle"},sent,installerArch="x86",wow64=true,entryArch="x86",exportArch="x64",accountComplete=true;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {"assessment-exe":source,"assessment-agent":agent,workspace:parent,"package-output":output}[args.kind];
    if(name==="prepare_exe_install_capture"){sent=args.inputs;snapshot={phase:"preparing",workflowId:"legacy-capture"};return null;}
    if(name==="load_exe_install_capture")return {schemaVersion:"aiw.dev/wsb-exe-install-capture-report/v5",runId:"capture",requestedScope:scope,
      requestedInstallerArchitecture:installerArch,receiptSha256:receipt,evidenceRootHash:evidence,recordedOutcome:"insufficientEvidence",
      recordedCleanupVerified:true,evidenceStatus:"receiptBound",observation:{scope,sourceStaged:true,rootAbsentBefore:true,exitCode:0,jobEmpty:true,candidateScanComplete:true,
        ...(currentUser?{standardContext:{userSid:"S-1-5-21-1-2-3-1001",administratorsEnabled:false,localAppData:"C:\\Users\\AiwStandardUser\\AppData\\Local"},accountCleanup:{environmentDestroyed:true,profileUnloaded:accountComplete,accountDeleted:true,errors:[]}}:{}),
        process:{processSessionId:1,tokenSessionId:1,agentSessionId:1,token:currentUser?{userSid:"S-1-5-21-1-2-3-1001",isElevated:false,isAppContainer:false,integrity:{level:"medium",rid:8192}}:{isElevated:true,integrity:{level:"high"}},...(wow64?{wow64Architecture:{processMachine:332,nativeMachine:34404}}:{})},
        candidates:[{relativePath:entry,architecture:"x86",sha256:pin,sizeBytes:3},{relativePath:"bin/helper.exe",architecture:"x64",sha256:pin,sizeBytes:3}],
        capturedPayload:{rootRelativePath:"Vendor",archiveSha256:pin,manifest:{entries:[{},{}],totalSizeBytes:6}}}};
    if(name==="export_exe_install_capture"){
      assert.deepEqual({...args.inputs},{workspace:"C:\\capture",runId:"capture",project:"C:\\project.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,
        entryPoint:entry,destinationParent:output,destinationLeaf:"candidate"});return {...exported,entrypointArchitecture:exportArch};
    }
    if(name==="inspect_portable_executables")return {manifestSha256:manifest,executables:[entry],architectures:{[entry]:entryArch}};
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  set("assessmentIntakeMode","exeInstaller","change");await click("pickNewMsi");await click("pickNewMsiAgent");await click("pickNewMsiEvidence");
  set("newMsiPin",pin);set("newMsiOperator","Lab Admin");set("exeInstallerRoot","Vendor");set("exeInstallerTimeout","300");
  set("exeInstallerArguments","[]");set("exeInstallerScope",scope,"change");
  assert.match(element("exeInstallerRootLabel").textContent,currentUser?/LocalAppData\\Programs/:/Program Files \(x86\)/);
  assert.equal(element("prepareNewMsi").disabled,false);await click("prepareNewMsi");
  assert.equal(sent.scope,scope);assert.equal(sent.installerArchitecture,undefined);
  snapshot={phase:"review",workflowId:"legacy-capture",review:{challengeId:"review",exactConfirmation:"approve",recipeJson:JSON.stringify({
    schemaVersion:"aiw.dev/exe-install-capture-review/v0alpha1",capture:{scope,installerArchitecture:"x86",arguments:[],rootRelativePath:"Vendor",installerSha256:pin,installerSizeBytes:3,timeoutSeconds:300},maxEntries:2048,maxBytes:268435456}),
    approvalJson:JSON.stringify({trustDeltas:["Reviewed x86 destination and installer"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/Measured installer architecture: x86/);
  assert.match(element("reviewExecution").textContent,currentUser?/LocalAppData\\Programs\\Vendor/:/Program Files \(x86\)\\Vendor/);
  if(currentUser)assert.match(element("reviewExecution").textContent,/fresh ordinary user \(no elevation\)/);
  snapshot={phase:"completed",workflowId:"legacy-capture",result:{outcome:"verified",runId:"capture",workspace:"C:\\capture",
    exeInstallCapture:{project:"C:\\project.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  wow64=false;await click("viewExeCaptureResults");
  assert.match(element("msiCaptureSummary").textContent,/No exportable EXE capture.*WOW64 root unverified/);
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  installerArch="x64";await click("viewExeCaptureResults");
  assert.equal(element("msiCaptureExportPanel").hidden,false);
  assert.equal(element("exeInstalledOperatorPanel").hidden,false);
  installerArch="x86";wow64=true;
  if(currentUser){accountComplete=false;await click("viewExeCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true);assert.match(element("msiCaptureSummary").textContent,/profile unloaded not verified/);accountComplete=true;}
  await click("viewExeCaptureResults");
  assert.match(element("msiCaptureSummary").textContent,/1 measured x86, 1 measured x64.*WOW64\) observed/);
  if(currentUser)assert.match(element("msiCaptureSummary").textContent,/elevated: no.*account deleted verified/);
  assert.equal(element("exeInstalledOperatorPanel").hidden,false);
  assert.match(element("exeCaptureEntry").children[0].textContent,/legacy\.exe \(x86\)/);
  assert.match(element("exeCaptureEntry").children[1].textContent,/helper\.exe \(x64\)/);
  await click("chooseMsiCaptureParent");set("msiCaptureName","candidate");
  assert.equal(element("exportMsiCapture").disabled,true);
  set("exeCaptureEntry","bin/helper.exe");assert.equal(element("exeInstalledOperatorPanel").hidden,false);
  set("exeCaptureEntry",entry);assert.equal(element("exportMsiCapture").disabled,false);await click("exportMsiCapture");
  assert.equal(element("assessMsiCapture").hidden,true);
  assert.match(element("reviewedMsiStatus").textContent,/export does not match the measured candidate/);
  for(const missingArchitecture of [undefined,null]){
    exportArch=missingArchitecture;await click("exportMsiCapture");
    assert.equal(element("assessMsiCapture").hidden,true);
    assert.match(element("reviewedMsiStatus").textContent,/export does not match the measured candidate/);
  }
  exportArch="x86";await click("exportMsiCapture");
  entryArch="x64";await click("assessMsiCapture");
  assert.match(element("assessmentPreviewStatus").textContent,/exported folder differs/);
  // Correct retained export reinspection is exact; x86 selects existing
  // interactive mode with no separate executable-replay or unattended action.
  entryArch="x86";await click("assessMsiCapture");
  assert.equal(element("portableEntry").value,entry);
  assert.equal(element("portableCheckKind").value,"operator");
  assert.equal(element("savePortableCheck").hidden,true);
  assert.match(element("portableArchitectureFact").textContent,/Measured x86/);
  assert.ok(!calls.some(c=>["save_basic_portable_check","prepare_installed_exe_operator","submit_approval","start_approved_workflow"].includes(c.name)));
});
for (const currentUser of [false,true]) test(`verified ${currentUser?"current-user":"machine"} mixed EXE capture offers separate installed app test, with independent installer and application WOW64 evidence`,async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),testReceipt="d".repeat(64),testEvidence="e".repeat(64);
  const scope=currentUser?"currentUserLocalAppDataProgramsMixedPe":"machineProgramFilesX86",captureSchema="aiw.dev/wsb-exe-install-capture-report/v5",installedSchema=currentUser?"aiw.dev/wsb-exe-install-capture-report/v8":"aiw.dev/wsb-exe-install-capture-report/v7",pair={processMachine:332,nativeMachine:34404};
  const captured={workspace:"C:\capture",project:"C:\project.json",runId:"capture"},tested={workspace:"C:\test",project:"C:\test.json",runId:"test"};
  const ordinary={userSid:"S-1-5-21-1-2-3-1002",isElevated:false,isAppContainer:false,integrity:{level:"medium",rid:8192}},context={userSid:ordinary.userSid,administratorsEnabled:false};
  const installerToken=currentUser?ordinary:{userSid:"S-1-5-21-1-2-3-1001",isElevated:true,isAppContainer:false,integrity:{level:"high",rid:12288}};
  const cleanup={environmentDestroyed:true,profileUnloaded:true,accountDeleted:true,errors:[]};
  const candidate={relativePath:"legacy.exe",sha256:pin,sizeBytes:3,architecture:"x86"},other={relativePath:"helper.exe",sha256:pin,sizeBytes:3,architecture:"x64"};
  let selected=candidate,installerArch="x86",snapshot={phase:"idle"},bad=null;
  const contract=()=>({sourceRunId:captured.runId,sourceGuestAgentSha256:pin,sourceReceiptSha256:receipt,sourceEvidenceRootHash:evidence,selected,task:"Use the installed app",arguments:["--literal","one two"],windowWaitSeconds:30,operatorSessionSeconds:120});
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {"assessment-agent":"C:\\agent.exe",workspace:"C:\\evidence"}[args.kind];
    if(name==="load_exe_install_capture"){
      const install={scope,sourceStaged:true,rootAbsentBefore:true,exitCode:0,jobEmpty:true,...(currentUser?{standardContext:context,accountCleanup:cleanup}:{}),process:{token:installerToken,agentUserSid:"S-1-5-21-1-2-3-1001",processSessionId:1,tokenSessionId:1,agentSessionId:1,...(installerArch==="x86"&&bad!=="installer"?{wow64Architecture:pair}:{})}};
      if(args.runId===tested.runId)return {schemaVersion:bad==="schema"?captureSchema:installedSchema,runId:tested.runId,requestedScope:scope,requestedInstallerArchitecture:installerArch,requestedOperator:contract(),evidenceStatus:"receiptBound",recordedCleanupVerified:true,receiptSha256:testReceipt,evidenceRootHash:testEvidence,recordedOutcome:"insufficientEvidence",observation:{...install,...(currentUser?{installerAuthenticationId:"0000000000000001"}:{}),candidates:[],
        operator:{selected:bad==="selection"?{...selected,architecture:"x64"}:selected,process:{token:ordinary,processSessionId:1,tokenSessionId:1,imageSha256:pin,imageSizeBytes:3,...(selected.architecture==="x86"&&bad!=="process"?{wow64Architecture:pair}:bad==="unexpectedX64"?{wow64Architecture:pair}:{})},...(currentUser?{authenticationId:bad==="logon"?"0000000000000002":"0000000000000001",accountCleanup:{errors:[]}}:{standardContext:context,accountCleanup:cleanup}),
          ...(selected.architecture==="x86"&&bad!=="window"?{windowWow64Architecture:pair}:{}),windowObserved:true,exitCode:0,jobEmpty:true}}};
      return {schemaVersion:bad==="captureSchema"?"unknown":captureSchema,runId:captured.runId,requestedScope:scope,requestedInstallerArchitecture:installerArch,evidenceStatus:"receiptBound",recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,recordedOutcome:"insufficientEvidence",observation:{...install,candidateScanComplete:true,candidates:[candidate,other],capturedPayload:{rootRelativePath:"Vendor",archiveSha256:pin,manifest:{entries:[{},{}],totalSizeBytes:6}}}};
    }
    if(name==="prepare_installed_exe_operator"){
      assert.deepEqual(JSON.parse(JSON.stringify(args.inputs)),{workspace:captured.workspace,runId:captured.runId,project:captured.project,guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,entryPoint:selected.relativePath,task:contract().task,arguments:contract().arguments,windowWaitSeconds:30,operatorSessionSeconds:120,operator:"Lab Admin"});
      snapshot={phase:"preparing",workflowId:"mixed-test"};return null;
    }
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  const captureState=()=>({phase:"completed",workflowId:"capture",result:{outcome:"verified",runId:captured.runId,workspace:captured.workspace,exeInstallCapture:{project:captured.project,guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}});
  const testState=()=>({phase:"completed",workflowId:"mixed-test",result:{outcome:"verified",runId:tested.runId,workspace:tested.workspace,exeInstalledOperator:{project:tested.project,guestAgentSha256:pin,receiptSha256:testReceipt,evidenceRootHash:testEvidence}}});
  await click("chooseSessionGuestAgent");await click("chooseSessionEvidenceParent");set("sessionGuestAgentSha256",pin);set("sessionOperator","Lab Admin");await click("applyAssessmentSessionSetup");
  snapshot=captureState();await poll();bad="captureSchema";await click("viewExeCaptureResults");assert.equal(element("exeInstalledOperatorPanel").hidden,true);bad=null;await click("viewExeCaptureResults");
  assert.equal(element("exeInstalledOperatorPanel").hidden,false);assert.equal(element("msiCaptureExportPanel").hidden,false);assert.match(element("exeInstalledScopeHint").textContent,/actual WOW64 evidence/);
  assert.equal(element("prepareInstalledExeOperator").disabled,true);
  for(const choice of [candidate,other]){
    selected=choice;snapshot=captureState();await poll();await click("viewExeCaptureResults");set("exeCaptureEntry",selected.relativePath);set("exeInstalledTask",contract().task);set("exeInstalledArgs",JSON.stringify(contract().arguments));
    assert.equal(element("exeInstalledOperator").value,"Lab Admin");assert.equal(element("prepareInstalledExeOperator").disabled,false);assert.equal(element("exportMsiCapture").disabled,true);
    await click("prepareInstalledExeOperator");
    snapshot={phase:"review",workflowId:"mixed-test",review:{challengeId:"review",exactConfirmation:"approve hash",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-installed-operator-review/v0alpha1",guestAgentSha256:pin,capture:{schemaVersion:currentUser?"aiw.dev/compiled-exe-install-capture/v0alpha8":"aiw.dev/compiled-exe-install-capture/v0alpha7",scope,installerArchitecture:installerArch,installerSha256:pin,arguments:["/literal"],timeoutSeconds:300,rootRelativePath:"Vendor",operator:contract()}}),approvalJson:JSON.stringify({trustDeltas:["New installed-context review"]})}};await poll();
    assert.match(element("reviewExecution").textContent,currentUser?/LocalAppData\\Programs\\Vendor/:/Program Files \(x86\)\\Vendor/);assert.match(element("reviewExecution").textContent,new RegExp("Selected installed executable architecture: "+selected.architecture));assert.match(element("reviewExecution").textContent,currentUser?/No elevation, portable-copy launch, export or fallback/:/No portable-copy launch, export or fallback/);
    snapshot=testState();await poll();await click("viewExeInstalledOperatorResults");
    assert.match(element("msiCaptureSummary").textContent,/Installer and ordinary installed application window/);
    assert.match(element("msiCaptureSummary").textContent,new RegExp("Selected application reviewed architecture: "+selected.architecture));
    assert.equal(element("msiCaptureExportPanel").hidden,true);assert.equal(element("exeInstalledOperatorPanel").hidden,true);
    if(choice===candidate){
      assert.match(element("msiCaptureSummary").textContent,/Application window rechecked as I386 on AMD64/);
      for(const invalid of ["installer","process","window","schema","selection",...(currentUser?["logon"]:[])]){bad=invalid;await click("openExeCapture");assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified/);assert.equal(element("msiCaptureExportPanel").hidden,true);}
      bad=null;
    }else{
      assert.match(element("msiCaptureSummary").textContent,/No x86 WOW64 observation required/);
      bad="unexpectedX64";await click("openExeCapture");assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified/);bad=null;
    }
  }
  snapshot=captureState();await poll();await click("viewExeCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,false);
  assert.ok(!calls.some(c=>["export_exe_install_capture","submit_approval","start_approved_workflow"].includes(c.name)));
});

test("sampled operator Results and paired comparison show separate latest process samples without gating or stale reuse", async () => {
  const sample=(image,lifetime,restricted) => ({
    schemaVersion:"aiw.dev/sampled-job-members/v0alpha1", attemptedSamples:2,completedSamples:1,truncatedSamples:0,
    memberAttempts:2,unavailableMemberSamples:1,disappearedMemberSamples:0,omittedMemberSamples:0,
    skippedKnownMemberSlots:0,elapsedMs:500,samplingBudgetExhausted:false,
    members:[{processId:42,creationTime100ns:lifetime,imageName:image,processSessionId:2,tokenSessionId:2,
      token:{userSid:"S-1-5-21-123456789",tokenType:"primary",integrity:{level:restricted?"low":"medium",rid:restricted?4096:8192,sid:restricted?"S-1-16-4096":"S-1-16-8192"},
        isAppContainer:restricted,appContainerSid:restricted?"S-1-15-2-777":null,isElevated:false,capabilityCount:0},
      firstSampleMs:100,lastSampleMs:100,sampleCount:1,observationsChanged:false}],
  });
  const baseline={runId:"ordinary-sample",workspace:"C:\\evidence\\ordinary-sample",mode:"ordinary",workflowStatus:"passed",cleanupVerified:true,
    sampledJobMembers:sample("helper<literal>.exe‮","133700000000000001",false),
    sampledJobRootContext:{userSid:"S-1-5-21-123456789",isAppContainer:false,appContainerSid:null,profileSid:null}};
  const candidate={runId:"restricted-sample",workspace:"C:\\evidence\\restricted-sample",mode:"classicAppContainer",workflowStatus:"passed",cleanupVerified:true,
    sampledJobMembers:null,sampledJobRootContext:{userSid:"S-1-5-21-123456789",isAppContainer:true,appContainerSid:"S-1-15-2-777",profileSid:"S-1-15-2-777"}};
  const result=run=>({phase:"completed",workflowId:run.runId,result:{outcome:"verified",runId:run.runId,workspace:run.workspace,
    liveGenericAssessment:true,portableOperatorMode:run.mode,reportMarkdown:JSON.stringify({
      schemaVersion:"aiw.dev/wsb-portable-operator-session-report/v4",runId:run.runId,observation:{sampledJobMembers:run.sampledJobMembers,process:{token:run.sampledJobRootContext},profileSid:run.sampledJobRootContext.profileSid},
    })}});
  let snapshot={phase:"idle"};
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    assert.equal(name,"compare_retained_assessments");
    assert.deepEqual({...args},{baselineWorkspace:baseline.workspace,baselineRunId:baseline.runId,candidateWorkspace:candidate.workspace,candidateRunId:candidate.runId});
    return {comparable:true,comparisonKind:"portableOperator",measuredFileCheck:false,baseline,candidate,gaps:[]};
  });
  const words=node=>[node.textContent??"",...(node.children??[]).map(words)].join(" ");
  await element("chooseSessionGuestAgent").handlers.click();await element("chooseSessionEvidenceParent").handlers.click();
  element("sessionGuestAgentSha256").value="a".repeat(64);element("sessionGuestAgentSha256").handlers.input();
  element("sessionOperator").value="Lab Admin";element("sessionOperator").handlers.input();await element("applyAssessmentSessionSetup").handlers.click();
  snapshot=result(baseline);await poll();
  assert.equal(element("portableOperatorJobSamples").hidden,false);
  assert.match(words(element("portableOperatorJobSampleContent")),/1 of 2 sampling ticks.*helper<literal>.exe\\u202e.*Non-AppContainer.*Medium integrity.*Same measured root account/);
  assert.doesNotMatch(words(element("portableOperatorJobSampleContent")),/S-1-5-21-123456789/);
  await element("useAssessmentAsBaseline").handlers.click();
  snapshot=result(candidate);await poll();
  assert.match(words(element("portableOperatorJobSampleContent")),/Not recorded/);
  assert.doesNotMatch(words(element("portableOperatorJobSampleContent")),/helper/);
  await element("useAssessmentAsCandidate").handlers.click();
  await element("compareAssessments").handlers.click();
  assert.equal(element("assessmentComparisonJobSamples").hidden,false);
  assert.match(words(element("comparisonBaselineJobSamples")),/Ordinary baseline.*helper<literal>.exe/);
  assert.match(words(element("comparisonCandidateJobSamples")),/AppContainer candidate.*Not recorded/);
  assert.match(element("assessmentComparisonStatus").textContent,/Comparable/);
  candidate.sampledJobMembers=sample("renderer.exe","133700000000000002",true);
  await element("compareAssessments").handlers.click();
  assert.match(words(element("comparisonCandidateJobSamples")),/renderer.exe.*133700000000000002.*AppContainer.*Low integrity.*Same measured root account.*Same measured root AppContainer profile/);
  assert.doesNotMatch(words(element("comparisonCandidateJobSamples")),/helper<literal>/);
  assert.match(words(element("comparisonBaselineJobSamples")),/133700000000000001/);
  assert.match(element("assessmentComparisonStatus").textContent,/Comparable/);
  element("comparisonCandidateRunId").value="new-selection";element("comparisonCandidateRunId").handlers.input();
  assert.equal(element("assessmentComparisonJobSamples").hidden,true);
  assert.equal(element("comparisonBaselineJobSamples").children.length,0);
  assert.equal(element("comparisonCandidateJobSamples").children.length,0);
  assert.equal(calls.filter(call=>call.name==="compare_retained_assessments").length,2);
  assert.equal(calls.some(call=>/prepare|start|approve/i.test(call.name)),false);
});

test("direct machine x86 MSI capture reviews declared platform and exact new subtree, exports measured architecture without installed Test",async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),manifest="d".repeat(64),entry="control.exe",source="C:\\x86.msi",agent="C:\\agent.exe",parent="C:\\runs",output="C:\\export";
  const sid="S-1-5-21-1-2-3-1000",root="Vendor",exported={sourcePath:"C:\\export\\candidate",manifestSha256:manifest,entrypointRelativePath:entry};
  let snapshot={phase:"idle"},template="Intel;1033",clientArchitecture="x64",exportArch="x64",entryArch="x86",goodJob=true;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {installer:source,"assessment-agent":agent,workspace:parent,"package-output":output}[args.kind];
    if(name==="inspect_msi_intake")return {sha256:pin,packageTemplate:"Intel;1033",platform:"intel"};
    if(name==="prepare_new_msi")return null;
    if(name==="load_msi_capture")return {runId:"x86-capture",reportKind:"completedMachineX86Capture",recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,
      discovery:{beforeInstall:{status:"notRegistered"},afterInstall:{status:"installed"},currentUser:null},machineX86Capture:{packageTemplate:template,installerImagePath:"C:\\Windows\\System32\\msiexec.exe",clientArchitecture,installerToken:{userSid:sid,isElevated:true,isAppContainer:false,integrity:{rid:12288}},agentUserSid:sid,processSessionId:2,tokenSessionId:2,agentSessionId:2,rootAbsentBefore:true,jobEmpty:goodJob,candidateScanComplete:true,candidates:[{relativePath:entry,sha256:pin,architecture:"x86",sizeBytes:3},{relativePath:"helper.exe",sha256:manifest,architecture:"x64",sizeBytes:3}]},capturedPayload:{rootRelativePath:root,archiveSha256:pin,manifest:{entries:[{},{}],totalSizeBytes:6}}};
    if(name==="export_msi_capture")return {...exported,entrypointArchitecture:exportArch};
    if(name==="inspect_portable_executables")return {manifestSha256:manifest,executables:[entry],architectures:{[entry]:entryArch}};
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  await click("pickNewMsi");await click("pickNewMsiAgent");await click("pickNewMsiEvidence");set("newMsiPin",pin);set("newMsiOperator","operator");
  assert.equal(element("msiMachineX86RootField").hidden,true);
  set("newMsiScope","machine","change");assert.equal(element("msiMachineX86RootField").hidden,false);assert.equal(element("prepareNewMsi").disabled,true);
  set("msiMachineX86Root",root);await click("prepareNewMsi");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_new_msi").args)),{source,guestAgent:agent,evidenceParent:parent,guestAgentSha256:pin,operator:"operator",selection:{inspection:{sha256:pin,packageTemplate:"Intel;1033",platform:"intel"},scope:"machine",purpose:"capture",captureRootRelativePath:root}});
  snapshot={phase:"review",workflowId:"x86-capture",review:{challengeId:"r",exactConfirmation:"approve",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/msi-machine-x86-capture-review/v0alpha1",capture:{rootRelativePath:root,installerArchitecture:"x86",packageTemplate:template},installerSha256:pin,guestAgentSha256:pin,installTimeoutSeconds:300,maxEntries:2048,maxBytes:268435456}),approvalJson:JSON.stringify({trustDeltas:["Reviewed exact machine x86 capture"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/MSI package declares x86 \(Intel\)/);assert.match(element("reviewExecution").textContent,/Program Files \(x86\)\\Vendor/);assert.match(element("reviewExecution").textContent,/fixed elevated x64 Windows Installer/);
  const validTemplates=["Intel;1033","Intel ;1033,2046","Intel;",";",";0","Intel  ;65535","Intel"+" ".repeat(250)+";"];
  for(const [index,raw] of validTemplates.entries()){
    const recipe=JSON.parse(snapshot.review.recipeJson);recipe.capture.packageTemplate=raw;
    snapshot={...snapshot,workflowId:"template-review-"+index,review:{...snapshot.review,challengeId:"template-"+index,recipeJson:JSON.stringify(recipe)}};await poll();
    assert.match(element("reviewExecution").textContent,/MSI package declares x86 \(Intel\)/,raw);
  }
  snapshot={phase:"completed",workflowId:"x86-capture",result:{outcome:"verified",runId:"x86-capture",workspace:"C:\\capture",msiCapture:{project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  for(const badTemplate of ["x64;1033","Intel;0001","Intel;65536","","Intel","Intel;;1033","Intel;1033,","Intel; 1033","Intel;1033,2046 "," Intel;1033"," ;1033","Intel`t;1033","Intel;é","Intel"+" ".repeat(251)+";"]) { template=badTemplate;await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true); }
  template="Intel;1033";clientArchitecture="x86";await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true);
  clientArchitecture="x64";goodJob=false;await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true);
  goodJob=true;for(const raw of validTemplates){template=raw;await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,false,raw);assert.equal(element("exeInstalledOperatorPanel").hidden,true);}
  template=";1033";await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,false);
  assert.match(element("msiCaptureSummary").textContent,/MSI package declares x86 .* actual fixed native x64 elevated Windows Installer client.*1 measured x86, 1 measured x64/);assert.equal(element("exeInstalledOperatorPanel").hidden,true);
  assert.match(element("exeCaptureEntry").children[0].textContent,/control\.exe \(x86\)/);
  await click("chooseMsiCaptureParent");set("msiCaptureName","candidate");assert.equal(element("exportMsiCapture").disabled,true);set("exeCaptureEntry","helper.exe");assert.equal(element("exeInstalledOperatorPanel").hidden,true);set("exeCaptureEntry",entry);
  await click("exportMsiCapture");assert.equal(element("assessMsiCapture").hidden,true);
  exportArch=undefined;await click("exportMsiCapture");assert.equal(element("assessMsiCapture").hidden,true);
  exportArch="x86";await click("exportMsiCapture");assert.deepEqual(JSON.parse(JSON.stringify(calls.filter(c=>c.name==="export_msi_capture").at(-1).args.inputs)),{workspace:"C:\\capture",runId:"x86-capture",project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,destinationParent:output,destinationLeaf:"candidate",entryPoint:entry,machineX86Capture:true});
  entryArch="x64";await click("assessMsiCapture");assert.match(element("assessmentPreviewStatus").textContent,/exported folder differs/);
  entryArch="x86";await click("assessMsiCapture");assert.equal(element("portableCheckKind").value,"operator");assert.equal(element("savePortableCheck").hidden,true);
  assert.ok(!calls.some(c=>c.name.includes("installed_operator")||c.name.includes("approval")||c.name.startsWith("start_")));
});
test("explicit ordinary-user Intel MSI capture separates package, native client and mixed PE candidates and offers explicit installed Test",async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),manifest="d".repeat(64),entry="control.exe",root="Vendor",source="C:\\x86.msi",agent="C:\\agent.exe",parent="C:\\runs",output="C:\\export",sid="S-1-5-21-1-2-3-1001",agentSid="S-1-5-21-1-2-3-1000";
  const token={userSid:sid,isElevated:false,isAppContainer:false,integrity:{rid:8192}};
  const selected={relativePath:entry,sha256:pin,architecture:"x86",sizeBytes:3},product="{A0000000-0000-0000-0000-000000000000}",contract={rootRelativePath:root,sourceProductCode:product,sourceInstallerSha256:pin,sourceProjectRevisionSha256:evidence,intelCapture:{rootRelativePath:root,installerArchitecture:"x86",packageTemplate:"Intel;1033"},operator:{selected,task:"Use and close",arguments:[],windowWaitSeconds:30,operatorSessionSeconds:120,sourceRunId:"user-intel",sourceReceiptSha256:receipt,sourceEvidenceRootHash:evidence,sourceGuestAgentSha256:pin}};
  let rootWow=true,windowWow=true;
  let snapshot={phase:"idle"},elevated=false,accountClean=true,clientArch="x64",exportArch="x64",candidateArch="x86",failed=false;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {installer:source,"assessment-agent":agent,workspace:parent,"package-output":output}[args.kind];
    if(name==="inspect_msi_intake")return {sha256:pin,packageTemplate:"Intel;1033",platform:"intel"};
    if(name==="prepare_new_msi")return null;
    if(name==="load_msi_capture"){
      if(failed)return {runId:"user-intel",reportKind:"unsuccessfulAttempt",outcomeRecorded:"failed",recordedCleanupVerified:false,currentUserX86CaptureContract:{rootRelativePath:root,installerArchitecture:"x86",packageTemplate:"Intel;1033"}};
      return {runId:"user-intel",reportKind:"completedCurrentUserX86Capture",recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,discovery:{beforeInstall:{status:"notRegistered"},afterInstall:{status:"notRegistered"},currentUser:{before:{status:"notRegistered"},after:{status:"installed"},context:{userSid:sid,administratorsEnabled:false},installerToken:token}},currentUserX86Capture:{capture:{packageTemplate:"Intel;1033",installerImagePath:"C:\\Windows\\System32\\msiexec.exe",clientArchitecture:clientArch,installerToken:{...token,isElevated:elevated},agentUserSid:agentSid,processSessionId:2,tokenSessionId:2,agentSessionId:2,rootAbsentBefore:true,jobEmpty:true,candidateScanComplete:true,candidates:[{relativePath:entry,sha256:pin,architecture:"x86"},{relativePath:"helper.exe",sha256:manifest,architecture:"x64"}]},accountCleanup:{environmentDestroyed:true,profileUnloaded:accountClean,accountDeleted:true,errors:[]}},capturedPayload:{rootRelativePath:root,archiveSha256:pin,manifest:{entries:[{},{}],totalSizeBytes:6}}};
    }
    if(name==="prepare_installed_current_user_msi_operator")return null;
    if(name==="load_installed_current_user_msi_operator")return {runId:"intel-test",reportKind:"completedInstalledOperator",evidenceStatus:"receiptBound",recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,currentUserInstalledOperatorContract:contract,scenario:{installExitCode:0,installDiscovery:{productCode:product,currentUser:{before:{status:"notRegistered"},after:{status:"installed"},context:{userSid:sid,administratorsEnabled:false},installerToken:token}},currentUserInstalledOperator:{intelClient:{packageTemplate:"Intel;1033",clientArchitecture:clientArch},installerImagePath:"C:\\Windows\\System32\\msiexec.exe",processSessionId:2,tokenSessionId:2,agentSessionId:2,agentUserSid:agentSid,jobEmpty:true,rootAbsentBefore:true,candidateScanComplete:true,installerAuthenticationId:"0000000000001234",accountCleanup:{environmentDestroyed:true,profileUnloaded:true,accountDeleted:true,errors:[]},operator:{selected,authenticationId:"0000000000001234",process:{token,processSessionId:2,tokenSessionId:2,wow64Architecture:rootWow?{processMachine:332,nativeMachine:34404}:null},windowWow64Architecture:windowWow?{processMachine:332,nativeMachine:34404}:null,windowObserved:true,jobEmpty:true,exitCode:0}}}};
    if(name==="export_msi_capture")return {sourcePath:"C:\\export\\candidate",manifestSha256:manifest,entrypointRelativePath:entry,entrypointArchitecture:exportArch};
    if(name==="inspect_portable_executables")return {manifestSha256:manifest,executables:[entry],architectures:{[entry]:candidateArch}};
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  await click("pickNewMsi");await click("pickNewMsiAgent");await click("pickNewMsiEvidence");set("newMsiPin",pin);set("newMsiOperator","operator");
  set("newMsiScope","currentUser","change");assert.equal(element("msiCurrentUserCaptureFields").hidden,false);assert.equal(element("msiCurrentUserRootField").hidden,false);assert.equal(element("prepareNewMsi").disabled,true);
  set("msiCurrentUserRoot",root);await click("prepareNewMsi");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.find(c=>c.name==="prepare_new_msi").args)),{source,guestAgent:agent,evidenceParent:parent,guestAgentSha256:pin,operator:"operator",selection:{inspection:{sha256:pin,packageTemplate:"Intel;1033",platform:"intel"},scope:"currentUser",purpose:"capture",captureRootRelativePath:root}});
  snapshot={phase:"review",workflowId:"user-intel",review:{challengeId:"r",exactConfirmation:"approve",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/msi-current-user-x86-capture-review/v0alpha1",capture:{rootRelativePath:root,installerArchitecture:"x86",packageTemplate:"Intel;1033"},installerSha256:pin,guestAgentSha256:pin,installTimeoutSeconds:300,maxEntries:2048,maxBytes:268435456}),approvalJson:JSON.stringify({trustDeltas:["Reviewed ordinary-user Intel capture"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/MSI package declares x86 \(Intel\).*Intel;1033/);assert.match(element("reviewExecution").textContent,/fresh ordinary user, without AIW elevation or machine fallback/);assert.match(element("reviewExecution").textContent,/LocalAppData\\Programs\\Vendor/);
  snapshot={phase:"completed",workflowId:"user-intel",result:{outcome:"verified",runId:"user-intel",workspace:"C:\\capture",msiCapture:{project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  elevated=true;await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true);elevated=false;
  accountClean=false;await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true);accountClean=true;
  clientArch="x86";await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,true);clientArch="x64";
  failed=true;await click("openMsiCapture");assert.equal(element("msiCaptureExportPanel").hidden,true);assert.match(element("msiCaptureSummary").textContent,/Requested current-user .*Intel;1033.*No exportable capture/);failed=false;
  await click("viewCaptureResults");assert.equal(element("msiCaptureExportPanel").hidden,false);assert.equal(element("exeInstalledOperatorPanel").hidden,false);assert.match(element("msiCaptureSummary").textContent,/actual fixed native x64 ordinary Windows Installer client, same-user unmanaged registration and environment\/profile\/account cleanup verified.*1 measured x86, 1 measured x64/);
  await click("chooseMsiCaptureParent");set("msiCaptureName","candidate");set("exeCaptureEntry","helper.exe");assert.equal(element("exeInstalledOperatorPanel").hidden,false);set("exeCaptureEntry",entry);
  await click("exportMsiCapture");assert.equal(element("assessMsiCapture").hidden,true);exportArch=undefined;await click("exportMsiCapture");assert.equal(element("assessMsiCapture").hidden,true);
  exportArch="x86";await click("exportMsiCapture");assert.deepEqual(JSON.parse(JSON.stringify(calls.filter(c=>c.name==="export_msi_capture").at(-1).args.inputs)),{workspace:"C:\\capture",runId:"user-intel",project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,destinationParent:output,destinationLeaf:"candidate",entryPoint:entry,currentUserX86Capture:true});
  candidateArch="x64";await click("assessMsiCapture");assert.match(element("assessmentPreviewStatus").textContent,/exported folder differs/);candidateArch="x86";await click("assessMsiCapture");assert.equal(element("portableCheckKind").value,"operator");assert.equal(element("savePortableCheck").hidden,true);
  await click("viewCaptureResults");set("exeCaptureEntry",entry);set("exeInstalledOperator","operator");set("exeInstalledTask","Use and close");await click("prepareInstalledExeOperator");
  assert.equal(calls.filter(c=>c.name==="prepare_installed_current_user_msi_operator").at(-1).args.inputs.entryPoint,entry);
  snapshot={phase:"review",workflowId:"intel-test",review:{challengeId:"review",exactConfirmation:"approve",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/msi-current-user-installed-operator-review/v0alpha1",contract,guestAgentSha256:pin,installTimeoutSeconds:300}),approvalJson:JSON.stringify({trustDeltas:["Reviewed Intel test"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/actual native x64 System32 Windows Installer client, independently measured selected x86 PE, with actual WOW64 root and window evidence/);
  snapshot={phase:"completed",workflowId:"intel-test",result:{outcome:"verified",runId:"intel-test",workspace:"C:\\run",msiInstalledOperator:{project:"C:\\new.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();await click("viewMsiInstalledOperatorResults");
  assert.match(element("msiCaptureSummary").textContent,/actual native x64 client and selected x86 architecture: verified/);
  rootWow=false;await click("viewMsiInstalledOperatorResults");assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified/);rootWow=true;
  windowWow=false;await click("viewMsiInstalledOperatorResults");assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified/);windowWow=true;
  clientArch="x86";await click("viewMsiInstalledOperatorResults");assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified/);
  assert.ok(!calls.some(c=>c.name==="prepare_installed_exe_operator"||c.name.includes("approval")||c.name.startsWith("start_")));
});
test("direct current-user MSI capture keeps install-only default, then selects a measured candidate from retained results",async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),manifest="d".repeat(64);
  let snapshot={phase:"idle"}, incomplete=false;
  const selected={installer:"C:\\app.msi","assessment-agent":"C:\\agent.exe",workspace:"C:\\runs","package-output":"C:\\export"};
  const exported={sourcePath:"C:\\export\\candidate",manifestSha256:manifest,entrypointRelativePath:"control.exe"};
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return selected[args.kind];
    if(name==="inspect_msi_intake")return {sha256:pin,packageTemplate:"x64;1033",platform:"x64"};
    if(name==="prepare_new_msi")return null;
    if(name==="load_msi_capture")return {runId:"user-capture",reportKind:"completedCurrentUserCapture",
      recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,
      discovery:{currentUser:{before:{status:"notRegistered"},after:{status:"installed"},
        context:{userSid:"S-1-5-21-1-2-3-1001",administratorsEnabled:false},
        installerToken:{userSid:"S-1-5-21-1-2-3-1001",isElevated:false,isAppContainer:false,integrity:{rid:8192}}}},
      currentUserCapture:{rootAbsentBefore:true,jobEmpty:true,processSessionId:1,tokenSessionId:1,agentSessionId:1,candidateScanComplete:true,candidates:[
        {relativePath:"control.exe",sha256:pin,architecture:"x64"},{relativePath:"other.exe",sha256:manifest,architecture:"x64"}],
        accountCleanup:{environmentDestroyed:true,profileUnloaded:!incomplete,accountDeleted:true,errors:[]}},
      capturedPayload:{rootRelativePath:"AIW-PerUserMsiCapture",archiveSha256:pin,manifest:{entries:[{}],totalSizeBytes:42}}};
    if(name==="export_msi_capture")return exported;
    if(name==="inspect_portable_executables")return {manifestSha256:manifest,executables:[exported.entrypointRelativePath],architectures:{[exported.entrypointRelativePath]:"x64"}};
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();
  const set=(id,value)=>{element(id).value=value;element(id).handlers.input();};
  await click("pickNewMsi");await click("pickNewMsiAgent");await click("pickNewMsiEvidence");
  set("newMsiPin",pin);set("newMsiOperator","operator");
  element("newMsiScope").value="currentUser";element("newMsiScope").handlers.change();
  assert.equal(element("msiCurrentUserCaptureFields").hidden,false);
  assert.equal(element("msiCurrentUserRootField").hidden,true);
  await click("prepareNewMsi");
  assert.equal(calls.find(c=>c.name==="prepare_new_msi").args.selection.captureRootRelativePath,undefined);
  set("msiCurrentUserTask","capture");
  assert.equal(element("msiCurrentUserRootField").hidden,false);
  assert.equal(element("prepareNewMsi").disabled,true);
  set("msiCurrentUserRoot","AIW-PerUserMsiCapture");
  assert.equal(element("prepareNewMsi").disabled,false);
  await click("prepareNewMsi");
  assert.equal(calls.filter(c=>c.name==="prepare_new_msi").at(-1).args.selection.captureRootRelativePath,"AIW-PerUserMsiCapture");
  assert.equal(calls.filter(c=>c.name==="prepare_new_msi").at(-1).args.selection.scope,"currentUser");
  snapshot={phase:"completed",workflowId:"user-capture-workflow",result:{outcome:"verified",runId:"user-capture",workspace:"C:\\capture",
    msiCapture:{project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};
  await poll();await click("viewCaptureResults");
  assert.equal(element("exeCaptureEntryField").hidden,false);
  assert.match(element("msiCaptureSummary").textContent,/LocalAppData\\Programs.*same-user unmanaged MSI registration verified/);
  await click("chooseMsiCaptureParent");set("msiCaptureName","candidate");
  assert.equal(element("exportMsiCapture").disabled,true);
  set("exeCaptureEntry","control.exe");await click("exportMsiCapture");
  assert.equal(calls.find(c=>c.name==="export_msi_capture").args.inputs.entryPoint,"control.exe");
  await click("assessMsiCapture");
  assert.equal(element("assessmentSource").value,exported.sourcePath);
  assert.equal(element("portableEntry").value,exported.entrypointRelativePath);
  assert.equal(element("directPackagingPanel").hidden,true);
  element("portableCheckKind").value="package";element("portableCheckKind").handlers.change();
  assert.equal(element("directPackagingPanel").hidden,false);
  element("portableMode").value="ordinary";element("portableMode").handlers.change();
  element("directPackagingName").value="captured-package";element("directPackagingName").handlers.input();
  assert.equal(element("prepareDirectPackagingSource").disabled,false);
  incomplete=true;await click("openMsiCapture");
  assert.equal(element("msiCaptureResult").hidden,true);
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  assert.equal(element("assessMsiCapture").hidden,true);
  assert.ok(!calls.some(c=>c.name.includes("approval")||c.name.startsWith("start_")));
});

test("current-user MSI capture selects a separate installed-context test, binds prior and new agent, and reopens measured same logon",async()=>{
  const pin="a".repeat(64),receipt="b".repeat(64),evidence="c".repeat(64),fresh="d".repeat(64),nextReceipt="e".repeat(64),nextEvidence="f".repeat(64);
  const selected={relativePath:"control.exe",sha256:pin,architecture:"x64",sizeBytes:3},sid="S-1-5-21-1-2-3-1001",product="{A0000000-0000-0000-0000-000000000000}";
  const token={userSid:sid,isElevated:false,isAppContainer:false,integrity:{rid:8192}}, context={userSid:sid,administratorsEnabled:false};
  const user={before:{status:"notRegistered"},after:{status:"installed"},installerToken:token,context};
  const cleanup={environmentDestroyed:true,profileUnloaded:true,accountDeleted:true,errors:[]};
  const operator={sourceRunId:"capt",sourceReceiptSha256:receipt,sourceEvidenceRootHash:evidence,sourceGuestAgentSha256:pin,selected,task:"Open the app",arguments:["literal"],windowWaitSeconds:30,operatorSessionSeconds:120};
  const contract={sourceProductCode:product,sourceInstallerSha256:pin,sourceProjectRevisionSha256:evidence,rootRelativePath:"Vendor",operator};
  let snapshot={phase:"completed",workflowId:"capt-workflow",result:{outcome:"verified",runId:"capt",workspace:"C:\\capture",msiCapture:{project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};
  let mismatch=false,failed=false;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return args.kind==="assessment-agent"?"C:\\fresh-agent.exe":"C:\\evidence";
    if(name==="load_msi_capture")return {runId:"capt",reportKind:"completedCurrentUserCapture",recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,
      discovery:{currentUser:user},currentUserCapture:{rootAbsentBefore:true,jobEmpty:true,processSessionId:2,tokenSessionId:2,agentSessionId:2,candidateScanComplete:true,candidates:[selected],accountCleanup:cleanup},capturedPayload:{rootRelativePath:"Vendor",archiveSha256:pin,manifest:{entries:[{}],totalSizeBytes:3}}};
    if(name==="prepare_installed_current_user_msi_operator")return null;
    if(name==="load_installed_current_user_msi_operator")return failed?{runId:"test",reportKind:"unsuccessfulAttempt",recordedCleanupVerified:false,currentUserInstalledOperatorContract:contract,diagnostic:{receiptBound:false,summary:"Guest stopped"}}:
      {runId:"test",reportKind:"completedInstalledOperator",evidenceStatus:"receiptBound",recordedCleanupVerified:true,receiptSha256:nextReceipt,evidenceRootHash:nextEvidence,currentUserInstalledOperatorContract:contract,
      scenario:{installExitCode:0,installDiscovery:{productCode:product,currentUser:user},currentUserInstalledOperator:{processSessionId:2,tokenSessionId:2,agentSessionId:2,agentUserSid:"S-1-5-21-1-2-3-1000",jobEmpty:true,rootAbsentBefore:true,candidateScanComplete:true,installerAuthenticationId:"0000000000001234",accountCleanup:cleanup,
      operator:{selected,process:{token,processSessionId:2,tokenSessionId:2},authenticationId:mismatch?"0000000000009999":"0000000000001234",windowObserved:true,exitCode:0,jobEmpty:true}}}};
    throw new Error("Unexpected "+name);
  });
  const click=id=>element(id).handlers.click();const set=(id,v)=>{element(id).value=v;element(id).handlers.input();};
  await click("chooseSessionGuestAgent");await click("chooseSessionEvidenceParent");set("sessionGuestAgentSha256",fresh);set("sessionOperator","operator");await click("applyAssessmentSessionSetup");
  await poll();await click("viewCaptureResults");
  assert.equal(element("exeInstalledOperatorPanel").hidden,false);
  assert.equal(element("msiCaptureExportPanel").hidden,false);
  set("exeInstalledTask","Open the app");set("exeInstalledArgs",'["literal"]');assert.equal(element("exeInstalledOperator").value,"operator");
  await click("chooseExeInstalledNewAgent");assert.equal(element("prepareInstalledExeOperator").disabled,true);set("exeInstalledNewAgentPin",fresh);await click("prepareInstalledExeOperator");
  const sent=calls.find(c=>c.name==="prepare_installed_current_user_msi_operator").args.inputs;
  assert.deepEqual(JSON.parse(JSON.stringify(sent)),{workspace:"C:\\capture",runId:"capt",project:"C:\\capture.jsn",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,entryPoint:"control.exe",task:"Open the app",arguments:["literal"],windowWaitSeconds:30,operatorSessionSeconds:120,operator:"operator",currentGuestAgent:"C:\\fresh-agent.exe",currentGuestAgentSha256:fresh});
  snapshot={phase:"review",workflowId:"fresh-test",review:{challengeId:"review",exactConfirmation:"approve",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/msi-current-user-installed-operator-review/v0alpha1",contract,guestAgentSha256:fresh,installTimeoutSeconds:300}),approvalJson:JSON.stringify({trustDeltas:["Reviewed current-user test"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/current-user MSI.*ordinary client/);assert.match(element("reviewExecution").textContent,/LocalAppData\\Programs\\Vendor/);assert.match(element("reviewExecution").textContent,/same measured ordinary user and logon/);
  snapshot={phase:"completed",workflowId:"fresh-test",result:{outcome:"verified",runId:"test",workspace:"C:\\run",msiInstalledOperator:{project:"C:\\new.json",guestAgentSha256:fresh,receiptSha256:nextReceipt,evidenceRootHash:nextEvidence}}};await poll();await click("viewMsiInstalledOperatorResults");
  assert.match(element("msiCaptureSummary").textContent,/Same measured ordinary account, session and logon: verified/);assert.equal(element("msiCaptureExportPanel").hidden,true);assert.equal(element("exeInstalledOperatorPanel").hidden,true);
  mismatch=true;await click("viewMsiInstalledOperatorResults");assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified.*Same measured ordinary account, session and logon: not verified/);
  failed=true;await click("openMsiInstalledOperator");assert.match(element("msiCaptureSummary").textContent,/Unverified guest diagnostic: Guest stopped/);
  assert.ok(!calls.some(c=>c.name==="prepare_installed_exe_operator"||c.name==="export_msi_capture"||c.name.includes("approval")||c.name.startsWith("start_")));
});
test("selected portable or standalone x86/x64 can prepare a data-only MSIX source without any assessment run",async()=>{
  const folder="C:\\apps\\capture",exe="C:\\apps\\modern.exe",output="D:\\packages",pin="a".repeat(64),packagePin="b".repeat(64),packageId="new-source";
  let snapshot={phase:"idle"},kind="folder",entry="legacy.exe",arch="x86",mode="classicAppContainer",reviewArch="x86",reviewMode=mode,packagingOnly=true,outputChoice=output,exportPin=packagePin,exportError=false,holdPicker=false,resolvePicker;
  const packagePath=output+"\\"+packageId;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input"){
      if(args.kind==="workspace")return folder;
      if(args.kind==="assessment-exe")return exe;
      if(args.kind==="package-output")return holdPicker?new Promise(resolve=>{resolvePicker=resolve;}):outputChoice;
      if(args.kind==="msix-output")return output+"\\candidate.msix";
      throw new Error("Unexpected picker "+args.kind);
    }
    if(name==="inspect_portable_executables")return {manifestSha256:pin,executables:[entry,"unknown.exe"],architectures:{[entry]:arch}};
    if(name==="export_direct_packaging_source"){
      if(exportError)throw new Error("Application changed; re-inspect.");
      return {package:packagePath,packageManifestSha256:exportPin};
    }
    if(name==="review_replay_packages")return {packageManifestSha256:packagePin,architecture:reviewArch,mode:reviewMode,packagingOnly,scenarioId:"packaging",steps:[{type:"stagePortable"},{type:"launch",relativePath:entry,argumentCount:0}],inputs:[],expectedOutputs:[]};
    if(name==="review_portable_msix")return {status:"review",planSha256:pin,makeAppxVersion:"10.0.28000.3231",plan:{...args.request,architecture:arch,fullTrust:args.request.packageMode==="FullTrust",payload:[{}]}};
    throw new Error("Unexpected execution route "+name);
  },true);
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();},click=id=>element(id).handlers.click();
  const exports=()=>calls.filter(c=>c.name==="export_direct_packaging_source");
  set("assessmentIntakeMode","portable","change");set("portableCheckKind","package","change");set("directPackagingName",packageId);
  assert.equal(element("portableCheckKind").disabled,false);assert.equal(element("directPackagingPanel").hidden,false);
  assert.equal(element("portablePackageHelp").hidden,false);assert.equal(element("portableBasicHelp").hidden,true);
  assert.equal(element("portableModeLabel").textContent,"Package intent");assert.equal(element("portableEntryLabel").textContent,"Executable to package");
  assert.equal(element("portableOperatorFields").hidden,true);assert.equal(element("assessmentEvidenceField").hidden,true);
  assert.equal(element("assessmentPreparation").hidden,true);assert.equal(element("chooseAssessmentAgent").disabled,true);
  assert.equal(element("prepareDirectPackagingSource").disabled,true);
  await click("chooseAssessmentFolder");await click("inspectPortable");set("portableEntry","unknown.exe","change");
  assert.equal(element("prepareDirectPackagingSource").disabled,true);
  set("portableEntry",entry,"change");set("portableMode",mode,"change");set("directPackagingName","");
  assert.equal(element("prepareDirectPackagingSource").disabled,true);set("directPackagingName",packageId);
  assert.equal(element("portableCheckKind").value,"package");assert.equal(element("prepareDirectPackagingSource").disabled,false);
  assert.equal(element("portableBasicChoice").disabled,true);assert.equal(element("portableCheckKind").disabled,false);
  assert.equal(element("portableOperatorFields").hidden,true);assert.equal(element("assessmentPreparation").hidden,true);
  assert.equal(element("savePortableCheck").disabled,true);assert.equal(element("prepareAssessment").disabled,true);
  const beforeNoRun=calls.length;await click("prepareAssessment");await click("savePortableCheck");await click("previewAssessment");await click("chooseAssessmentAgent");await click("chooseAssessmentEvidence");
  assert.equal(calls.length,beforeNoRun);
  outputChoice=null;await click("prepareDirectPackagingSource");assert.equal(exports().length,0);outputChoice=output;
  holdPicker=true;const pending=click("prepareDirectPackagingSource");snapshot={phase:"idle",pairedRecoveryRequired:true};await poll();resolvePicker(output);await pending;assert.equal(exports().length,0);holdPicker=false;snapshot={phase:"idle"};await poll();
  exportError=true;await click("prepareDirectPackagingSource");assert.match(element("directPackagingStatus").textContent,/changed/);exportError=false;
  exportPin=undefined;await click("prepareDirectPackagingSource");assert.match(element("directPackagingStatus").textContent,/usable package identity/);exportPin=packagePin;
  reviewArch="x64";await click("prepareDirectPackagingSource");assert.match(element("replayReviewStatus").textContent,/selected architecture, purpose or mode/);assert.equal(element("msixBridge").open,false);
  reviewArch="x86";await click("prepareDirectPackagingSource");
  assert.deepEqual(JSON.parse(JSON.stringify(exports().at(-1).args)),{source:folder,kind,manifestSha256:pin,entry,mode,packageId,outputParent:output});
  assert.match(element("replayReviewMode").textContent,/Measured x86.*packaging only/);assert.equal(element("msixBridge").open,true);assert.equal(element("msixPackageMode").value,"AppContainer");assert.equal(element("prepareReplayPanel").hidden,true);assert.equal(element("preparePortableReplay").disabled,true);assert.match(element("directPackagingStatus").textContent,/No app ran or MSIX was built/);
  assert.equal(element("msixPublisher").value,"");assert.equal(element("reviewMsix").disabled,true);
  // A new source invalidates the guided selection before any package can be prepared.
  kind="exe";entry="payload.exe";arch="x64";mode="ordinary";reviewArch="x64";reviewMode=mode;
  await click("chooseAssessmentExe");assert.equal(element("prepareDirectPackagingSource").disabled,true);assert.equal(element("directPackagingStatus").textContent,"");
  await click("inspectPortable");set("portableEntry",entry,"change");set("portableMode",mode,"change");
  assert.equal(element("portableCheckKind").value,"package");assert.equal(element("portableBasicChoice").disabled,false);
  assert.equal(element("assessmentPreparation").hidden,true);assert.equal(element("assessmentEvidenceField").hidden,true);
  packagingOnly=false;await click("prepareDirectPackagingSource");assert.match(element("replayReviewStatus").textContent,/selected architecture, purpose or mode/);assert.equal(element("msixBridge").open,false);
  packagingOnly=true;await click("prepareDirectPackagingSource");
  assert.deepEqual(JSON.parse(JSON.stringify(exports().at(-1).args)),{source:exe,kind,manifestSha256:pin,entry,mode,packageId,outputParent:output});
  assert.match(element("replayReviewMode").textContent,/Measured x64.*packaging only/);assert.equal(element("msixPackageMode").value,"FullTrust");assert.equal(element("prepareReplayPanel").hidden,true);
  set("msixExecutable",entry,"change");set("msixName","Example.App");set("msixPublisher","CN=Admin");await click("chooseMsixOutput");await click("reviewMsix");
  assert.equal(element("buildMsix").disabled,false);assert.match(element("msixPlanSummary").textContent,/x64 packaging only/);
  assert.ok(!calls.some(c=>/^(prepare_|start_|submit_approval|build_portable_msix|verify_signed_portable_msix|export_signed_msix_test)/.test(c.name)));
});
test("measured x86 portable choice automatically uses interactive mode and opens packaging-only MSIX source from Results",async()=>{
  const source="C:\\apps\\portable", pin="ab".repeat(32), agent="C:\\tools\\agent.exe", evidence="C:\\evidence";
  let snapshot={phase:"idle"}, sent;
  const packagePath="C:\\evidence\\x86-package",packageId="x86-package";
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {workspace:source,"assessment-agent":agent,evidence,"package-output":evidence}[args.kind];
    if(name==="inspect_portable_executables")return {manifestSha256:pin,executables:["legacy.exe","modern.exe","unrecognized.exe"],architectures:{"legacy.exe":"x86","modern.exe":"x64"}};
    if(name==="prepare_portable_operator_session"){sent=args;snapshot={phase:"preparing",workflowId:"x86"};return null;}
    if(name==="export_operator_packaging_source"){
      assert.deepEqual({...args},{workspace:"C:\\evidence\\run",runId:"x86-v7",outputParent:evidence,packageId});
      return {package:packagePath,packageManifestSha256:pin};
    }
    if(name==="review_replay_packages"){
      assert.deepEqual({...args},{candidate:packagePath,baseline:null});
      return {packageManifestSha256:pin,mode:"classicAppContainer",architecture:"x86",packagingOnly:true,steps:[{type:"stagePortable"},{type:"launch",relativePath:"legacy.exe",argumentCount:0}]};
    }
    throw new Error("Unexpected "+name);
  },true);
  const change=(id,v,event="change")=>{element(id).value=v;element(id).handlers[event]();};
  const click=id=>element(id).handlers.click();
  change("assessmentIntakeMode","portable");await click("chooseAssessmentFolder");await click("inspectPortable");
  change("portableCheckKind","basic");change("portableEntry","modern.exe");
  assert.match(element("portableArchitectureFact").textContent,/Measured x64/);
  assert.equal(element("savePortableCheck").disabled,false);
  change("portableEntry","unrecognized.exe");
  assert.match(element("portableArchitectureFact").textContent,/does not have a recognized/);
  assert.equal(element("savePortableCheck").disabled,true);
  change("portableEntry","legacy.exe");
  assert.equal(element("portableCheckKind").value,"operator");
  assert.equal(element("portableCheckKind").disabled,false);assert.equal(element("portableBasicChoice").disabled,true);
  assert.equal(element("savePortableCheck").hidden,true);
  assert.match(element("portableArchitectureFact").textContent,/Measured x86.*WOW64/);
  change("portableMode","classicAppContainer");change("portableOperatorSeconds","120","input");
  change("portableOperatorTask","Use the application","input");
  await click("chooseAssessmentAgent");await click("chooseAssessmentEvidence");
  change("assessmentAgentSha256",pin,"input");change("assessmentOperator","Lab Admin","input");
  assert.equal(element("prepareAssessment").disabled,false);
  assert.equal(element("portableStateFields").hidden,true);
  element("portableStateEnabled").checked=true;element("portableStateEnabled").handlers.change();
  change("portableStateFileRoot","localAppData");change("portableStateFilePath","Vendor\\Legacy","input");
  assert.equal(element("prepareAssessment").disabled,false);
  await click("prepareAssessment");
  assert.deepEqual(JSON.parse(JSON.stringify(sent.stateScope)),{filesystem:{root:"localAppData",relativePath:"Vendor\\Legacy"}});
  assert.equal(sent.entry,"legacy.exe");
  assert.equal(sent.mode,"classicAppContainer");
  assert.equal(sent.architecture,undefined);
  snapshot={phase:"review",workflowId:"x86",review:{challengeId:"review",exactConfirmation:"approve",
    recipeJson:JSON.stringify({schemaVersion:"aiw.dev/portable-operator-session-review/v0alpha1",session:{path:"legacy.exe",mode:"classicAppContainer",architecture:"x86",windowWaitSeconds:30,operatorSessionSeconds:120,stateScope:sent.stateScope},operatorTask:"Use the application"}),
    approvalJson:JSON.stringify({trustDeltas:["exact measured x86"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/Reviewed executable architecture: x86.*WOW64/);
  assert.match(element("reviewExecution").textContent,/no x86 unattended\/basic assessment/);
  assert.match(element("reviewExecution").textContent,/Local AppData\\Vendor\\Legacy/);
  for (const version of ["v7"]) {
    const runId="x86-"+version;
    snapshot={phase:"completed",workflowId:runId,result:{outcome:"verified",runId,workspace:"C:\\evidence\\run",liveGenericAssessment:true,portableOperatorMode:"classicAppContainer",
      reportMarkdown:JSON.stringify({schemaVersion:"aiw.dev/wsb-portable-operator-session-report/"+version,runId,requestedArchitecture:"x86",
      requestedStateScope:sent.stateScope,stateChanges:null,observation:{state:{before:null,after:null},process:{wow64Architecture:{processMachine:332,nativeMachine:34404}}}})}};await poll();
    assert.equal(element("result-title").textContent,"Operator session observed");
    assert.equal(element("portableOperatorRepeat").hidden,false);
    assert.equal(element("portableOperatorPackaging").hidden,false);
    assert.match(element("portableOperatorPackagingHint").textContent,/unsigned x86 MSIX packaging only/);
    assert.equal(element("portableOperatorState").hidden,false);
    assert.equal(element("exportOperatorPackagingSource").disabled,true);
    element("portableOperatorPackageId").value=packageId;element("portableOperatorPackageId").handlers.input();
    assert.equal(element("exportOperatorPackagingSource").disabled,false);
    await click("exportOperatorPackagingSource");
    assert.equal(element("msixBridge").open,true);
    assert.equal(element("preparePortableReplay").hidden,true);
    assert.equal(element("preparePortableReplay").disabled,true);
  }
  assert.ok(!calls.some(c=>["save_basic_portable_check","prepare_portable_replay","submit_approval","start_approved_workflow","build_portable_msix"].includes(c.name)));
});

test("optional portable operator state scope is default off, validated and review-bound without new execution", async () => {
  const source="C:\\apps\\portable",pin="ab".repeat(32),agent="C:\\tools\\agent.exe",evidence="C:\\evidence";
  let snapshot={phase:"idle"}, sent=null;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {workspace:source,"assessment-agent":agent,evidence}[args.kind];
    if(name==="inspect_portable_executables")return {manifestSha256:pin,executables:["app.exe"],architectures:{"app.exe":"x64"}};
    assert.equal(name,"prepare_portable_operator_session");
    sent=args;snapshot={phase:"preparing",workflowId:"state-reviewed"};return null;
  });
  const change=(id,v,event="change")=>{element(id).value=v;element(id).handlers[event]();};
  const click=id=>element(id).handlers.click();
  change("assessmentIntakeMode","portable");await click("chooseAssessmentFolder");await click("inspectPortable");
  change("portableEntry","app.exe");change("portableMode","classicAppContainer");change("portableCheckKind","operator");
  change("portableOperatorSeconds","120","input");change("portableOperatorTask","Use the application","input");
  await click("chooseAssessmentAgent");await click("chooseAssessmentEvidence");
  change("assessmentAgentSha256",pin,"input");change("assessmentOperator","Lab Admin","input");
  assert.equal(element("portableStateFields").hidden,true);
  assert.equal(element("prepareAssessment").disabled,false);
  element("portableStateEnabled").checked=true;element("portableStateEnabled").handlers.change();
  assert.equal(element("portableStateFields").hidden,false);
  assert.equal(element("prepareAssessment").disabled,true);
  change("portableStateFileRoot","localAppData");
  change("portableStateFilePath","..\\Other","input");
  assert.equal(element("prepareAssessment").disabled,true);
  change("portableStateFilePath","Vendor\\Tool","input");
  change("portableStateRegistryPath","Vendor\\Tool","input");
  assert.equal(element("prepareAssessment").disabled,false);
  await click("prepareAssessment");
  assert.deepEqual(JSON.parse(JSON.stringify(sent.stateScope)),{filesystem:{root:"localAppData",relativePath:"Vendor\\Tool"},registrySoftwareSubtree:"Vendor\\Tool"});
  snapshot={phase:"review",workflowId:"state-reviewed",review:{challengeId:"review",exactConfirmation:"approve hash",
    recipeJson:JSON.stringify({schemaVersion:"aiw.dev/portable-operator-session-review/v0alpha1",session:{path:"app.exe",mode:"classicAppContainer",windowWaitSeconds:30,operatorSessionSeconds:120,stateScope:sent.stateScope},operatorTask:"Use the application"}),
    approvalJson:JSON.stringify({trustDeltas:["exact measured metadata scope"]})}};
  await poll();
  assert.match(element("reviewExecution").textContent,/Local AppData\\Vendor\\Tool/);
  assert.match(element("reviewExecution").textContent,/HKCU\\Software\\Vendor\\Tool/);
  assert.match(element("reviewExecution").textContent,/Incomplete snapshots remain unknown/);
  assert.ok(!calls.some(c=>["submit_approval","start_approved_workflow","save_basic_portable_check"].includes(c.name)));
});

test("state report versions retain operator Results and repeat/package affordances",async()=>{
  let snapshot={phase:"idle"};
  const {element,poll}=await retainedResultsFixture(name=>{assert.equal(name,"get_state");return snapshot;});
  for(const [version,mode] of [["v5","ordinary"],["v6","classicAppContainer"]]){
    const runId="state-"+version;
    const report={schemaVersion:"aiw.dev/wsb-portable-operator-session-report/"+version,runId,
      requestedStateScope:{filesystem:{root:"localAppData",relativePath:"Vendor"}},
      observation:{state:{before:null,after:null}},stateChanges:null};
    snapshot={phase:"completed",workflowId:runId,result:{outcome:"verified",runId,workspace:"C:\\owned\\state-"+version,
      liveGenericAssessment:true,portableOperatorMode:mode,reportMarkdown:JSON.stringify(report)}};
    await poll();
    assert.equal(element("result-title").textContent,"Operator session observed");
    assert.equal(element("portableOperatorRepeat").hidden,false);
    assert.equal(element("portableOperatorPackaging").hidden,false);
    assert.equal(element("portableOperatorState").hidden,false);
  }
});

test("verified machine and current-user EXE capture can directly review installed-context test and reopen results without export",async()=>{
  const pin="ab".repeat(32),receipt="bc".repeat(32),evidence="cd".repeat(32),testReceipt="de".repeat(32),testEvidence="ef".repeat(32);
  const candidate={relativePath:"control.exe",sha256:pin,sizeBytes:3,architecture:"x64"};
  const captured={runId:"capture",project:"C:\\capture\\project.json",workspace:"C:\\capture"};
  const tested={runId:"test",project:"C:\\test\\project.json",workspace:"C:\\test"};
  const ordinary={userSid:"S-1-5-21-1-2-3-1001",isElevated:false,isAppContainer:false,integrity:{rid:8192}};
  const context={userSid:ordinary.userSid,administratorsEnabled:false};
  const cleanup={environmentDestroyed:true,profileUnloaded:true,accountDeleted:true,errors:[]};
  const contract={sourceRunId:"capture",sourceGuestAgentSha256:pin,sourceReceiptSha256:receipt,sourceEvidenceRootHash:evidence,selected:candidate,task:"Use the installed app",arguments:["--test","one two"],windowWaitSeconds:30,operatorSessionSeconds:120};
  let snapshot={phase:"idle"},currentUser=false,failed=false,logonMismatch=false;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="load_exe_install_capture"){
      if(args.runId==="test")return {runId:"test",requestedScope:currentUser?"currentUserLocalAppDataPrograms":"machineProgramFiles",requestedOperator:contract,evidenceStatus:"receiptBound",
        recordedCleanupVerified:true,receiptSha256:testReceipt,evidenceRootHash:testEvidence,recordedOutcome:"insufficientEvidence",
        observation:{scope:currentUser?"currentUserLocalAppDataPrograms":undefined,sourceStaged:true,rootAbsentBefore:true,
          ...(currentUser?{standardContext:context,accountCleanup:cleanup,installerAuthenticationId:"000000000000abcd"}:{}),
          process:{token:currentUser?ordinary:{isElevated:true},processSessionId:1,tokenSessionId:1,agentSessionId:1},exitCode:0,jobEmpty:true,error:failed?"App did not close":null,
          operator:{selected:candidate,process:{token:ordinary,processSessionId:1,tokenSessionId:1},standardContext:currentUser?null:context,
            ...(currentUser?{authenticationId:logonMismatch?"000000000001abcd":"000000000000abcd"}:{}),windowObserved:true,exitCode:failed?null:0,jobEmpty:true,accountCleanup:currentUser?{}:cleanup}}};
      return {runId:"capture",requestedScope:currentUser?"currentUserLocalAppDataPrograms":undefined,evidenceStatus:"receiptBound",
        recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,recordedOutcome:"insufficientEvidence",
        observation:{scope:currentUser?"currentUserLocalAppDataPrograms":undefined,sourceStaged:true,rootAbsentBefore:true,
          process:{token:currentUser?ordinary:{isElevated:true}},standardContext:context,accountCleanup:cleanup,exitCode:0,jobEmpty:true,candidateScanComplete:true,candidates:[candidate],
          capturedPayload:{rootRelativePath:"Vendor",archiveSha256:pin,manifest:{entries:[{}],totalSizeBytes:3}}}};
    }
    if(name==="prepare_installed_exe_operator"){
      assert.deepEqual(JSON.parse(JSON.stringify(args.inputs)),{workspace:captured.workspace,runId:captured.runId,project:captured.project,
        guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence,entryPoint:candidate.relativePath,task:contract.task,arguments:contract.arguments,
        windowWaitSeconds:30,operatorSessionSeconds:120,operator:"Lab Admin"});
      snapshot={phase:"preparing",workflowId:"installed-test"};return null;
    }
    throw new Error("Unexpected "+name);
  });
  const set=(id,value)=>{element(id).value=value;element(id).handlers.input();};
  const click=id=>element(id).handlers.click();
  snapshot={phase:"completed",workflowId:"capture",result:{outcome:"verified",runId:"capture",workspace:captured.workspace,
    exeInstallCapture:{project:captured.project,guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  currentUser=true;await click("viewExeCaptureResults");
  assert.equal(element("exeInstalledOperatorPanel").hidden,false);
  assert.match(element("exeInstalledScopeHint").textContent,/same user and logon/);
  currentUser=false;await click("viewExeCaptureResults");
  assert.equal(element("exeInstalledOperatorPanel").hidden,false);
  assert.equal(element("msiCaptureExportPanel").hidden,false);
  assert.equal(element("exeCaptureEntry").value,candidate.relativePath);
  set("exeInstalledOperator","Lab Admin");set("exeInstalledTask",contract.task);
  set("exeInstalledArgs","not JSON");assert.equal(element("prepareInstalledExeOperator").disabled,true);
  set("exeInstalledArgs",JSON.stringify(contract.arguments));
  assert.equal(element("prepareInstalledExeOperator").disabled,false);
  // The test does not require selecting any export destination.
  assert.equal(element("exportMsiCapture").disabled,true);
  await click("prepareInstalledExeOperator");
  snapshot={phase:"review",workflowId:"installed-test",review:{challengeId:"r",exactConfirmation:"approve hash",
    recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-installed-operator-review/v0alpha1",guestAgentSha256:pin,capture:{installerSha256:pin,arguments:[],timeoutSeconds:300,rootRelativePath:"Vendor",operator:contract}}),
    approvalJson:JSON.stringify({trustDeltas:["installed application review"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/Reinstall the exact measured machine EXE/);
  assert.match(element("reviewExecution").textContent,/control\.exe/);
  assert.match(element("reviewExecution").textContent,/fresh ordinary user/);
  assert.match(element("reviewExecution").textContent,/Requested task \(not independently measured\)/);
  snapshot={phase:"completed",workflowId:"installed-test",result:{outcome:"verified",runId:tested.runId,workspace:tested.workspace,
    exeInstalledOperator:{project:tested.project,guestAgentSha256:pin,receiptSha256:testReceipt,evidenceRootHash:testEvidence}}};await poll();
  assert.equal(element("viewExeCaptureResults").hidden,true);
  assert.equal(element("viewExeInstalledOperatorResults").hidden,false);
  await click("viewExeInstalledOperatorResults");
  assert.match(element("msiCaptureSummary").textContent,/Installer and ordinary installed application window/);
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  assert.equal(element("exeInstalledOperatorPanel").hidden,true);
  failed=true;await click("openExeCapture");
  assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified.*App did not close/);
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  // The original current-user capture can prepare the same action, not an
  // export or new request-supplied scope. Review binds the actual new context.
  currentUser=true;failed=false;
  snapshot={phase:"completed",workflowId:"capture",result:{outcome:"verified",runId:"capture",workspace:captured.workspace,
    exeInstallCapture:{project:captured.project,guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  await click("viewExeCaptureResults");
  assert.equal(element("exeInstalledOperatorPanel").hidden,false);
  set("exeInstalledOperator","Lab Admin");set("exeInstalledTask",contract.task);
  set("exeInstalledArgs",JSON.stringify(contract.arguments));
  assert.equal(element("prepareInstalledExeOperator").disabled,false);
  await click("prepareInstalledExeOperator");
  snapshot={phase:"review",workflowId:"installed-test",review:{challengeId:"r-current",exactConfirmation:"approve hash",
    recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-installed-operator-review/v0alpha1",guestAgentSha256:pin,
      capture:{scope:"currentUserLocalAppDataPrograms",installerSha256:pin,arguments:[],timeoutSeconds:300,rootRelativePath:"Vendor",operator:contract}}),
    approvalJson:JSON.stringify({trustDeltas:["same-account installed application review"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/Reinstall the exact measured current-user EXE/);
  assert.match(element("reviewExecution").textContent,/LocalAppData\\Programs\\Vendor/);
  assert.match(element("reviewExecution").textContent,/same measured ordinary user and logon/);
  snapshot={phase:"completed",workflowId:"installed-test",result:{outcome:"verified",runId:tested.runId,workspace:tested.workspace,
    exeInstalledOperator:{project:tested.project,guestAgentSha256:pin,receiptSha256:testReceipt,evidenceRootHash:testEvidence}}};await poll();
  await click("viewExeInstalledOperatorResults");
  assert.match(element("msiCaptureSummary").textContent,/Installer and ordinary installed application window/);
  assert.match(element("msiCaptureSummary").textContent,/Same measured ordinary account, interactive session and logon: verified/);
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  assert.equal(element("exeInstalledOperatorPanel").hidden,true);
  logonMismatch=true;await click("openExeCapture");
  assert.match(element("msiCaptureSummary").textContent,/incomplete or unverified/);
  assert.match(element("msiCaptureSummary").textContent,/Same measured ordinary account, interactive session and logon: unverified/);
  assert.ok(!calls.some(c=>["export_exe_install_capture","submit_approval","start_approved_workflow"].includes(c.name)));
});

test("installed EXE test may select a newer enrolled agent without changing the original capture pins",async()=>{
  const previousPin="ab".repeat(32),nextPin="ef".repeat(32),receipt="bc".repeat(32),evidence="cd".repeat(32),agent="C:\\agents\\current.exe";
  const candidate={relativePath:"app.exe",sha256:previousPin,sizeBytes:3,architecture:"x64"};
  let snapshot={phase:"idle"}, sent;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state") return snapshot;
    if(name==="choose_input"){assert.equal(args.kind,"assessment-agent");return agent;}
    if(name==="load_exe_install_capture") return {runId:"capture",evidenceStatus:"receiptBound",recordedCleanupVerified:true,
      receiptSha256:receipt,evidenceRootHash:evidence,recordedOutcome:"insufficientEvidence",observation:{sourceStaged:true,rootAbsentBefore:true,
      process:{token:{isElevated:true}},exitCode:0,jobEmpty:true,candidateScanComplete:true,candidates:[candidate],
      capturedPayload:{rootRelativePath:"Vendor",archiveSha256:previousPin,manifest:{entries:[{}]}}}};
    if(name==="prepare_installed_exe_operator"){sent=args.inputs;snapshot={phase:"preparing",workflowId:"replacement"};return null;}
    throw new Error("Unexpected "+name);
  });
  const set=(id,value)=>{element(id).value=value;element(id).handlers.input();};
  const click=id=>element(id).handlers.click();
  const prior={phase:"completed",workflowId:"capture",result:{outcome:"verified",runId:"capture",workspace:"C:\\capture",
    exeInstallCapture:{project:"C:\\capture\\project.json",guestAgentSha256:previousPin,receiptSha256:receipt,evidenceRootHash:evidence}}};
  snapshot=prior;await poll();await click("viewExeCaptureResults");set("exeInstalledOperator","Lab Admin");
  assert.equal(element("prepareInstalledExeOperator").disabled,false);
  await click("chooseExeInstalledNewAgent");
  assert.equal(element("exeInstalledNewAgent").value,agent);
  assert.equal(element("prepareInstalledExeOperator").disabled,true);
  set("exeInstalledNewAgentPin","bad");assert.equal(element("prepareInstalledExeOperator").disabled,true);
  set("exeInstalledNewAgentPin",nextPin);assert.equal(element("prepareInstalledExeOperator").disabled,false);
  await click("clearExeInstalledNewAgent");assert.equal(element("exeInstalledNewAgentPin").value,"");assert.equal(element("prepareInstalledExeOperator").disabled,false);
  await click("chooseExeInstalledNewAgent");set("exeInstalledNewAgentPin",nextPin);await click("prepareInstalledExeOperator");
  assert.equal(sent.guestAgentSha256,previousPin);assert.equal(sent.currentGuestAgent,agent);assert.equal(sent.currentGuestAgentSha256,nextPin);
  assert.equal(sent.receiptSha256,receipt);assert.equal(sent.evidenceRootHash,evidence);
  const operator={sourceRunId:"capture",sourceReceiptSha256:receipt,sourceEvidenceRootHash:evidence,sourceGuestAgentSha256:previousPin,
    selected:candidate,task:"Use the installed app",arguments:[],windowWaitSeconds:30,operatorSessionSeconds:120};
  snapshot={phase:"review",workflowId:"replacement",review:{challengeId:"review",exactConfirmation:"approve",
    recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-installed-operator-review/v0alpha1",guestAgentSha256:nextPin,capture:{installerSha256:previousPin,
      arguments:[],timeoutSeconds:300,rootRelativePath:"Vendor",operator}}),approvalJson:JSON.stringify({trustDeltas:["replacement agent reviewed"]})}};
  await poll();
  const review=element("reviewExecution").textContent;
  assert.ok(review.includes(previousPin)&&review.includes(nextPin));
  assert.match(review,/not a same-agent parity claim/);
  assert.ok(!calls.some(c=>["submit_approval","start_approved_workflow","export_exe_install_capture"].includes(c.name)));
});

test("optional current-user EXE installation changes bind explicit scope and reopen incomplete results",async()=>{
  const pin="a".repeat(64), receipt="b".repeat(64), evidence="c".repeat(64);
  const scope="currentUserLocalAppDataProgramsMixedPe";
  const stateScope={filesystem:{root:"localAppData",relativePath:"Vendor\\Settings"},registrySoftwareSubtree:"Vendor\\Settings"};
  let snapshot={phase:"idle"}, requested=null, missing=false, legacy=false;
  const {element,calls,poll}=await retainedResultsFixture((name,args)=>{
    if(name==="get_state")return snapshot;
    if(name==="choose_input")return {"assessment-exe":"C:\\installer.exe","assessment-agent":"C:\\agent.exe",workspace:"C:\\runs"}[args.kind];
    if(name==="prepare_exe_install_capture"){requested=JSON.parse(JSON.stringify(args.inputs));return null;}
    if(name==="load_exe_install_capture")return {runId:"capture",schemaVersion:"aiw.dev/wsb-exe-install-capture-report/v5",requestedScope:scope,requestedInstallerArchitecture:"x64",evidenceStatus:"receiptBound",recordedCleanupVerified:true,receiptSha256:receipt,evidenceRootHash:evidence,recordedOutcome:"failed",...(legacy?{}:{requestedInstallationStateScope:stateScope}),
      observation:{scope,error:"Capture did not finish",...(missing||legacy?{}:{installationState:{scope:stateScope,before:{filesystem:{rootPresent:false,snapshot:{entries:[],issues:[]}},registry:{keys:[],values:[],absentRoots:[],issues:[]}},after:null}})}};
    throw Error("Unexpected "+name);
  });
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  const click=id=>element(id).handlers.click();
  set("assessmentIntakeMode","exeInstaller","change");
  await click("pickNewMsi");await click("pickNewMsiAgent");await click("pickNewMsiEvidence");set("newMsiPin",pin);set("newMsiOperator","Lab Admin");
  set("exeInstallerScope",scope,"change");set("exeInstallerRoot","Vendor\\Product");set("exeInstallerTimeout","300");set("exeInstallerArguments","[]");
  assert.equal(element("installationStateFields").hidden,false);assert.equal(element("installationStateSelection").hidden,true);
  await click("prepareNewMsi");assert.equal(requested.installationStateScope,undefined);
  element("installationStateEnabled").checked=true;element("installationStateEnabled").handlers.change();
  assert.equal(element("prepareNewMsi").disabled,true);
  set("installationStateFileRoot","localAppData","change");set("installationStateFilePath","Programs\\Vendor");
  assert.equal(element("prepareNewMsi").disabled,true);
  set("installationStateFilePath","Vendor\\Settings");set("installationStateRegistryPath","Vendor\\Settings");
  assert.equal(element("prepareNewMsi").disabled,false);
  await click("prepareNewMsi");assert.deepEqual(requested.installationStateScope,stateScope);
  snapshot={phase:"review",workflowId:"capture",review:{challengeId:"r",exactConfirmation:"approve",recipeJson:JSON.stringify({schemaVersion:"aiw.dev/exe-install-capture-review/v0alpha1",capture:{scope,installerSha256:pin,installerSizeBytes:99,arguments:[],rootRelativePath:"Vendor\\Product",timeoutSeconds:300,installerArchitecture:"x64",installationStateScope:stateScope},maxEntries:2048,maxBytes:268435456}),approvalJson:JSON.stringify({trustDeltas:["exact scope"]})}};await poll();
  assert.match(element("reviewExecution").textContent,/Observe metadata before and after successful installation.*Local AppData\\Vendor\\Settings/);
  assert.match(element("reviewExecution").textContent,/HKCU\\Software\\Vendor\\Settings/);
  snapshot={phase:"failed",workflowId:"capture",result:{outcome:"failed",runId:"capture",workspace:"C:\\runs\\capture",exeInstallCapture:{project:"C:\\runs\\project.json",guestAgentSha256:pin,receiptSha256:receipt,evidenceRootHash:evidence}}};await poll();
  await click("viewExeCaptureResults");
  const words=node=>[node.textContent??"",...(node.children??[]).map(words)].join(" ");
  assert.equal(element("installationStatePanel").hidden,false);assert.match(words(element("installationStateContent")),/Before: absent.*After: not recorded.*incomplete or not measured/);
  assert.equal(element("msiCaptureExportPanel").hidden,true);
  missing=true;await click("openExeCapture");
  assert.match(words(element("installationStateContent")),/Before: not recorded.*After: not recorded/);
  legacy=true;await click("openExeCapture");assert.equal(element("installationStatePanel").hidden,true);
  assert.equal(calls.some(c=>["submit_approval","start_approved_workflow","export_exe_install_capture"].includes(c.name)),false);
});
