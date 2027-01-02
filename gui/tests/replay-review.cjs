const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const vm = require("node:vm");
const display = require("../ui/display.js");
const handoff = require("../ui/replay-handoff.js");
const msix = require("../ui/portable-msix-handoff.js");

test("Results packaging handoff independently verifies the pin, opens the matching mode, and never builds", async () => {
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, {
      value: "", textContent: "", hidden: false, disabled: false, open: false, handlers: {},
      addEventListener(name, handler) { this.handlers[name] = handler; },
      classList: {toggle(name, on) { if (name === "hidden") element(id).hidden = on; }},
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; },
      click() {}, focus() {},
    });
    return elements.get(id);
  };
  const pin = "a".repeat(64), path = "C:\\Retained\\packaging-source";
  let mode = "classicAppContainer", actualPin = pin;
  const calls = [];
  const context = { document: {getElementById: element, createElement: tag => ({tag})},
    window: {AiwOperatorArtifactForm:require("../ui/operator-artifact.js"), AiwDisplay: display, AiwReplayHandoff: handoff, AiwPortableMsix: msix,
      __TAURI__: {core: {invoke: async (name, args) => {
        calls.push({name, args});
        assert.equal(name, "review_replay_packages");
        assert.equal(args.candidate, path);
        assert.equal(args.baseline, null);
        return {packageManifestSha256: actualPin, scenarioId:"basic", mode, inputs:[],
          steps:[{type:"launch",relativePath:"payload.exe",argumentCount:0}],expectedOutputs:[]};
      }}}}};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/replay-review.js"), "utf8"), context);
  const locator = {type:"portable",path,manifestSha256:pin,openMsix:true};
  await context.window.AiwOpenExportedPackage(locator);
  assert.equal(element("msixBridge").hidden, false);
  assert.equal(element("msixBridge").open, true);
  assert.equal(element("msixPackageMode").value, "AppContainer");
  assert.equal(element("msixExecutable").value, "payload.exe");
  assert.equal(element("reviewMsix").disabled, true, "package identity and output still required");
  assert.equal(element("buildMsix").disabled, true);
  actualPin = "b".repeat(64);
  await context.window.AiwOpenExportedPackage(locator);
  assert.equal(element("msixBridge").hidden, true);
  assert.equal(element("buildMsix").disabled, true);
  actualPin = pin; mode = "ordinary";
  await context.window.AiwOpenExportedPackage(locator);
  assert.equal(element("msixPackageMode").value, "FullTrust");
  assert.equal(element("msixBridge").open, true);
  mode = "classicAppContainer";
  await context.window.AiwOpenExportedPackage({...locator,openMsix:false});
  assert.equal(element("msixBridge").open, false, "ordinary replay handoff retains its existing behavior");
  assert.equal(element("msixPackageMode").value, "FullTrust");
  assert.equal(calls.length, 4, "only read-only replay verification, no approval or assembly");
});

test("MSIX handoff keeps paths literal and will not select an argument-only or unreviewed entry", () => {
  const review = {path:"C:\\review\\O'Neil & $(literal)", manifestSha256:"a".repeat(64),
    steps:[{type:"launch",argumentCount:0,relativePath:"bin/a.exe"},
      {type:"launch",argumentCount:0,relativePath:"bin/a.exe"},
      {type:"launch",argumentCount:1,relativePath:"arg.exe"},
      {type:"launch",argumentCount:0,relativePath:"../bad.exe"}]};
  const input = {checkout:"C:\\Developer's folder\\AIW",cli:"C:\\Trusted\\aiw.exe",
    output:"C:\\out\\example.msix",executable:"bin/a.exe",name:"Example.Tool",publisher:"CN=Developer",version:"1.0.0.0"};
  assert.deepEqual(msix.choices(review.steps), ["bin/a.exe"]);
  assert.equal(requestData(msix.command(review, input)).parameters.Package, review.path);
  assert.equal(requestData(msix.command(review, {...input, packageMode:"AppContainer"})).parameters.PackageMode, "AppContainer");
  assert.equal(requestData(msix.command(review, {...input, packageMode:"AppContainerInternetClient"})).parameters.PackageMode, "AppContainerInternetClient");
  for (const overrides of [{packageMode:"Other"},{executable:"arg.exe"}, {checkout:review.path}, {checkout:review.path + "\\nested"},
    {cli:review.path + "\\aiw.exe"}, {output:review.path + "\\output.msix"}, {checkout:"..\\checkout"},
    {cli:"C:\\evil\r\n'@\\aiw.exe"}, {publisher:"CN=Good\n"}, {version:"1.2.3.65536"}]) {
    assert.throws(() => msix.command(review, {...input, ...overrides}));
  }
});

function requestData(command) {
  const json = command.match(/-InputObject @'\n([\s\S]+)\n'@/)[1];
  return JSON.parse(json);
}

const preparationInputs = {
  cli: "C:\\Tools & review\\aiw.exe",
  guestAgent: "C:\\Measured tools\\aiw-guest-agent.exe",
  guestAgentSha256: "B".repeat(64),
  evidenceParent: "D:\\Evidence set\\",
  operator: "--operator=O’Neil\u202e & $(kept literal); ' \"",
};

test("handoff carries exact reviewed arguments as PowerShell data", () => {
  const path = "C:\\Replay \\O'Neil & $(literal)\\";
  const manifestSha256 = "a".repeat(64);
  const command = handoff.buildCommand({path, manifestSha256}, preparationInputs);
  assert.doesNotMatch(command, /\u202e/u);
  assert.match(command, /\\u202e/u);
  assert.deepEqual(requestData(command), {
    cli: preparationInputs.cli,
    arguments: [
      "application", "prepare-assessment-package", "--package=" + path,
      "--expected-manifest-sha256=" + manifestSha256,
      "--guest-agent=" + preparationInputs.guestAgent,
      "--guest-agent-sha256=" + "b".repeat(64),
      "--evidence-parent=" + preparationInputs.evidenceParent,
      "--operator=" + preparationInputs.operator,
    ],
  });
  assert.doesNotMatch(command, /review-approval|approve|run start/);
  assert.throws(() => handoff.buildCommand(null, preparationInputs), /Verify the candidate/);
  assert.throws(() => handoff.buildCommand({path,manifestSha256,architecture:"x86",packagingOnly:true}, preparationInputs), /do not support executable replay/);
  assert.throws(() => handoff.buildCommand({path,manifestSha256,architecture:"x64",packagingOnly:true}, preparationInputs), /do not support executable replay/);
  assert.throws(() => handoff.buildCommand({path, manifestSha256}, {
    ...preparationInputs, guestAgentSha256: "0".repeat(64),
  }), /independently enrolled/);
  assert.throws(() => handoff.buildCommand({path, manifestSha256}, {
    ...preparationInputs, cli: "relative\\aiw.exe",
  }), /absolute Windows path/);
  assert.throws(() => handoff.buildCommand({path, manifestSha256}, {
    ...preparationInputs, operator: "name\n'@",
  }), /one line/);
});

test("PowerShell on Windows forwards handoff arguments to an inert native recorder", {
  skip: process.platform !== "win32",
}, async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "aiw-replay-arguments-"));
  const recorder = path.join(directory, "application");
  const script = path.join(directory, "prepare-text.ps1");
  const candidatePath = "C:\\Replay folders\\O'Neil & $(literal)\\";
  const manifestSha256 = "a".repeat(64);
  try {
    // Node receives "application" as an owned fixture script in this cwd.
    // The fixture only returns its arguments. No AIW binary is invoked.
    fs.writeFileSync(recorder, "process.stdout.write(JSON.stringify(process.argv.slice(2)));");
    const inputs = {
      ...preparationInputs, cli: process.execPath,
    };
    const record = (command) => {
      fs.writeFileSync(script, command);
      const observed = spawnSync("pwsh.exe", [
        "-NoLogo", "-NoProfile", "-NonInteractive", "-File", script,
      ], { cwd: directory, encoding: "utf8", timeout: 15_000 });
      assert.ifError(observed.error);
      return observed;
    };
    const commonArguments = [
      "--package=" + candidatePath,
      "--expected-manifest-sha256=" + manifestSha256,
      "--guest-agent=" + preparationInputs.guestAgent,
      "--guest-agent-sha256=" + "b".repeat(64),
      "--evidence-parent=" + preparationInputs.evidenceParent,
    ];
    const portable = handoff.buildCommand({ path: candidatePath, manifestSha256 }, inputs);
    const msi = handoff.buildCommand({ type: "msi", path: candidatePath, manifestSha256 }, inputs);
    const installArguments = ["prepare-msi-replay-package", ...commonArguments];
    const installReplay = { workspaceRoot: "C:\\Evidence set\\O'Neil & $(literal)\\", runId: "fresh-install-run" };
    const replayArguments = [
      "--replay-root=" + installReplay.workspaceRoot,
      "--replay-run-id=" + installReplay.runId,
    ];

    await t.test("portable assessment", () => {
      const observed = record(portable);
      assert.equal(observed.status, 0, observed.stderr);
      assert.deepEqual(JSON.parse(observed.stdout), [
        "prepare-assessment-package", ...commonArguments, "--operator=" + preparationInputs.operator,
      ]);
    });

    await t.test("unmodified MSI install-only preparation", () => {
      const observed = record(msi);
      assert.equal(observed.status, 0, observed.stderr);
      assert.deepEqual(JSON.parse(observed.stdout), installArguments);
    });

    await t.test("MSI launch preparation with both replay arguments in the JSON array", () => {
      const entries = replayArguments.map((argument) => "    " + JSON.stringify(argument)).join(",\n");
      const edited = msi.replace("\n  ]\n}", ",\n" + entries + "\n  ]\n}");
      const observed = record(edited);
      assert.equal(observed.status, 0, observed.stderr);
      assert.deepEqual(JSON.parse(observed.stdout), [...installArguments, ...replayArguments]);
    });

    await t.test("MSI wrapper rejects trailing replay flags before the recorder runs", () => {
      const observed = record(msi + " --replay-root 'C:\\Fresh install' --replay-run-id fresh-install-run");
      assert.equal(observed.status, 1, observed.stderr);
      assert.match(observed.stderr, /Unexpected handoff arguments/);
      assert.equal(observed.stdout, "");
    });
  } finally {
    fs.rmSync(recorder, { force: true });
    fs.rmSync(script, { force: true });
    fs.rmdirSync(directory);
  }
});

test("portable replay verifies read-only, then submits only a pinned preparation; MSI supports native preparation and optional manual handoff", async () => {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, {
      value: "", textContent: "", innerHTML: "untouched", disabled: false, hidden: false,
      handlers: {},
      replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; },
      classList: { toggle(name, on) { if (name === "hidden") element(id).hidden = on; } },
      addEventListener(name, handler) { this.handlers[name] = handler; },
    });
    return elements.get(id);
  };
  const click = (id) => element(id).handlers.click();
  const review = {
    packageManifestSha256: "a".repeat(64), scenarioId: "inert-fixture",
    mode: "ordinary", inputs: [], steps: [{type: "observeFile", path: "<b>local fixture</b>"},
      {type: "launch", relativePath: "bin/tool.exe", argumentCount: 0},
      {type: "launch", relativePath: "bin/argument-only.exe", argumentCount: 1}],
    expectedOutputs: [],
  };
  const calls = [];
  const candidate = "C:\\fixtures\\candidate", baseline = "C:\\fixtures\\baseline";
  let selected = candidate, finish, finishPreparation, savedPair, signedRefusal = false, wrongMode = false;
  const workerId = "12345678-1234-4321-8765-012345abcdef", testFolder = "C:\\out\\test-folder";
  let testExportCancelled = false, testReportRefused = false, recordedFailure = false, exportedOperatorUse = null, exportedArtifact = null, exportedStateScope = null;
  let pending = new Promise((resolve) => { finish = resolve; });
  const context = {
    document: { getElementById: element, createElement: tag => ({tag}) },
    window: { AiwOperatorArtifactForm:require("../ui/operator-artifact.js"), AiwDisplay: display, AiwReplayHandoff: handoff, AiwPortableMsix: msix, __TAURI__: { core: { invoke: async (name, args) => {
      calls.push({name, args});
      if (name === "choose_input") return selected;
      if (["prepare_portable_replay", "prepare_msi_replay"].includes(name)) {
        return new Promise((resolve) => { finishPreparation = resolve; });
      }
      if (name === "review_portable_msix") return {status:"review",planSha256:"c".repeat(64),makeAppxVersion:"10.0.28000.3231",
        plan:{...args.request,payload:[{}],fullTrust:wrongMode || args.request.packageMode === "FullTrust"}};
      if (name === "build_portable_msix") return {status:"pre-sign candidate",planSha256:args.approval,signed:false,sha256:"d".repeat(64),contentSha256:"e".repeat(64),path:args.request.output};
      if (name === "save_portable_msix_receipts") {savedPair = JSON.parse(JSON.stringify(args.receipts)); return "C:\\trusted\\receipt.json";}
      if (name === "load_portable_msix_receipts") {
        if (args.path.endsWith("bad.json")) throw new Error("receipt pair mismatch");
        return savedPair;
      }
      if (name === "verify_signed_portable_msix") {
        if (signedRefusal) throw new Error("signature not valid");
        return {status:"verified signed candidate",verified:true,planSha256:"c".repeat(64),
          unsignedSha256:"d".repeat(64),contentSha256:"e".repeat(64),signedSha256:"f".repeat(64),
          packageName:"Example.Tool",version:"2.0.0.0",publisher:"CN=AIW Test"};
      }
      if (name === "export_signed_msix_test") {
        if (testExportCancelled) return null;
        exportedOperatorUse = args.operatorUse ?? null;
        exportedStateScope = args.packageStateScope ?? null;
        exportedArtifact = args.artifact ? { input: args.artifact.input ? {leaf:"source.txt",sizeBytes:18,sha256:"a".repeat(64)} : undefined, output:{leaf:args.artifact.outputLeaf,sizeBytes:29,sha256:"b".repeat(64)} } : null;
        return {workerId,folder:testFolder,requestSha256:"1".repeat(64),signedSha256:"f".repeat(64),fullTrust:false,packageName:"Example.Tool",operatorUse:exportedOperatorUse,operatorArtifact:exportedArtifact,packageStateScope:exportedStateScope,operatorArtifactDataSubpath:exportedArtifact ? "LocalState\\AIW\\Scenario" : undefined};
      }
      if (name === "open_signed_msix_test_report") {
        if (testReportRefused) throw new Error("report does not belong");
        return {requestSha256:"1".repeat(64),request:{planSha256:"c".repeat(64),signedSha256:"f".repeat(64),packageName:"Example.Tool",fullTrust:false,operatorUse:exportedOperatorUse,operatorArtifact:exportedArtifact,packageStateScope:exportedStateScope},
          packageStateChanges:exportedStateScope ? (recordedFailure ? {before:"complete",after:null,comparable:false,added:[],removed:[],changed:[]} :
            {before:"complete",after:"complete",comparable:true,added:[{relativePath:"result.txt",sizeBytes:29,sha256:"b".repeat(64)}],removed:[],changed:[]}) : null,
          result:{requestSha256:"1".repeat(64),planSha256:"c".repeat(64),signedSha256:"f".repeat(64),status:recordedFailure ? "failed" : "passed",verifiedArtifact:recordedFailure ? null : exportedArtifact,observedWorkerUuid:workerId,stage:"activation",error:recordedFailure ? "<literal failure>" : null,
            activation:{observedRootTokenMode:"appContainer",status:"runtimeObserved",exitCode:0,deadlineExceeded:false,
              operatorWindowObserved:!!exportedOperatorUse,processExitObserved:true,closeRequested:false,forcedTermination:false},cleanup:{registrationAbsent:true}}};
      }
      assert.ok(["review_replay_packages", "review_msi_replay_package"].includes(name));
      return pending;
    } } } },
  };
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/replay-review.js"), "utf8"), context);
  assert.equal(element("reviewReplay").disabled, true);
  assert.equal(element("generateReplayCommand").disabled, true);
  await click("chooseReplayCandidate");
  assert.equal(element("reviewReplay").disabled, false);
  const verifying = click("reviewReplay");
  assert.equal(element("chooseReplayCandidate").disabled, true);
  assert.equal(element("reviewReplay").disabled, true);
  await click("reviewReplay");
  assert.equal(calls.filter(({name}) => name === "review_replay_packages").length, 1);
  assert.equal(calls.at(-1).args.candidate, candidate);
  assert.equal(calls.at(-1).args.baseline, null);
  finish(review);
  await verifying;

  assert.equal(element("replayReviewPin").value, review.packageManifestSha256);
  assert.equal(element("replayReviewResult").hidden, false);
  assert.equal(element("replayReviewChanges").hidden, true);
  assert.match(element("replayReviewDetails").textContent, /<b>local fixture<\/b>/);
  assert.equal(element("replayReviewDetails").innerHTML, "untouched");
  assert.equal(element("msixBridge").hidden, false);
  assert.deepEqual(element("msixExecutable").children.map(o => o.value), ["bin/tool.exe"]);
  for (const [id, path, kind] of [["chooseMsixCli", "C:\\AIW\\aiw.exe", "msix-cli"],
    ["chooseMsixCheckout", "C:\\trusted\\AIW", "workspace"], ["chooseMsixOutput", "C:\\out\\test.msix", "msix-output"]]) {
    selected = path; await click(id);
    assert.deepEqual([calls.at(-1).name, calls.at(-1).args.kind], ["choose_input", kind]);
  }
  element("msixPublisher").value = "CN=AIW Test";
  element("msixName").value = "Example.Tool";
  element("msixPublisher").handlers.input();
  element("msixName").handlers.input();
  const beforeMsix = calls.length;
  await click("generateMsixHandoff");
  const request = requestData(element("msixCommand").value);
  assert.equal(request.parameters.Package, candidate);
  assert.equal(request.parameters.PackageSha256, review.packageManifestSha256);
  assert.equal(request.parameters.Executable, "bin/tool.exe");
  assert.equal(request.parameters.Output, "C:\\out\\test.msix");
  assert.equal(calls.length, beforeMsix, "generating the handoff cannot run code");
  await click("reviewMsix");
  assert.equal(calls.at(-1).name, "review_portable_msix");
  const nativeRequest = JSON.parse(JSON.stringify(calls.at(-1).args.request));
  assert.equal(nativeRequest.manifestSha256, review.packageManifestSha256);
  assert.equal(request.parameters.PackageMode, "FullTrust");
  assert.equal(nativeRequest.packageMode, "FullTrust");
  assert.equal(nativeRequest.executable, "bin/tool.exe");
  assert.equal(nativeRequest.checkout, undefined);
  assert.equal(nativeRequest.cli, undefined);
  assert.equal(element("msixPlanField").hidden, false);
  assert.match(element("msixPlanSummary").textContent, /MakeAppx 10\.0\.28000\.3231/);
  assert.equal(element("buildMsix").disabled, false);
  await click("cancelMsix");
  assert.equal(element("msixPlanField").hidden, true);
  await click("buildMsix");
  assert.equal(calls.filter(c => c.name === "build_portable_msix").length, 0);
  await click("reviewMsix");
  element("msixPackageMode").value = "AppContainer"; element("msixPackageMode").handlers.change();
  assert.equal(element("buildMsix").disabled, true);
  await click("reviewMsix");
  assert.match(element("msixPlanSummary").textContent, /AppContainer requested; no capabilities/);
  wrongMode = true;
  await click("reviewMsix");
  assert.match(element("msixStatus").textContent, /mode does not match/);
  assert.equal(element("buildMsix").disabled, true);
  wrongMode = false;
  element("msixVersion").value = "2.0.0.0"; element("msixVersion").handlers.input();
  await click("buildMsix");
  assert.equal(calls.filter(c => c.name === "build_portable_msix").length, 0);
  await click("reviewMsix");
  await click("buildMsix");
  assert.equal(calls.at(-1).name, "build_portable_msix");
  assert.equal(calls.at(-1).args.approval, "c".repeat(64));
  assert.equal(calls.at(-1).args.request.version, "2.0.0.0");
  assert.equal(element("msixReceipt").hidden, false);
  assert.match(element("msixStatus").textContent, /Unsigned AppContainer candidate created/);
  assert.equal(element("signedMsixInputs").hidden, false);
  assert.equal(element("originalUnsignedMsix").value, "C:\\out\\test.msix");
  assert.equal(element("verifySignedMsix").disabled, true);
  assert.equal(calls.some(c => c.name === "save_portable_msix_receipts"), false);
  await click("saveBuiltMsixReceipts");
  assert.equal(savedPair.review.makeAppxVersion, "10.0.28000.3231");
  assert.equal(savedPair.review.plan.version, "2.0.0.0");
  assert.equal(savedPair.buildReceipt.planSha256, savedPair.review.planSha256);
  selected = "C:\\out\\signed.msix"; await click("chooseSignedMsixCopy");
  await click("verifySignedMsix");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1).args.request)), {
    receipts:savedPair,unsigned:"C:\\out\\test.msix",signedCopy:"C:\\out\\signed.msix",
  });
  assert.equal(element("signedMsixProof").hidden, false);
  assert.equal(element("prepareMsixTestPackage").disabled, true);
  element("msixTestWorkerId").value = workerId.toUpperCase();
  element("msixTestWorkerId").handlers.input();
  assert.equal(element("prepareMsixTestPackage").disabled, false);
  testExportCancelled = true;
  await click("prepareMsixTestPackage");
  assert.equal(element("msixTestPackageHandoff").hidden, true);
  testExportCancelled = false;
  await click("prepareMsixTestPackage");
  assert.equal(calls.at(-1).name, "export_signed_msix_test");
  assert.equal(calls.at(-1).args.workerId, workerId);
  assert.equal(calls.at(-1).args.expectedSignedSha256, "f".repeat(64));
  assert.equal(calls.at(-1).args.operatorUse, null);
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1).args.request.receipts)), savedPair);
  assert.equal(element("msixTestPackageHandoff").hidden, false);
  assert.match(element("msixTestPackageSummary").textContent, /AppContainer.*Test PC: 12345678/);
  assert.match(element("signedMsixProofSummary").textContent, /Requested: AppContainer/);
  assert.equal(element("msixTestFolder").value, testFolder);
  assert.match(element("msixTestPackageCommand").value, /candidate-lifecycle.*request\.json/);
  assert.match(element("msixTestPackageStatus").textContent, /No installation or execution/);
  selected = "C:\\out\\worker-result.json"; await click("chooseMsixTestResult");
  assert.equal(calls.at(-1).args.kind, "msix-test-result");
  await click("openMsixTestResult");
  assert.equal(calls.at(-1).name, "open_signed_msix_test_report");
  assert.equal(calls.at(-1).args.folder, testFolder);
  assert.equal(calls.at(-1).args.result, selected);
  assert.match(element("msixTestResultSummary").textContent, /Recorded test: Passed/);
  assert.match(element("msixTestResultMode").textContent, /Root token: AppContainer/);
  assert.match(element("msixTestResultCleanup").textContent, /Removed.*Broader isolation was not tested/);
  recordedFailure = true;
  await click("openMsixTestResult");
  assert.match(element("msixTestResultSummary").textContent, /Recorded test: Failed/);
  assert.match(element("msixTestResultNote").textContent, /Stage: activation.*<literal failure>/);
  assert.equal(element("msixTestResultNote").innerHTML, "untouched");
  recordedFailure = false;
  testReportRefused = true;
  await click("openMsixTestResult");
  assert.equal(element("msixTestResultView").hidden, true);
  assert.match(element("msixTestResultStatus").textContent, /does not belong/);
  testReportRefused = false;
  // A signed candidate can be used by an operator, not merely launched.
  element("msixTestMode").value = "operator";
  element("msixTestMode").handlers.change();
  assert.equal(element("msixTestPackageHandoff").hidden, true);
  assert.equal(element("prepareMsixTestPackage").disabled, true);
  element("msixTestOperatorSeconds").value = "601";
  element("msixTestOperatorTask").value = "Open <example> and close normally";
  element("msixTestOperatorTask").handlers.input();
  assert.equal(element("prepareMsixTestPackage").disabled, true);
  element("msixTestOperatorSeconds").value = "240";
  element("msixTestOperatorSeconds").handlers.input();
  assert.equal(element("prepareMsixTestPackage").disabled, false);
  await click("prepareMsixTestPackage");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1).args.operatorUse)), {
    timeoutSeconds:240,task:"Open <example> and close normally",
  });
  assert.match(element("msixTestPackageTask").textContent, /240 seconds.*not independently measured.*<example>/);
  assert.equal(element("msixTestPackageTask").innerHTML, "untouched");
  selected = "C:\\out\\operator-result.json"; await click("chooseMsixTestResult");
  await click("openMsixTestResult");
  assert.match(element("msixTestResultTask").textContent, /not independently measured.*<example>.*240s.*Visible owned window observed.*Natural exit observed/);
  assert.equal(element("msixTestResultTask").innerHTML, "untouched");
  element("msixTestArtifactEnabled").checked = true;
  element("msixTestArtifactEnabled").handlers.input();
  assert.equal(element("msixTestArtifactPanel").hidden, false);
  assert.equal(element("prepareMsixTestPackage").disabled, true);
  selected = "C:\\private\\source.txt"; await click("chooseMsixTestArtifactInput");
  selected = "C:\\private\\expected.txt"; await click("chooseMsixTestArtifactReference");
  assert.equal(element("msixTestArtifactLeaf").value, "expected.txt");
  assert.equal(element("prepareMsixTestPackage").disabled, false);
  element("msixTestArtifactLeaf").value = "result.txt"; element("msixTestArtifactLeaf").handlers.input();
  await click("prepareMsixTestPackage");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1).args.artifact)),
    {input:"C:\\private\\source.txt",expectedReference:"C:\\private\\expected.txt",outputLeaf:"result.txt"});
  assert.match(element("msixTestPackageTask").textContent, /LocalState.*AIW.*Scenario.*Open source.txt.*Save result.txt.*29 bytes.*operator-output.bin/);
  assert.doesNotMatch(element("msixTestPackageTask").textContent, /private.*expected.txt/);
  selected = "C:\\out\\measured-result.json"; await click("chooseMsixTestResult");
  await click("openMsixTestResult");
  assert.match(element("msixTestResultTask").textContent, /Saved file matched: result.txt.*29 bytes/);
  assert.equal(element("msixPackageStatePanel").hidden,false);
  assert.equal(element("msixPackageStateEnabled").checked,false);
  element("msixPackageStateEnabled").checked=true;element("msixPackageStateEnabled").handlers.change();
  assert.equal(element("prepareMsixTestPackage").disabled,true);
  element("msixPackageStatePath").value="../outside";element("msixPackageStatePath").handlers.input();
  assert.equal(element("prepareMsixTestPackage").disabled,true);
  element("msixPackageStatePath").value="AIW/Scenario";element("msixPackageStatePath").handlers.input();
  assert.equal(element("prepareMsixTestPackage").disabled,false);
  await click("prepareMsixTestPackage");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1).args.packageStateScope)),{relativePath:"AIW/Scenario"});
  assert.match(element("msixTestPackageTask").textContent,/Observe one LocalState folder: AIW\/Scenario/);
  selected = "C:\\out\\state-result.json";await click("chooseMsixTestResult");await click("openMsixTestResult");
  assert.match(element("msixTestResultState").textContent,/Added: 1; Removed: 0; Changed: 0; added result.txt/);
  assert.equal(element("msixTestResultState").innerHTML,"untouched");
  recordedFailure = true; await click("openMsixTestResult");
  assert.match(element("msixTestResultTask").textContent, /No verified saved file was accepted/);
  assert.doesNotMatch(element("msixTestResultTask").textContent, /Saved file matched/);
  assert.match(element("msixTestResultState").textContent,/Changes unknown; no unchanged-state claim/);
  recordedFailure = false;
  element("msixTestMode").value = "basic";
  element("msixTestMode").handlers.change();
  assert.equal(element("msixTestPackageHandoff").hidden, true);
  selected = null; await click("loadMsixReceipts");
  assert.equal(element("signedMsixProof").hidden, false, "Cancelling the receipt picker keeps the selected proof");
  element("msixVersion").value = "3.0.0.0"; element("msixVersion").handlers.input();
  assert.equal(element("originalUnsignedMsix").value, savedPair.buildReceipt.path, "Editing a future build does not discard retained receipts");
  assert.equal(element("signedMsixPairDetails").textContent.includes("2.0.0.0"), true);
  selected = "D:\\retained\\original.msix"; await click("chooseOriginalUnsignedMsix");
  assert.equal(element("signedMsixProof").hidden, true);
  assert.equal(element("prepareMsixTestPackage").disabled, true);
  assert.equal(element("msixTestPackageHandoff").hidden, true);
  await click("verifySignedMsix");
  assert.equal(calls.at(-1).args.request.unsigned, selected);
  signedRefusal = true;
  await click("verifySignedMsix");
  assert.equal(element("signedMsixProof").hidden, true);
  assert.match(element("signedMsixStatus").textContent, /signature not valid/);
  signedRefusal = false;
  selected = "C:\\trusted\\receipt.json"; await click("loadMsixReceipts");
  assert.equal(element("originalUnsignedMsix").value, savedPair.buildReceipt.path);
  assert.equal(element("signedMsixCopy").value, "");
  assert.equal(element("verifySignedMsix").disabled, true);
  selected = "C:\\trusted\\bad.json"; await click("loadMsixReceipts");
  assert.equal(element("signedMsixInputs").hidden, true);
  assert.equal(element("signedMsixProof").hidden, true);
  assert.equal(element("verifySignedMsix").disabled, true);
  await click("buildMsix");
  assert.equal(calls.filter(c => c.name === "build_portable_msix").length, 1);
  element("msixPackageMode").value = "AppContainer"; element("msixPackageMode").handlers.change();
  assert.equal(element("buildMsix").disabled, true);
  await click("reviewMsix");
  assert.match(element("msixPlanSummary").textContent, /AppContainer requested; no capabilities/);
  wrongMode = true;
  await click("reviewMsix");
  assert.match(element("msixStatus").textContent, /mode does not match/);
  assert.equal(element("buildMsix").disabled, true);
  wrongMode = false;
  element("msixVersion").value = "2.0.0.0"; element("msixVersion").handlers.input();
  assert.equal(element("msixCommand").value, "");
  assert.equal(element("generateReplayCommand").hidden, true);
  assert.equal(element("preparePortableReplay").disabled, true);
  for (const [id, input] of Object.entries({
    replayHandoffCli: "cli",
    replayHandoffAgentSha256: "guestAgentSha256",
    replayHandoffOperator: "operator",
  })) element(id).value = preparationInputs[input];

  selected = preparationInputs.guestAgent;
  await click("chooseReplayAgent");
  assert.equal(calls.at(-1).args.kind, "assessment-agent");
  selected = preparationInputs.evidenceParent;
  await click("chooseReplayEvidence");
  assert.equal(calls.at(-1).args.kind, "workspace");
  assert.equal(element("replayReviewPin").value, review.packageManifestSha256);

  const hashInput = element("replayHandoffAgentSha256");
  hashInput.value = "0".repeat(64);
  hashInput.handlers.input();
  await click("preparePortableReplay");
  assert.equal(calls.some(({ name }) => name === "prepare_portable_replay"), false);

  hashInput.value = preparationInputs.guestAgentSha256;
  hashInput.handlers.input();
  assert.equal(element("preparePortableReplay").disabled, false);
  selected = null;
  await click("chooseReplayCandidate");
  assert.equal(element("replayReviewPin").value, review.packageManifestSha256);
  const preparing = click("preparePortableReplay");
  await click("preparePortableReplay");
  assert.equal(element("preparePortableReplay").disabled, true);
  assert.equal(calls.filter(({name}) => name === "prepare_portable_replay").length, 1);
  assert.equal(calls.at(-1).name, "prepare_portable_replay");
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1).args)), {
    package: candidate,
    expectedManifestSha256: review.packageManifestSha256,
    guestAgent: preparationInputs.guestAgent,
    guestAgentSha256: preparationInputs.guestAgentSha256.toLowerCase(),
    evidenceParent: preparationInputs.evidenceParent,
    operator: preparationInputs.operator,
  });
  finishPreparation();
  await preparing;
  assert.equal(element("replayReviewPin").value, "");
  assert.equal(element("preparePortableReplay").disabled, true);
  const command = element("replayHandoffCommand");

  selected = baseline;
  await click("chooseReplayBaseline");
  assert.equal(element("replayReviewPin").value, "");
  assert.equal(element("replayReviewResult").hidden, true);
  assert.equal(command.value, "");
  assert.equal(element("generateReplayCommand").disabled, true);
  pending = Promise.resolve({ candidateReview: review, changes: { inputs: true, steps: false } });
  await click("reviewReplay");
  assert.equal(calls.at(-1).args.baseline, baseline);
  assert.equal(element("replayReviewPin").value, review.packageManifestSha256);
  assert.equal(element("replayReviewChanges").textContent, "Changed: inputs");
  assert.equal(element("replayReviewChanges").hidden, false);

  assert.equal(element("preparePortableReplay").disabled, false);
  pending = { then(_, reject) { reject(new Error("replay file content differs")); } };
  await click("reviewReplay");
  assert.equal(element("replayReviewPin").value, "");
  assert.equal(element("replayReviewResult").hidden, true);
  assert.equal(element("replayReviewStatus").textContent, "replay file content differs");
  assert.equal(element("msixBridge").hidden, true);
  assert.equal(element("msixCommand").value, "");
  assert.equal(element("msixExecutable").children.length, 0);
  assert.equal(command.value, "");
  assert.equal(element("generateReplayCommand").disabled, true);

  await click("clearReplayBaseline");
  assert.equal(element("replayBaseline").value, "");
  assert.equal(element("clearReplayBaseline").disabled, true);
  assert.equal(calls.every(({name}) => ["choose_input", "review_replay_packages", "prepare_portable_replay", "review_portable_msix", "build_portable_msix", "save_portable_msix_receipts", "load_portable_msix_receipts", "verify_signed_portable_msix", "export_signed_msix_test", "open_signed_msix_test_report"].includes(name)), true);

  const type = element("replayType");
  const hash = element("replayExpectedHash");
  type.value = "msi";
  type.handlers.change();
  assert.equal(element("preparePortableReplay").disabled, true);
  assert.equal(element("reviewReplay").disabled, true);
  assert.equal(element("chooseReplayBaseline").disabled, true);
  hash.value = "b".repeat(64);
  hash.handlers.input();
  pending = { then(_, reject) { reject(new Error("MSI replay package inventory or manifest hash differs")); } };
  await click("reviewReplay");
  assert.equal(calls.at(-1).name, "review_msi_replay_package");
  assert.equal(calls.at(-1).args.expectedManifestSha256, "b".repeat(64));
  assert.equal(element("generateReplayCommand").disabled, true);
  assert.match(element("replayReviewStatus").textContent, /manifest hash differs/);

  hash.value = "A".repeat(64);
  hash.handlers.input();
  pending = Promise.resolve({
    manifestSha256: "a".repeat(64),
    manifest: {
      installerSizeBytes: 4096, installScenario: "discover",
      originalSelection: {
        installerSha256: "c".repeat(64),
        candidate: { relativePath: "Example\\Tool.exe", sha256: "d".repeat(64) },
      },
    },
  });
  await click("reviewReplay");
  assert.equal(calls.at(-1).args.expectedManifestSha256, "a".repeat(64));
  assert.equal(calls.at(-1).args.baseline, undefined);
  assert.match(element("replayMsiInstaller").textContent, /app\.msi.*4096.*c{64}/);
  assert.equal(element("msixBridge").hidden, true);
  assert.match(element("replayMsiEntryPoint").textContent, /Example\\Tool\.exe.*d{64}/);
  const callsBeforeMsiHandoff = calls.length;
  await click("generateReplayCommand");
  assert.equal(calls.length, callsBeforeMsiHandoff);
  const args = requestData(command.value).arguments;
  assert.deepEqual(args.slice(0, 4), [
    "application", "prepare-msi-replay-package", "--package=" + candidate,
    "--expected-manifest-sha256=" + "a".repeat(64),
  ]);
  assert.equal(args.some((arg) => arg.startsWith("--operator=")), false);
  assert.equal(element("preparePortableReplay").disabled, false);
  const prepareMsi = click("preparePortableReplay");
  assert.equal(calls.at(-1).name, "prepare_msi_replay");
  assert.equal(calls.at(-1).args.expectedManifestSha256, "a".repeat(64));
  assert.equal(calls.at(-1).args.package, candidate);
  assert.ok(calls.at(-1).args.operator);
  assert.equal(calls.at(-1).args.cli, undefined);
  finishPreparation();
  await prepareMsi;
  assert.equal(element("preparePortableReplay").disabled, true);
  assert.equal(calls.some(({name}) => name === "start_approved_workflow" || name === "submit_approval"), false);

  hash.value = "b".repeat(64);
  hash.handlers.input();
  assert.equal(command.value, "");
  assert.equal(element("generateReplayCommand").disabled, true);
  pending = { then(_, reject) { reject(new Error("MSI replay package payload or project differs")); } };
  await click("reviewReplay");
  assert.equal(element("replayReviewResult").hidden, true);
  assert.equal(element("replayMsiInstaller").hidden, true);
  assert.equal(command.value, "");
  assert.equal(element("generateReplayCommand").disabled, true);
  assert.equal(element("replayReviewStatus").textContent, "MSI replay package payload or project differs");
});

test("legacy new-authoring is absent while generic workflow and historical report selection remain", () => {
  const html = fs.readFileSync(require.resolve("../ui/index.html"), "utf8");
  assert.doesNotMatch(html, /id="legacy-workflows-title"|id="packageProduct"|name="workflowKind"/);
  assert.match(html, /id="preparePortableReplay"/);
  assert.match(html, /Historical report readers/);
  assert.match(html, /id="reviewCard"/);
});

test("the desktop registers pinned replay preparation for the administrator window", () => {
  const build = fs.readFileSync(require.resolve("../build.rs"), "utf8");
  const command = fs.readFileSync(require.resolve("../src/main.rs"), "utf8");
  const capability = require("../capabilities/administrator.json");
  assert.match(build, /"prepare_portable_replay"/);
  assert.match(command, /generate_handler!\[[\s\S]*?\bprepare_portable_replay,/);
  assert.deepEqual(capability.windows, ["main"]);
  assert.ok(capability.permissions.includes("allow-prepare-portable-replay"));
  assert.ok(capability.permissions.includes("allow-prepare-msi-replay"));
  for (const action of ["review_portable_msix", "build_portable_msix", "save_portable_msix_receipts", "load_portable_msix_receipts", "verify_signed_portable_msix", "export_signed_msix_test", "open_signed_msix_test_report"]) {
    assert.ok(build.includes(action));
    assert.ok(command.includes(action));
    assert.ok(capability.permissions.includes("allow-" + action.replaceAll("_", "-")));
  }
});

test("x86 packaging-only source builds unsigned, then uses separate signed-copy and receipt-bound lifecycle without replay", async()=>{
  const elements=new Map();
  const element=id=>{
    if(!elements.has(id)) elements.set(id,{value:"",textContent:"",hidden:false,disabled:false,open:false,handlers:{},
      addEventListener(name,handler){this.handlers[name]=handler;},
      classList:{toggle(name,on){if(name==="hidden")element(id).hidden=on;}},
      replaceChildren(...children){this.children=children;this.value=children[0]?.value||"";},click(){},focus(){}});
    return elements.get(id);
  };
  const click=id=>element(id).handlers.click();
  const pin="a".repeat(64), source="C:\\packages\\legacy", output="C:\\out\\legacy.msix";
  let architecture="x86",packagingOnly=true,returnedArchitecture="x64",savedPair=null,selection=output;
  const worker="12345678-1234-4321-8765-012345abcdef",folder="C:\\out\\x86-test",signed="C:\\trusted\\signed.msix",reportPath="C:\\out\\returned.json";
  let retainedMode=null, handoffArch="x86", runtimeStatus="passed", rootPair={processMachine:332,nativeMachine:34404}, windowPair=rootPair;
  const calls=[];
  const context={document:{getElementById:element,createElement:tag=>({tag})},
    window:{AiwOperatorArtifactForm:require("../ui/operator-artifact.js"),AiwDisplay:display,AiwReplayHandoff:handoff,AiwPortableMsix:msix,
      __TAURI__:{core:{invoke:async(name,args)=>{
        calls.push({name,args});
        if(name==="review_replay_packages")return {packageManifestSha256:pin,scenarioId:"packaging",mode:"ordinary",architecture,packagingOnly,
          steps:[{type:"stagePortable"},{type:"launch",relativePath:"legacy.exe",argumentCount:0}],inputs:[],expectedOutputs:[]};
        if(name==="choose_input")return selection;
        if(name==="review_portable_msix"){
          assert.equal(args.request.architecture,undefined,"Architecture must come from measured source, not the user");
          return {status:"review",planSha256:"b".repeat(64),makeAppxVersion:"10.0.28000.3231",
            plan:{...args.request,architecture:returnedArchitecture,payload:[{}],fullTrust:true}};
        }
        if(name==="build_portable_msix")return {status:"pre-sign candidate",planSha256:args.approval,signed:false,path:output,sha256:"c".repeat(64),contentSha256:"d".repeat(64)};
        if(name==="save_portable_msix_receipts"){savedPair=JSON.parse(JSON.stringify(args.receipts));return "C:\\trusted\\x86.json";}
        if(name==="load_portable_msix_receipts")return savedPair;
        if(name==="verify_signed_portable_msix"){
          assert.equal(args.request.receipts.review.plan.architecture,"x86");
          assert.equal(args.request.signedCopy,signed);
          return {status:"verified signed candidate",verified:true,planSha256:"b".repeat(64),unsignedSha256:"c".repeat(64),contentSha256:"d".repeat(64),signedSha256:"e".repeat(64),packageName:"Example.Legacy",publisher:"CN=Lab Admin",version:"1.0.0.0"};
        }
        if(name==="export_signed_msix_test"){
          assert.equal(args.request.receipts.review.plan.architecture,"x86");
          assert.equal(args.workerId,worker);
          assert.equal(args.expectedSignedSha256,"e".repeat(64));
          retainedMode=args.operatorUse;
          return {folder,requestSha256:"f".repeat(64),signedSha256:"e".repeat(64),workerId:worker,packageName:"Example.Legacy",fullTrust:true,architecture:handoffArch,operatorUse:retainedMode};
        }
        if(name==="open_signed_msix_test_report"){
          assert.equal(args.folder,folder);assert.equal(args.result,reportPath);
          return {requestSha256:"f".repeat(64),request:{planSha256:"b".repeat(64),signedSha256:"e".repeat(64),packageName:"Example.Legacy",
              fullTrust:true,architecture:"x86",operatorUse:retainedMode},
            result:{requestSha256:"f".repeat(64),planSha256:"b".repeat(64),signedSha256:"e".repeat(64),status:runtimeStatus,
              observedWorkerUuid:worker,activation:{status:"runtimeObserved",observedRootTokenMode:"nonAppContainer",
                observation:{wow64Architecture:rootPair},windowWow64Architecture:retainedMode?windowPair:undefined,operatorWindowObserved:!!retainedMode},
              cleanup:{registrationAbsent:true},error:runtimeStatus==="failed"?"Root architecture unobserved":null}};
        }
        throw new Error("Unexpected executable replay route "+name);
      }}}}};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/replay-review.js"),"utf8"),context);
  await context.window.AiwOpenExportedPackage({type:"portable",path:source,manifestSha256:pin,openMsix:true});
  assert.match(element("replayReviewMode").textContent,/Measured x86.*packaging only/);
  assert.equal(element("msixBridge").open,true);
  assert.equal(element("prepareReplayPanel").hidden,true);
  for(const [id,v] of [["replayHandoffGuestAgent","C:\\agent.exe"],["replayHandoffAgentSha256",pin],["replayHandoffEvidence","C:\\evidence"],["replayHandoffOperator","Lab Admin"]]){
    element(id).value=v;element(id).handlers.input();
  }
  assert.equal(element("preparePortableReplay").disabled,true);
  await click("preparePortableReplay");await click("generateReplayCommand");
  element("msixName").value="Example.Legacy";element("msixName").handlers.input();
  element("msixPublisher").value="CN=Lab Admin";element("msixPublisher").handlers.input();
  await click("chooseMsixOutput");
  await click("reviewMsix");
  assert.match(element("msixStatus").textContent,/architecture does not match/);
  assert.equal(element("buildMsix").disabled,true);
  returnedArchitecture="x86";await click("reviewMsix");
  assert.match(element("msixPlanSummary").textContent,/x86 packaging only/);
  assert.equal(element("buildMsix").disabled,false);
  await click("buildMsix");
  assert.match(element("msixStatus").textContent,/x86 unsigned candidate/);
  assert.equal(element("saveBuiltMsixReceipts").disabled,false);
  assert.equal(element("signedMsixVerificationFields").hidden,false);
  assert.equal(element("verifySignedMsix").disabled,true);
  assert.equal(element("prepareMsixTestPackage").disabled,true);
  await click("saveBuiltMsixReceipts");
  assert.equal(savedPair.review.plan.architecture,"x86");
  selection="C:\\trusted\\x86.json";await click("loadMsixReceipts");
  assert.match(element("signedMsixStatus").textContent,/x86 receipts ready/);
  assert.equal(element("saveRetainedMsixReceipts").disabled,false);
  selection=signed;await click("chooseSignedMsixCopy");
  assert.equal(element("verifySignedMsix").disabled,false);
  await click("verifySignedMsix");
  assert.match(element("signedMsixProofSummary").textContent,/Reviewed architecture: x86/);
  assert.match(element("signedMsixStatus").textContent,/Installation and isolation are not tested/);
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  set("msixTestWorkerId",worker);
  set("msixTestMode","operator","change");set("msixTestOperatorSeconds","120");
  set("msixTestOperatorTask","Use the legacy app and close it.");
  assert.equal(element("prepareMsixTestPackage").disabled,false);
  handoffArch="x64";await click("prepareMsixTestPackage");
  assert.equal(element("msixTestPackageHandoff").hidden,true);
  assert.match(element("msixTestPackageStatus").textContent,/No matching test package receipt/);
  handoffArch="x86";await click("prepareMsixTestPackage");
  assert.match(element("msixTestPackageSummary").textContent,/Requested architecture: x86/);
  assert.match(element("msixTestPackageStatus").textContent,/No installation or execution/);
  selection=reportPath;await click("chooseMsixTestResult");await click("openMsixTestResult");
  assert.match(element("msixTestResultSummary").textContent,/Recorded test: Passed/);
  assert.match(element("msixTestResultMode").textContent,/Requested architecture: x86.*Observed root architecture: x86 on AMD64 \(WOW64\).*At visible window: x86 on AMD64/);
  // A nominal pass without the actual window architecture is refused.
  windowPair=undefined;await click("openMsixTestResult");
  assert.equal(element("msixTestResultView").hidden,true);
  assert.match(element("msixTestResultStatus").textContent,/lacks matching measured WOW64/);
  runtimeStatus="failed";rootPair=undefined;await click("openMsixTestResult");
  assert.match(element("msixTestResultSummary").textContent,/Recorded test: Failed/);
  assert.match(element("msixTestResultMode").textContent,/Observed root architecture: Unobserved.*At visible window: Unobserved/);
  // Basic mode does not claim or require a separate operator-window fact.
  set("msixTestMode","basic","change");await click("prepareMsixTestPackage");
  runtimeStatus="passed";rootPair={processMachine:332,nativeMachine:34404};
  selection=reportPath;await click("chooseMsixTestResult");await click("openMsixTestResult");
  assert.match(element("msixTestResultSummary").textContent,/Recorded test: Passed/);
  assert.doesNotMatch(element("msixTestResultMode").textContent,/At visible window/);
  assert.equal(calls.filter(c=>c.name==="build_portable_msix").length,1);
  assert.ok(!calls.some(c=>["prepare_portable_replay","start_approved_workflow","submit_approval"].includes(c.name)));
  // Unknown purpose must not silently turn x86 into a replay. A normal
  // x64 source remains eligible for the previously filled replay controls.
  packagingOnly=false;
  await context.window.AiwOpenExportedPackage({type:"portable",path:source,manifestSha256:pin});
  assert.equal(element("replayReviewResult").hidden,true);
  assert.match(element("replayReviewStatus").textContent,/architecture and purpose do not match/);
  architecture="x64";
  await context.window.AiwOpenExportedPackage({type:"portable",path:source,manifestSha256:pin});
  assert.equal(element("prepareReplayPanel").hidden,false);
  assert.equal(element("preparePortableReplay").disabled,false);
});

test("explicit restricted Internet client policy stays bound from Review to signed Test with actual token evidence",async()=>{
  const elements=new Map();
  const element=id=>{
    if(!elements.has(id))elements.set(id,{value:"",textContent:"",hidden:false,disabled:false,open:false,handlers:{},
      addEventListener(name,handler){this.handlers[name]=handler;},classList:{toggle(name,on){if(name==="hidden")element(id).hidden=on;}},
      replaceChildren(...children){this.children=children;this.value=children[0]?.value||"";},click(){},focus(){}});
    return elements.get(id);
  };
  const click=id=>element(id).handlers.click();
  const set=(id,v,event="input")=>{element(id).value=v;element(id).handlers[event]();};
  const pin="a".repeat(64),planPin="b".repeat(64),unsignedPin="c".repeat(64),contentPin="d".repeat(64),signedPin="e".repeat(64),requestPin="f".repeat(64);
  const source="C:\packages\restricted",output="C:\out\candidate.msix",signed="C:\out\signed.msix",folder="C:\out\test",reportPath="C:\out\result.json",worker="12345678-1234-4321-8765-012345abcdef";
  const internetSid="S-1-15-3-1",intrinsicSid="S-1-15-3-1-2-3-4-5-6-7",internet={Sid:internetSid,Attributes:4},intrinsic={Sid:intrinsicSid,Attributes:4};
  const evidence=(intrinsicCount=1)=>({rosterObserved:true,expectedPackageCapabilitySid:intrinsicSid,expectedInternetClientCapabilitySid:internetSid,rawCapabilityCount:1+intrinsicCount,
    intrinsicPackageCapabilityCount:intrinsicCount,internetClientCapabilityCount:1,additionalCapabilityCount:0,matches:true});
  const extras=[{Sid:"S-1-15-3-1024-11-12-13-14-15-16-17-18",Attributes:4},{Sid:"S-1-15-3-1024-21-22-23-24-25-26-27-28",Attributes:4}];
  const calls=[];let selected=output,wrong=null,pair=null,operatorUse=null;
  const context={document:{getElementById:element,createElement:tag=>({tag})},window:{AiwOperatorArtifactForm:require("../ui/operator-artifact.js"),AiwDisplay:display,AiwReplayHandoff:handoff,AiwPortableMsix:msix,
    __TAURI__:{core:{invoke:async(name,args)=>{
      calls.push({name,args});
      if(name==="choose_input")return selected;
      if(name==="review_replay_packages")return {packageManifestSha256:pin,scenarioId:"packaging",mode:"classicAppContainer",architecture:"x64",packagingOnly:true,steps:[{type:"launch",relativePath:"control.exe",argumentCount:0}]};
      if(name==="review_portable_msix"){
        assert.equal(args.request.internetClient,undefined,"policy uses the existing explicit mode");
        const opted=args.request.packageMode==="AppContainerInternetClient", grant=wrong==="planMissing"?false:wrong==="planUnexpected"?true:opted;
        return {status:"review",planSha256:planPin,makeAppxVersion:"10.0.28000.3231",plan:{...args.request,schema:grant&&wrong!=="planSchema"?"aiw.dev/portable-msix-candidate/v2":"aiw.dev/portable-msix-candidate/v1",
          architecture:"x64",payload:[{}],fullTrust:args.request.packageMode==="FullTrust",...(grant?{internetClient:true}:{})}};
      }
      if(name==="build_portable_msix"){
        assert.equal(args.request.packageMode,"AppContainerInternetClient");assert.equal(args.approval,planPin);
        return {status:"pre-sign candidate",planSha256:planPin,signed:false,path:output,sha256:unsignedPin,contentSha256:contentPin,...(wrong==="build"?{}:{internetClient:true})};
      }
      if(name==="save_portable_msix_receipts"){pair=JSON.parse(JSON.stringify(args.receipts));return "C:\trusted\receipts.json";}
      if(name==="load_portable_msix_receipts")return pair;
      if(name==="verify_signed_portable_msix"){
        assert.equal(args.request.receipts.review.plan.internetClient,true);assert.equal(args.request.receipts.buildReceipt.internetClient,true);
        return {status:"verified signed candidate",verified:true,planSha256:planPin,unsignedSha256:unsignedPin,contentSha256:contentPin,signedSha256:signedPin,
          packageName:"Example.Control",publisher:"CN=Lab Admin",version:"1.0.0.0",...(wrong==="proof"?{}:{internetClient:true})};
      }
      if(name==="export_signed_msix_test"){
        assert.equal(args.request.receipts.review.plan.internetClient,true);operatorUse=args.operatorUse;
        return {folder,requestSha256:requestPin,signedSha256:signedPin,workerId:worker,packageName:"Example.Control",fullTrust:false,operatorUse,...(wrong==="handoff"?{}:{internetClient:true})};
      }
      if(name==="open_signed_msix_test_report"){
        const rootToken={Capabilities:wrong==="actualMismatch"?[internet,intrinsic,...extras]:wrong==="rootRaw"?[intrinsic]:wrong==="attributes"?[{...internet,Attributes:0},intrinsic]:wrong==="extra"?[internet,intrinsic,{Sid:"S-1-15-3-2",Attributes:4}]:[internet,intrinsic]};
        return {requestSha256:requestPin,request:{schema:"aiw.dev/signed-msix-lifecycle/v4",planSha256:planPin,signedSha256:signedPin,packageName:"Example.Control",fullTrust:false,internetClient:true,operatorUse},
          result:{schema:wrong==="resultSchema"?"aiw.dev/signed-msix-lifecycle-result/v3":"aiw.dev/signed-msix-lifecycle-result/v4",
            ...(wrong==="resultPolicy"?{}:{internetClient:true}),requestSha256:requestPin,planSha256:planPin,signedSha256:signedPin,status:["failed","actualMismatch"].includes(wrong)?"failed":"passed",observedWorkerUuid:worker,
            activation:{status:wrong==="actualMismatch"?"runtimeMismatch":"runtimeObserved",observedRootTokenMode:"appContainer",observation:{token:wrong==="failed"?null:rootToken},restrictedCapabilityEvidence:wrong==="actualMismatch"?{...evidence(),rawCapabilityCount:4,additionalCapabilityCount:2,matches:false}:wrong==="rootEvidence"||wrong==="failed"?null:evidence(),
              ...(operatorUse?wrong==="actualMismatch"?{operatorWindowObserved:false,windowToken:null,windowRestrictedCapabilityEvidence:null}:{operatorWindowObserved:true,windowToken:{Capabilities:wrong==="windowRaw"?[]:[internet]},windowRestrictedCapabilityEvidence:wrong==="windowEvidence"?null:evidence(0)}:{}),
              processExitObserved:wrong!=="actualMismatch",closeRequested:false,forcedTermination:wrong==="actualMismatch",deadlineExceeded:false},cleanup:{registrationRemoved:true,registrationAbsent:true}}};
      }
      throw new Error("Unexpected "+name);
    }}}}};
  vm.runInNewContext(fs.readFileSync(require.resolve("../ui/replay-review.js"),"utf8"),context);
  const open=()=>context.window.AiwOpenExportedPackage({type:"portable",path:source,manifestSha256:pin,openMsix:true});
  await open();assert.equal(element("msixPackageMode").value,"AppContainer");
  set("msixName","Example.Control");set("msixPublisher","CN=Lab Admin");await click("chooseMsixOutput");
  wrong="planUnexpected";await click("reviewMsix");assert.match(element("msixStatus").textContent,/Internet client policy does not match/);assert.equal(element("buildMsix").disabled,true);
  wrong=null;await click("reviewMsix");assert.match(element("msixPlanSummary").textContent,/no capabilities/);
  set("msixPackageMode","AppContainerInternetClient","change");assert.equal(element("buildMsix").disabled,true);
  for(const invalid of ["planMissing","planSchema"]){wrong=invalid;await click("reviewMsix");assert.match(element("msixStatus").textContent,/Internet client policy does not match/);assert.equal(element("buildMsix").disabled,true);}
  wrong=null;await click("reviewMsix");assert.match(element("msixPlanSummary").textContent,/AppContainer requested; Internet client \(outbound\) declared/);assert.equal(element("buildMsix").disabled,false);
  wrong="build";await click("buildMsix");assert.match(element("msixStatus").textContent,/No matching unsigned package receipt/);
  wrong=null;await click("reviewMsix");await click("buildMsix");assert.match(element("msixStatus").textContent,/Internet client declared/);
  await click("saveBuiltMsixReceipts");assert.equal(pair.review.plan.internetClient,true);assert.equal(pair.buildReceipt.internetClient,true);
  selected=signed;await click("chooseSignedMsixCopy");wrong="proof";await click("verifySignedMsix");assert.match(element("signedMsixStatus").textContent,/No matching signed package proof/);
  wrong=null;await click("verifySignedMsix");assert.match(element("signedMsixProofSummary").textContent,/Internet client \(outbound\) declared/);
  set("msixTestWorkerId",worker);wrong="handoff";await click("prepareMsixTestPackage");assert.match(element("msixTestPackageStatus").textContent,/No matching test package receipt/);
  wrong=null;await click("prepareMsixTestPackage");assert.match(element("msixTestPackageSummary").textContent,/Internet client \(outbound\) declared/);
  selected=reportPath;await click("chooseMsixTestResult");await click("openMsixTestResult");
  assert.match(element("msixTestResultMode").textContent,/Internet client capability at activation: observed.*Network reachability not tested/);
  for(const invalid of ["resultSchema","resultPolicy","rootEvidence","rootRaw","attributes","extra"]){wrong=invalid;await click("openMsixTestResult");assert.match(element("msixTestResultStatus").textContent,/Internet client/);assert.equal(element("msixTestResultMode").textContent,"");}
  wrong="failed";await click("openMsixTestResult");assert.match(element("msixTestResultMode").textContent,/Internet client capability at activation: unverified or unobserved/);
  wrong=null;set("msixTestMode","operator","change");set("msixTestOperatorSeconds","120");set("msixTestOperatorTask","Use the app");await click("prepareMsixTestPackage");
  selected=reportPath;await click("chooseMsixTestResult");await click("openMsixTestResult");assert.match(element("msixTestResultMode").textContent,/At visible window: observed/);
  for(const invalid of ["windowRaw","windowEvidence"]){wrong=invalid;await click("openMsixTestResult");assert.match(element("msixTestResultStatus").textContent,/Internet client/);}
  wrong="actualMismatch";await click("openMsixTestResult");
  assert.match(element("msixTestResultSummary").textContent,/Recorded test: Failed/);
  assert.match(element("msixTestResultMode").textContent,/Internet client capability at activation: observed \(required enabled SID S-1-15-3-1\); additional capabilities: 2 unexpected; restricted profile did not match/);
  assert.match(element("msixTestResultMode").textContent,/At visible window: unverified or unobserved.*Network reachability not tested/);
  assert.match(element("msixTestResultDetails").textContent,/S-1-15-3-1024-11-12-13-14-15-16-17-18/);
  assert.match(element("msixTestResultDetails").textContent,/S-1-15-3-1024-21-22-23-24-25-26-27-28/);
  assert.doesNotMatch(element("msixTestResultTask").textContent,/Natural exit observed/);
  wrong=null;await open();assert.equal(element("msixPackageMode").value,"AppContainer");assert.equal(element("buildMsix").disabled,true);
  assert.ok(!calls.some(c=>["prepare_portable_replay","submit_approval","start_approved_workflow"].includes(c.name)));
});
