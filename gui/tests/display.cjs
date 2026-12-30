const { test } = require("node:test");
const assert = require("node:assert/strict");
const { clean, reviewSummary, retainedAssessmentSummary, sampledJobMembersSummary, retainedOperatorJobSummary } = require("../ui/display.js");

test("VM MSIX review names the dedicated target, network, sign-in and recovery boundary", () => {
  const value={profile:"notepad-plus-plus-msix-vm107",worker:{vmId:107,checkpoint:"aiw-msix-worker107-tls-clean-r1"},workflow:"Install, edit, uninstall, collect, restore"};
  const summary=reviewSummary(value);
  assert.match(summary.execution,/dedicated VM107/);
  assert.match(summary.changes,/lab network/);
  assert.match(summary.changes,/automatic sign-in is cleared/);
  assert.match(summary.changes,/cold restore/);
  assert.match(summary.lifetime,/aiw-msix-worker107-tls-clean-r1/);
  assert.equal(reviewSummary({...value,worker:{vmId:106}}),null);
});

test("all bidi controls and terminal controls stay visibly identifiable", () => {
  for (const code of [0, 7, 8, 11, 12, 27, 31, ...Array.from({ length: 33 }, (_, i) => 127 + i), 0x061c, 0x200e, 0x200f,
    0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]) {
    assert.equal(clean("before" + String.fromCharCode(code) + "after"),
      "before\\u" + code.toString(16).padStart(4, "0") + "after");
  }
});
test("ordinary text, whitespace, Unicode and inert markup remain exact", () => {
  const value = "Résumé 中文\n\t<script>alert('test')</script>";
  assert.equal(clean(value), value);
  assert.equal(clean(null), "");
});

test("recipe overviews preserve backend access, data and scope prose", () => {
  const recipe = { schemaVersion: "aiw.dev/wsb-msi-recipe-inspection/v0alpha1", recipe: {
    data: { lifetime: "Output stays in the workspace; export is explicit." },
    limitations: ["Inspection only", "Elevated guest installation; standard-user application."],
    trustDeltas: ["300-second interactive document session", "Tools read-only; output untrusted"],
  } };
  assert.deepEqual(reviewSummary(JSON.stringify(recipe)), {
    execution: recipe.recipe.limitations[1], changes: recipe.recipe.trustDeltas.join("\n\n"), lifetime: recipe.recipe.data.lifetime,
  });
  const bambu = { schemaVersion: "aiw.dev/admin-bambu-recipe/v0alpha1", executionIdentity: "Standard-user export", dataLifetime: "No automatic host export", limits: "No slicing or printing", runPlan: { trustDeltas: ["Tools read-only; output untrusted"] } };
  assert.deepEqual(reviewSummary(bambu), { execution: bambu.executionIdentity, changes: "Tools read-only; output untrusted\n\nNo slicing or printing", lifetime: bambu.dataLifetime });
  delete bambu.runPlan;
  assert.equal(reviewSummary(bambu), null);
});

test("unknown or incomplete recipes do not get a guessed overview", () => {
  for (const value of [null, "{", [], {}, { schemaVersion: "future" },
    { schemaVersion: "aiw.dev/admin-bambu-recipe/v0alpha1", executionIdentity: "elevated", dataLifetime: "temporary" },
    { schemaVersion: "aiw.dev/wsb-msi-recipe-inspection/v0alpha1", recipe: { data: { lifetime: "temporary" }, limitations: ["", "execution"], trustDeltas: ["known", {}] } }]) {
    assert.equal(reviewSummary(value), null);
  }
});

test("retained assessment overview uses the recorded publication and cleanup states", () => {
  const version = "aiw.dev/generic-application-run-report";
  const report = { runId: "one", gaps: ["Descendants unmeasured"], recordedCleanupVerified: null };
  const cases = [
    ["v0alpha1", "notRun", /No execution evidence/, /approval and execution history/],
    ["v0alpha1", "incompletePublication", /missing/, /diagnose the interruption/],
    ["v0alpha1", "verified", /Legacy completion receipt/, /historical report/],
    ["v0alpha2", "incompleteStart", /Start consumed/, /original records/],
    ["v0alpha3", "incompleteOrUnauthenticatedPublication", /unauthenticated/, /original preparation record/],
    ["v0alpha3", "authenticatedLocalStart", /authenticated against the local Start/, /function results and coverage/],
  ];
  for (const [schema, evidenceStatus, evidence, nextStep] of cases) {
    const summary = retainedAssessmentSummary(JSON.stringify({
      ...report, schemaVersion: `${version}/${schema}`, evidenceStatus,
    }), report.runId);
    assert.match(summary.evidence, evidence);
    assert.match(summary.nextStep, nextStep);
    assert.equal(summary.cleanup, "Unmeasured");
    assert.deepEqual(summary.gaps, report.gaps);
  }
  for (const [recordedCleanupVerified, label] of [[true, "Verified"], [false, "Unverified"]]) {
    const summary = retainedAssessmentSummary(JSON.stringify({
      ...report, schemaVersion: `${version}/v0alpha3`, evidenceStatus: "authenticatedLocalStart", recordedCleanupVerified,
    }), report.runId);
    assert.equal(summary.cleanup, label);
  }
});

test("retained workflow details require authenticated local Start evidence", () => {
  const report = {
    schemaVersion: "aiw.dev/generic-application-run-report/v0alpha3", runId: "one",
    evidenceStatus: "authenticatedLocalStart", recordedCleanupVerified: false, gaps: [],
    evidence: { workflowStatus: "unmeasured", steps: [
      { index: 0, kind: "stageExe", status: "passed" },
      { index: 1, kind: "launch", status: "unmeasured", timedOut: true },
    ] },
  };
  const summary = retainedAssessmentSummary(JSON.stringify(report), "one");
  assert.equal(summary.workflow, "Unmeasured");
  assert.deepEqual(summary.steps, ["Step 1 · Stage executable · Passed",
    "Step 2 · Launch application · Unmeasured (timed out)"]);
  report.evidenceStatus = "incompleteOrUnauthenticatedPublication";
  const incomplete = retainedAssessmentSummary(JSON.stringify(report), "one");
  assert.equal(incomplete.workflow, undefined);
  assert.deepEqual(incomplete.steps, []);
});

test("unknown, malformed and mismatched retained reports fall back to the raw view", () => {
  const report = {
    schemaVersion: "aiw.dev/generic-application-run-report/v0alpha3",
    runId: "one", evidenceStatus: "incompleteStart", recordedCleanupVerified: null, gaps: [],
  };
  for (const value of ["{", JSON.stringify(null), report,
    ...[{ schemaVersion: "aiw.dev/generic-application-run-report/v0alpha30" }, { runId: "two" },
      { evidenceStatus: "constructor" }, { recordedCleanupVerified: "true" }, { gaps: [{}] }]
      .map(changes => JSON.stringify({ ...report, ...changes }))]) {
    assert.equal(retainedAssessmentSummary(value, "one"), null);
  }
});

test("sampled owned-job evidence keeps bounded attempts, gaps and latest lifetime facts distinct", () => {
  const sample = {
    schemaVersion:"aiw.dev/sampled-job-members/v0alpha1", attemptedSamples:4, completedSamples:3,
    truncatedSamples:1, memberAttempts:8, unavailableMemberSamples:1, disappearedMemberSamples:1,
    omittedMemberSamples:2, skippedKnownMemberSlots:1, elapsedMs:2500, samplingBudgetExhausted:true,
    members:[
      {processId:42,creationTime100ns:"133700000000000001",imageName:"child<sample>.exe",processSessionId:3,
       tokenSessionId:3,token:{userSid:"S-1-5-21-999",tokenType:"primary",integrity:{level:"low",rid:4096,sid:"S-1-16-4096"},
         isAppContainer:true,appContainerSid:"S-1-15-2-123",isElevated:false,capabilityCount:0},
       firstSampleMs:100,lastSampleMs:1800,sampleCount:3,observationsChanged:true},
      {processId:42,creationTime100ns:"133700000000000002",imageName:null,processSessionId:null,
       tokenSessionId:null,token:null,firstSampleMs:2300,lastSampleMs:2300,sampleCount:1,observationsChanged:false}
    ],
  };
  const projection=sampledJobMembersSummary(sample);
  assert.match(projection.summary,/3 of 4 sampling ticks completed.*2 recorded non-root process lifetimes.*8 member-read attempts/);
  assert.deepEqual(projection.gaps,["Sampling ticks not completed: 1","Truncated enumeration ticks: 1","Unavailable member reads: 1",
    "Member reads lost to disappearance: 1","Member samples omitted by bounds: 2","Known member slots skipped: 1","Sampling time budget exhausted."]);
  assert.match(projection.members[0].identity,/child<sample>.exe.*PID 42.*133700000000000001/);
  assert.match(projection.members[0].detail,/AppContainer.*Low integrity.*Not elevated.*0 recorded capabilities.*3 recorded member samples.*Observed facts changed/);
  assert.doesNotMatch(projection.members[0].detail,/S-1-5-21|S-1-15-2/);
  assert.match(projection.members[1].identity,/Image not observed.*PID 42.*133700000000000002/);
  assert.match(projection.members[1].detail,/Token not observed.*Process session: Unobserved.*Token session: Unobserved/);
  const rootContext={userSid:"S-1-5-21-999",isAppContainer:true,appContainerSid:"S-1-15-2-123",profileSid:"S-1-15-2-123"};
  const rooted=sampledJobMembersSummary(sample,rootContext);
  assert.match(rooted.members[0].detail,/Same measured root account.*Same measured root AppContainer profile/);
  assert.match(rooted.members[1].detail,/Root account relation unobserved.*Root profile relation unobserved/);
  assert.doesNotMatch(rooted.members[0].detail,/S-1-5-21|S-1-15-2/);
  const changed={...sample,members:[{...sample.members[0],token:{...sample.members[0].token,
    userSid:"S-1-5-21-777",appContainerSid:"S-1-15-2-456"}},sample.members[1]]};
  assert.match(sampledJobMembersSummary(changed,rootContext).members[0].detail,/Different measured root account.*Different measured root AppContainer profile/);
  assert.match(sampledJobMembersSummary(sample,{...rootContext,profileSid:"S-1-15-2-456"}).members[0].detail,/Root profile relation unobserved/);
  const report={schemaVersion:"aiw.dev/wsb-portable-operator-session-report/v4",runId:"sampled",observation:{sampledJobMembers:sample}};
  assert.deepEqual(retainedOperatorJobSummary(JSON.stringify(report),"sampled"),projection);
  assert.deepEqual(retainedOperatorJobSummary(JSON.stringify({...report,observation:{...report.observation,process:{token:rootContext},profileSid:rootContext.profileSid}}),"sampled"),rooted);
  assert.equal(retainedOperatorJobSummary(JSON.stringify(report),"other"),null);
  assert.equal(retainedOperatorJobSummary(JSON.stringify({...report,schemaVersion:"unknown"}),"sampled"),null);
  assert.match(retainedOperatorJobSummary(JSON.stringify({...report,observation:{}}),"sampled").summary,/Not recorded/);
  assert.match(sampledJobMembersSummary(null).summary,/Not recorded/);
  for (const malformed of [{...sample, members:Array(25).fill(sample.members[0])},
    {...sample,completedSamples:5}, {...sample,members:[{...sample.members[0],creationTime100ns:133700000000000001}]}]) {
    const unavailable=sampledJobMembersSummary(malformed);
    assert.match(unavailable.summary,/unavailable/);
    assert.deepEqual(unavailable.members,[]);
  }
});

test("optional state summary reports only measured scopes and suppresses incomplete changes",()=>{
  const {operatorStateSummary,retainedOperatorStateSummary}=require("../ui/display.js");
  const scope={filesystem:{root:"localAppData",relativePath:"Vendor\\Tool"},registrySoftwareSubtree:"Vendor\\Tool"};
  const before={filesystem:{rootPresent:false,snapshot:{entries:[],issues:[]}},registry:{keys:[],values:[],absentRoots:[{root:"userApplication",view:"registry64"},{root:"userApplication",view:"registry32"}],issues:[]}};
  const after={filesystem:{rootPresent:true,snapshot:{entries:[{path:"settings.json"}],issues:[]}},registry:{keys:[],values:[],absentRoots:[],issues:[{root:"userApplication",view:"registry32",reason:"limitExceeded"}]}};
  const changes={filesystem:{incompleteRoots:[],diffs:[{kind:"added",before:null,after:{path:"settings.json",sha256:"a".repeat(64)}}]},
    registry:{incompleteScopes:[{root:"userApplication",view:"registry32"}],keyChanges:[{kind:"added",entry:{view:"registry64",path:"Preferences"}}],
      valueChanges:[{kind:"modified",after:{view:"registry64",path:"Preferences",name:"Theme",sha256:"b".repeat(64)}}]}};
  const read=operatorStateSummary(scope,{scope,before,after},changes);
  assert.equal(read.length,3);
  assert.match(read[0].summary,/Before: absent. After: present. 1 added, 0 removed, 0 changed file/);
  assert.deepEqual(read[0].details,[{kind:"added",name:"settings.json"}]);
  assert.match(read[1].summary,/1 added, 0 removed, 0 changed keys/);
  assert.equal(read[1].details[1].name,"Value: Preferences : Theme");
  assert.match(read[2].summary,/incomplete or not measured/);
  assert.deepEqual(read[2].details,[]);
  const unavailable=operatorStateSummary(scope,{scope,before,after:null},null);
  assert.ok(unavailable.every(item=>/not recorded|not measured/.test(item.summary) && item.details.length===0));
  assert.equal(operatorStateSummary(null,null,null),null);
  const report={schemaVersion:"aiw.dev/wsb-portable-operator-session-report/v6",runId:"sample",requestedStateScope:scope,observation:{state:{scope,before,after}},stateChanges:changes};
  assert.deepEqual(retainedOperatorStateSummary(JSON.stringify(report),"sample"),read);
  assert.equal(retainedOperatorStateSummary(JSON.stringify(report),"not sample"),null);
  assert.equal(retainedOperatorStateSummary(JSON.stringify({...report,schemaVersion:"unknown"}),"sample"),null);
  assert.doesNotMatch(JSON.stringify(read),/sha256|aaaaaa|bbbbbb/);
});
