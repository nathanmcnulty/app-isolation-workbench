(function (root) {
  "use strict";
  // Escape controls visibly rather than silently removing or interpreting them.
  const controls = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
  const retainedAssessmentSchemas = new Set([
    "aiw.dev/generic-application-run-report/v0alpha1",
    "aiw.dev/generic-application-run-report/v0alpha2",
    "aiw.dev/generic-application-run-report/v0alpha3",
  ]);
  const retainedAssessmentStates = new Map([
    ["notRun", { evidence: "No execution evidence retained", nextStep: "Check the retained status of this run for its approval and execution history." }],
    ["incompleteStart", { evidence: "Start consumed without a committed execution", nextStep: "Preserve the original records and inspect this exact run’s retained status. Any new execution requires its own preparation and approval." }],
    ["incompletePublication", { evidence: "Completion evidence missing", nextStep: "Keep the original workspace and consult this run’s retained status. Use any recorded progress only to diagnose the interruption." }],
    ["incompleteOrUnauthenticatedPublication", { evidence: "Completion evidence missing or unauthenticated", nextStep: "Check the workspace and run ID against the original preparation record. Keep the original evidence intact and consult this exact run’s retained status." }],
    ["verified", { evidence: "Legacy completion receipt verified", nextStep: "Review the observations and coverage in the historical report for this run." }],
    ["authenticatedLocalStart", { evidence: "Completion authenticated against the local Start record", nextStep: "Review the recorded function results and coverage before using this evidence in a comparison." }],
  ]);
  const factStatuses = new Map([
    ["passed", "Passed"], ["failed", "Failed"], ["notRun", "Not run"], ["unmeasured", "Unmeasured"],
  ]);
  const assessmentSteps = new Map([
    ["stagePortable", "Stage portable app"], ["stageExe", "Stage executable"],
    ["launch", "Launch application"], ["expectExitCode", "Check exit code"], ["observeFile", "Check output file"],
  ]);
  function clean(value) {
    return String(value == null ? "" : value).replace(controls, (character) =>
      "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0"));
  }
  // The desktop supplies this serialized report after its retained-evidence checks.
  function retainedAssessmentSummary(input, runId) {
    if (typeof input !== "string" || !runId) return null;
    let report;
    try { report = JSON.parse(input); } catch (_) { return null; }
    if (!report || !retainedAssessmentSchemas.has(report.schemaVersion) || report.runId !== runId ||
        ![null, true, false].includes(report.recordedCleanupVerified) ||
        !Array.isArray(report.gaps) || !report.gaps.every(gap => typeof gap === "string")) return null;
    const state = retainedAssessmentStates.get(report.evidenceStatus);
    if (!state) return null;
    const cleanup = report.recordedCleanupVerified === true ? "Verified" :
      report.recordedCleanupVerified === false ? "Unverified" : "Unmeasured";
    const evidence = report.evidenceStatus === "authenticatedLocalStart" ? report.evidence : null;
    const workflow = factStatuses.get(evidence?.workflowStatus);
    const steps = [];
    for (const step of Array.isArray(evidence?.steps) ? evidence.steps.slice(0, 64) : []) {
      if (!step || !Number.isSafeInteger(step.index) || step.index < 0 || step.index >= 64) continue;
      const status = factStatuses.get(step.status);
      if (!status) continue;
      const kind = assessmentSteps.get(step.kind) ?? "Recorded operation";
      const details = [];
      if (Number.isInteger(step.exitCode) && step.exitCode >= 0 && step.exitCode <= 0xffffffff) {
        details.push(`exit code ${step.exitCode}`);
      }
      if (step.timedOut === true) details.push("timed out");
      const detail = details.length ? ` (${details.join(", ")})` : "";
      steps.push(`Step ${step.index + 1} · ${kind} · ${status}${detail}`);
    }
    const guestCleanup = factStatuses.get(evidence?.cleanup?.status) ?? "Unmeasured";
    return { ...state, cleanup, guestCleanup, gaps: report.gaps, workflow, steps };
  }
  const portableOperatorReportSchemas = new Set([
    "aiw.dev/wsb-portable-operator-session-report/v1",
    "aiw.dev/wsb-portable-operator-session-report/v2",
    "aiw.dev/wsb-portable-operator-session-report/v3",
    "aiw.dev/wsb-portable-operator-session-report/v4",
    "aiw.dev/wsb-portable-operator-session-report/v7",
    "aiw.dev/wsb-portable-operator-session-report/v8",
    "aiw.dev/wsb-portable-operator-session-report/v9",
    "aiw.dev/wsb-portable-operator-session-report/v10",
  ]);
  const sampledJobIntegrity = new Map([
    ["untrusted", "Untrusted"], ["low", "Low"], ["medium", "Medium"],
    ["mediumPlus", "Medium+"], ["high", "High"], ["system", "System"],
    ["protectedProcess", "Protected process"], ["unknown", "Unknown"],
  ]);
  const u32 = value => Number.isSafeInteger(value) && value >= 0 && value <= 0xffffffff;
  const optionalU32 = value => value == null || u32(value);
  // Projection only: the backend accepts and retains the typed observation.
  // Counters are attempts, not unique processes; member identities are one
  // PID+creation-time lifetime in this run, not across compared runs.
  function sampledJobMembersSummary(sample, rootContext = null) {
    if (sample == null) return {summary:"Not recorded for this run.", gaps:[], members:[]};
    const unavailable = {summary:"Sample summary unavailable; consult the retained report.", gaps:[], members:[]};
    const counters = ["attemptedSamples","completedSamples","truncatedSamples","memberAttempts",
      "unavailableMemberSamples","disappearedMemberSamples","omittedMemberSamples","skippedKnownMemberSlots","elapsedMs"];
    if (sample.schemaVersion !== "aiw.dev/sampled-job-members/v0alpha1" ||
        !counters.every(key => u32(sample[key])) || typeof sample.samplingBudgetExhausted !== "boolean" ||
        !Array.isArray(sample.members) || sample.members.length > 24 ||
        sample.completedSamples > sample.attemptedSamples || sample.truncatedSamples > sample.attemptedSamples) return unavailable;
    const knownSid = value => typeof value === "string" && value.length <= 184 && /^S-1-[0-9]+(?:-[0-9]+){1,15}$/.test(value);
    // Compare only actual observed root-token identity, and a profile SID
    // bound to that root token. Never infer equivalence from requested mode.
    const rootProfile = rootContext?.isAppContainer === true &&
      knownSid(rootContext.profileSid) && rootContext.appContainerSid === rootContext.profileSid
      ? rootContext.profileSid : null;
    const members = [];
    for (const member of sample.members) {
      if (!member || !u32(member.processId) || member.processId === 0 ||
          typeof member.creationTime100ns !== "string" || !/^[1-9][0-9]{0,19}$/.test(member.creationTime100ns) ||
          !(member.imageName == null || typeof member.imageName === "string" && member.imageName.length > 0 && member.imageName.length <= 256) ||
          !optionalU32(member.processSessionId) || !optionalU32(member.tokenSessionId) ||
          !u32(member.firstSampleMs) || !u32(member.lastSampleMs) || member.lastSampleMs < member.firstSampleMs ||
          member.lastSampleMs > sample.elapsedMs || !u32(member.sampleCount) || !member.sampleCount ||
          typeof member.observationsChanged !== "boolean") return unavailable;
      let tokenDetail = "Token not observed";
      if (member.token != null) {
        const token = member.token;
        if (typeof token.isAppContainer !== "boolean" || typeof token.isElevated !== "boolean" ||
            !u32(token.capabilityCount) || !sampledJobIntegrity.has(token.integrity?.level)) return unavailable;
        tokenDetail = (token.isAppContainer ? "AppContainer" : "Non-AppContainer") +
          " · " + sampledJobIntegrity.get(token.integrity.level) + " integrity · " +
          (token.isElevated ? "Elevated" : "Not elevated") + " · " + token.capabilityCount + " recorded capabilities";
      }
      const accountRelation = knownSid(rootContext?.userSid) && knownSid(member.token?.userSid)
        ? (rootContext.userSid === member.token.userSid ? "Same measured root account" : "Different measured root account")
        : "Root account relation unobserved";
      let profileRelation = "";
      if (rootContext?.isAppContainer === true) {
        profileRelation = member.token?.isAppContainer === false ? "Profile not applicable (non-AppContainer member)" :
          rootProfile && knownSid(member.token?.appContainerSid)
            ? (member.token.appContainerSid === rootProfile ? "Same measured root AppContainer profile" : "Different measured root AppContainer profile")
            : "Root profile relation unobserved";
      }
      const session = value => value == null ? "Unobserved" : String(value);
      members.push({
        identity: (member.imageName ?? "Image not observed") + " · PID " + member.processId +
          " · Creation time " + member.creationTime100ns + " (Windows FILETIME)",
        detail: tokenDetail + " · " + accountRelation + (profileRelation ? " · " + profileRelation : "") +
          " · Process session: " + session(member.processSessionId) +
          " · Token session: " + session(member.tokenSessionId) +
          " · " + member.sampleCount + " recorded member samples (" + member.firstSampleMs + "–" + member.lastSampleMs + " ms)" +
          (member.observationsChanged ? " · Observed facts changed; latest retained." : ""),
      });
    }
    const gaps = [];
    const addGap = (count, label) => { if (count) gaps.push(label + ": " + count); };
    addGap(sample.attemptedSamples - sample.completedSamples, "Sampling ticks not completed");
    addGap(sample.truncatedSamples, "Truncated enumeration ticks");
    addGap(sample.unavailableMemberSamples, "Unavailable member reads");
    addGap(sample.disappearedMemberSamples, "Member reads lost to disappearance");
    addGap(sample.omittedMemberSamples, "Member samples omitted by bounds");
    addGap(sample.skippedKnownMemberSlots, "Known member slots skipped");
    if (sample.samplingBudgetExhausted) gaps.push("Sampling time budget exhausted.");
    return {
      summary: sample.completedSamples + " of " + sample.attemptedSamples + " sampling ticks completed · " +
        sample.members.length + " recorded non-root process lifetime" + (sample.members.length === 1 ? "" : "s") +
        " · " + sample.memberAttempts + " member-read attempts · " + sample.elapsedMs + " ms sampler elapsed",
      gaps, members,
    };
  }
  function retainedOperatorJobSummary(input, runId) {
    if (typeof input !== "string" || !runId) return null;
    let report;
    try { report = JSON.parse(input); } catch (_) { return null; }
    if (!report || report.runId !== runId || !portableOperatorReportSchemas.has(report.schemaVersion)) return null;
    const observation = report.observation, token = observation?.process?.token;
    return sampledJobMembersSummary(observation?.sampledJobMembers, token ? {
      userSid:token.userSid, isAppContainer:token.isAppContainer,
      appContainerSid:token.appContainerSid, profileSid:observation.profileSid,
    } : null);
  }
  function assessmentComparisonFailure(run) {
    if (run?.workflowStatus !== "failed" || !run.failure) return "";
    const { step, assertionIndex, exitCode, timedOut } = run.failure;
    const validIndex = index => Number.isSafeInteger(index) && index >= 0 && index < 64;
    const facts = [];
    if (validIndex(step?.index)) {
      facts.push(`Step ${step.index + 1}: ${assessmentSteps.get(step.kind) ?? "Recorded operation"}`);
    } else if (validIndex(assertionIndex)) {
      facts.push(`Assertion ${assertionIndex + 1} failed`);
    }
    if (timedOut === true) facts.push("Application timed out");
    else if (Number.isInteger(exitCode) && exitCode >= 0 && exitCode <= 0xffffffff) {
      facts.push(`Application exited ${exitCode}`);
    }
    return facts.join(" · ");
  }
  // Project existing backend prose only; this view grants no execution authority.
  function reviewSummary(input) {
    let source;
    try { source = typeof input === "string" ? JSON.parse(input) : input; } catch (_) { return null; }
    const prose = (value) => typeof value === "string" && value.trim().length > 0;
    if (source && ["aiw.dev/admin-paired-recipe/v0alpha1", "aiw.dev/admin-sevenzip-recipe/v0alpha1"].includes(source.schemaVersion) && prose(source.executionIdentity) && prose(source.dataLifetime) && prose(source.limits) && source.runPlan && Array.isArray(source.runPlan.trustDeltas) && source.runPlan.trustDeltas.every(prose)) {
      return {execution:source.executionIdentity,changes:source.runPlan.trustDeltas.join("\n\n") + "\n\n" + source.limits,lifetime:source.dataLifetime};
    }
    if (source && source.profile === "notepad-plus-plus-msix-vm107" && source.worker && source.worker.vmId === 107 && prose(source.workflow)) {
      return { execution: "Signed Notepad++ MSIX as a fresh standard user on dedicated VM107. " + source.workflow,
        changes: "VM107 is rebooted and connected to the lab network. Temporary automatic sign-in is cleared before the native control. A durable host lease prevents another trial until cold restore is verified. Medium full-trust package; broader isolation is not measured.",
        lifetime: "Only VM107 is restored to " + source.worker.checkpoint + ". Raw evidence stays in this host workspace. Complete the console edit within the approved 30-minute interval." };
    }
    if (source && source.schemaVersion === "aiw.dev/wsb-msi-recipe-inspection/v0alpha1") {
      const recipe = source.recipe;
      if (!recipe || !recipe.data || !prose(recipe.data.lifetime) ||
          !Array.isArray(recipe.trustDeltas) || !recipe.trustDeltas.length || !recipe.trustDeltas.every(prose) ||
          !Array.isArray(recipe.limitations) || !prose(recipe.limitations[1])) return null;
      return { execution: recipe.limitations[1], changes: recipe.trustDeltas.join("\n\n"), lifetime: recipe.data.lifetime };
    }
    if (source && source.schemaVersion === "aiw.dev/admin-bambu-recipe/v0alpha1" &&
        prose(source.executionIdentity) && prose(source.dataLifetime) && prose(source.limits) &&
        source.runPlan && Array.isArray(source.runPlan.trustDeltas) && source.runPlan.trustDeltas.length && source.runPlan.trustDeltas.every(prose)) {
      return { execution: source.executionIdentity, changes: source.runPlan.trustDeltas.join("\n\n") + "\n\n" + source.limits, lifetime: source.dataLifetime };
    }
    return null;
  }
  const api = Object.freeze({ clean, reviewSummary, retainedAssessmentSummary, assessmentComparisonFailure, sampledJobMembersSummary, retainedOperatorJobSummary });
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.AiwDisplay = api;
}(globalThis));
