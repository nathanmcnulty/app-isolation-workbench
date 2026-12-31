// UI-only state replay. No filesystem, process, provider or durable-approval interface.
function createReplay(data, schedule = setTimeout) {
  if (data.schemaVersion !== 'aiw.dev/paired-workflow-ui-replay/v0alpha1' || data.realProviderApplicationControlCalls !== 0 || !data.scope.startsWith('SYNTHETIC UI REPLAY:')) throw new Error('Expected explicit synthetic Controller snapshots');
  const states = data.states;
  // Historical replay starts at an already-authored synthetic Review. The
  // current desktop cannot prepare new named fixed workflows.
  if (states?.review?.phase !== "review" || !states.review.review || !states.review.workflowId) throw new Error("Expected synthetic retained Review");
  let current = states.review;
  const requirePhase = phase => { if (current.phase !== phase) throw new Error('Replay phase does not allow this action'); };
  const requireId = args => { if (args.workflowId !== current.workflowId) throw new Error('Replay workflow does not match'); };
  return async (name, args = {}) => {
    if (name === 'get_state') return current;
    if (name === 'submit_approval') {
      requirePhase('review'); requireId(args);
      if (args.challengeId !== current.review.challengeId || args.confirmation !== current.review.exactConfirmation) throw new Error('Replay requires its exact displayed confirmation');
      current = states.approved; return;
    }
    if (name === 'start_approved_workflow') {
      requirePhase('approved'); requireId(args);
      if (args.challengeId !== current.startChallengeId) throw new Error('Replay Start challenge does not match');
      current = states.running;
      schedule(() => { current = states.completed; }, 15000);
      return;
    }
    if (name === 'open_results') return data.results;
    throw new Error('UI replay has no native backend. Use the accompanying Rust-generated summary files.');
  };
}
module.exports = { createReplay };
