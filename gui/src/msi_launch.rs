//! Desktop entry for testing one measured MSI installation candidate in a
//! fresh Sandbox. Reuses the existing generic reviewed launch and approval gates.
use crate::{
    Phase, ResultOutcome, ResultView,
    application_assessment::{AssessmentDispatch, dispatch_with_gate},
    results::{LocalChain, LocalLocationKind, hold_existing_location},
};
use aiw_admin_workflow::{
    ApprovalGate, ApprovalReview, application_assessment,
    msi_replay_package::{
        MsiLaunchCheck, OperatorArtifactSelection, prepare_reviewed_launch, requested_operator_task,
    },
};
use aiw_runner::{FailureProgressEvidence, UnverifiedGuestDiagnostic, WsbMsiRunReport};
use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiLaunchInputs {
    workspace: PathBuf,
    run_id: String,
    project: PathBuf,
    guest_agent_sha256: String,
    receipt_sha256: String,
    evidence_root_hash: String,
    entry_point: String,
    check: MsiLaunchCheck,
    operator: String,
    #[serde(default)]
    artifact: Option<OperatorArtifactSelection>,
}

pub(crate) fn hold(label: &str, path: &Path, kind: LocalLocationKind) -> Result<LocalChain> {
    hold_existing_location(path, kind).map_err(|error| anyhow!("Could not hold {label}: {error}"))
}

/// Hold and reverify the original discovery, staged installer, agent and evidence
/// parent together before deriving a reviewed fresh MSI operation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn with_reviewed_install<T>(
    workspace_path: &Path,
    project_path: &Path,
    run_id: &str,
    pin: &str,
    entry_point: &str,
    receipt_sha256: &str,
    evidence_root_hash: &str,
    use_inputs: impl FnOnce(
        &Path,
        &aiw_admin_workflow::msi_replay_package::MsiProject,
        &aiw_runner::VerifiedWsbMsiEntryPoint,
        &Path,
        &Path,
    ) -> Result<T>,
) -> Result<T> {
    use LocalLocationKind::{Directory, File};
    let workspace = hold("the retained install workspace", workspace_path, Directory)?;
    let project = hold("the retained install project", project_path, File)?;
    let install = application_assessment::read_assessment_project(project.resolved_path())?;
    let selected = aiw_runner::verify_windows_sandbox_msi_entry_point(
        workspace.resolved_path(),
        run_id,
        &install,
        pin,
        entry_point,
    )?;
    let selection = selected.selection();
    if selection.source_receipt_sha256 != receipt_sha256
        || selection.source_evidence_root_hash != evidence_root_hash
    {
        bail!(
            "The install result changed. Reopen install discovery and select the measured executable again."
        );
    }
    // The original approved install staged these exact fixed files. Do not
    // trust paths supplied in a result document or guess at the original MSI.
    // Preparation independently rechecks the MSI digest and enrolled agent pin.
    let installer = hold("the original run's staged MSI (tools/application.msi)",
            &workspace.resolved_path().join(r"tools\application.msi"), File)
            .map_err(|error| anyhow!("{error}. If retained inputs were removed, prepare a new install assessment from the original MSI."))?;
    let agent = hold("the original run's staged guest agent (tools/aiw-guest-agent.exe)",
            &workspace.resolved_path().join(r"tools\aiw-guest-agent.exe"), File)
            .map_err(|error| anyhow!("{error}. If retained inputs were removed, prepare a new install assessment with the enrolled agent."))?;
    let parent_path = workspace
        .resolved_path()
        .parent()
        .ok_or_else(|| anyhow!("Retained workspace has no evidence parent."))?;
    let parent = hold(
        "the evidence parent for a fresh test",
        parent_path,
        Directory,
    )?;
    use_inputs(
        installer.resolved_path(),
        &install,
        &selected,
        agent.resolved_path(),
        parent.resolved_path(),
    )
}
pub fn run(inputs: MsiLaunchInputs, gate: &dyn ApprovalGate) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::File;
    if inputs.operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    gate.progress("Rechecking the selected MSI install result and exact executable.");
    let pin = inputs.guest_agent_sha256.to_ascii_lowercase();
    let (prepared, launch_path) = with_reviewed_install(
        &inputs.workspace,
        &inputs.project,
        &inputs.run_id,
        &pin,
        &inputs.entry_point,
        &inputs.receipt_sha256,
        &inputs.evidence_root_hash,
        |installer, install, selected, agent, parent| {
            gate.progress("Preparing a fresh Sandbox install-and-launch test. No app has started.");
            prepare_reviewed_launch(
                installer,
                install,
                selected,
                &inputs.check,
                agent,
                &pin,
                parent,
                inputs.artifact.as_ref(),
            )
        },
    )?;
    let project = hold("the generated launch project", &launch_path, File)?;
    let launch = application_assessment::read_assessment_project(project.resolved_path())?;
    if aiw_orchestrator::project_revision_hash(&launch)? != prepared.receipt.project_revision_sha256
    {
        bail!("The generated launch project changed after preparation.");
    }
    let msi = prepared
        .receipt
        .msi
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared MSI launch is missing."))?;
    let scenario = &msi.scenario;
    let selection = scenario
        .reviewed_entry_point
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared review has no measured executable."))?;
    let interactive_seconds = scenario.interactive_session_seconds;
    let operator_task = requested_operator_task(&launch);
    let worker_mode = if interactive_seconds.is_some() {
        "useItMyself"
    } else {
        "openAndClose"
    };
    let recipe = json!({
        "schemaVersion":"aiw.dev/msi-launch-review/v0alpha1",
        "scope":"fresh disposable Sandbox install and reviewed launch",
        "entryPoint":selection.candidate.relative_path,
        "sourceSelection":selection,
        "guestAgentSha256":pin,
        "mappings":prepared.wsb_plan.mappings,
        "launchMode":worker_mode,
        "installTimeoutSeconds":scenario.install_timeout_seconds,
        "processWaitTimeoutSeconds":scenario.process_wait_timeout_seconds,
        "interactiveSessionSeconds":interactive_seconds,
        "operatorTask":operator_task,
        "operatorArtifact":scenario.operator_artifact,
    });
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    let review = ApprovalReview {
        run_id: prepared.receipt.run_id,
        evidence_root: workspace.clone(),
        workspace,
        recipe,
        proposed_approval: aiw_orchestrator::ApprovalRecord::for_plan(
            &prepared.run_plan,
            inputs.operator.trim(),
            prepared.receipt.created_at,
        )?,
        plan: prepared.run_plan,
    };
    let dispatch = dispatch_with_gate(gate, &review, || {
        if let Some(seconds) = interactive_seconds {
            if let Some(artifact) = &scenario.operator_artifact {
                let input = artifact
                    .input
                    .as_ref()
                    .map(|file| {
                        format!(
                            " Open {}\\{}.",
                            aiw_admin_workflow::msi_replay_package::OPERATOR_ARTIFACT_GUEST_ROOT,
                            file.leaf
                        )
                    })
                    .unwrap_or_default();
                gate.progress(&format!("Starting a fresh Sandbox install. Once the app opens,{input} save the expected output to {}\\{} and close normally within {seconds} seconds.", aiw_admin_workflow::msi_replay_package::OPERATOR_ARTIFACT_GUEST_ROOT, artifact.output.leaf));
            } else {
                gate.progress(&format!("Starting a fresh Sandbox install. When the application window appears, use it in the Sandbox and close it within {seconds} seconds."));
            }
        } else {
            gate.progress(
                "Starting the approved fresh Sandbox install and basic open-and-close check.",
            );
        }
        let result = aiw_runner::start_approved_windows_sandbox(
            &review.workspace,
            project.resolved_path(),
            &launch,
            &pin,
            1200,
        )?;
        let aiw_runner::WsbApprovedExecution::ImportedMsi(result) = result else {
            bail!("Start returned a different workflow kind.");
        };
        if !result.cleanup_complete
            || result.scenario.install_exit_code != 0
            || result.scenario.launch_exit_code != 0
            || !result.scenario.process_closed
        {
            bail!("The reviewed install, application exit, or cleanup was not verified.");
        }
        Ok(())
    })?;
    let (phase, outcome, summary, observed) = match dispatch {
        AssessmentDispatch::ApprovalDeclined => (
            Phase::Cancelled,
            ResultOutcome::NotRun,
            "Approval was not recorded. No new installer or application ran.".into(),
            String::new(),
        ),
        AssessmentDispatch::StartDeclined => (
            Phase::Cancelled,
            ResultOutcome::NotRun,
            "Start was not requested. No new installer or application ran.".into(),
            String::new(),
        ),
        AssessmentDispatch::Attempted(start) => {
            let report = aiw_runner::report_windows_sandbox_reviewed_msi_launch(
                &review.workspace,
                &review.run_id,
                &launch,
                &pin,
            );
            match (start, report) {
                (Ok(()), Ok(WsbMsiRunReport::InteractiveSession(report))) if interactive_seconds.is_some() => (
                    Phase::Completed, ResultOutcome::Verified,
                    if report.scenario.operator_artifact.is_some() {
                        "Application window, natural exit, declared expected output bytes and cleanup verified. Other task details were not independently measured.".into()
                    } else {
                        "Application window and natural exit verified in the ordinary-user Sandbox session; cleanup verified. The requested task was not independently measured.".into()
                    },
                    report.to_markdown(),
                ),
                (Ok(()), Ok(WsbMsiRunReport::CompletedAssessment(report))) if interactive_seconds.is_none()
                    && report.scenario.process_observed && report.scenario.process_closed && report.scenario.graceful_close_requested
                    && report.recorded_cleanup_verified && report.scenario.launch_exit_code == 0 => (
                    Phase::Completed, ResultOutcome::Verified,
                    "Application process observed, graceful close and exit code 0 verified; cleanup verified. Application functionality was not tested.".into(),
                    format!("Process observed: {}. Normal close requested: {}. Exit code: {}. Cleanup verified: {}.",
                        report.scenario.process_observed, report.scenario.graceful_close_requested,
                        report.scenario.launch_exit_code, report.recorded_cleanup_verified),
                ),
                (start, Ok(WsbMsiRunReport::UnsuccessfulAttempt(report))) => {
                    let diagnostic = match (&report.failure_progress, &report.guest_diagnostic) {
                        (FailureProgressEvidence::Verified(value), _) => format!("Receipt-bound diagnostic: {}", value.attempt.diagnostic),
                        (_, UnverifiedGuestDiagnostic::Available { summary }) => format!("Unverified guest diagnostic: {summary}"),
                        _ => "No accepted guest diagnostic.".into(),
                    };
                    let phase = if report.outcome == aiw_orchestrator::RunOutcome::Cancelled { Phase::Cancelled } else { Phase::Failed };
                    let start_error = start.err().map(|error| format!("\n\nStart detail: {error:#}")).unwrap_or_default();
                    (phase, ResultOutcome::Incomplete, if report.recorded_cleanup_verified {
                        "The reviewed launch did not complete successfully. Exact-session cleanup verified; no successful operator task is claimed.".into()
                    } else {
                        "The reviewed launch did not complete successfully. Exact-session cleanup was not verified; inspect the diagnostic.".into()
                    },
                        format!("Recorded outcome: {:?}. Cleanup verified: {}. No accepted completed window/exit result.\n\n{diagnostic}{start_error}",
                            report.outcome, report.recorded_cleanup_verified))
                }
                (start, report) => (
                    Phase::Failed, ResultOutcome::Incomplete,
                    "No matching completed launch report was accepted. Inspect the retained run; successful use and cleanup are not established.".into(),
                    format!("Start detail: {}\n\nReport detail: {}",
                        start.err().map(|error| format!("{error:#}")).unwrap_or_else(|| "No start error was recorded.".into()),
                        report.err().map(|error| error.to_string()).unwrap_or_else(|| "Unexpected report kind or outcome.".into())),
                ),
            }
        }
    };
    let task_note = operator_task
        .map(|task| {
            format!("\n\nRequested task (operator statement; not independently measured): {task}")
        })
        .unwrap_or_default();
    let report_markdown = format!(
        "# Reviewed MSI test\n\n{summary}{task_note}\n\n{observed}\n\nRetained launch project: {}. Guest-agent SHA-256: {pin}. Use the displayed workspace and run ID to reopen the application test. General compatibility and effective isolation remain unmeasured.",
        project.resolved_path().display(),
    );
    Ok((
        phase,
        ResultView {
            portable_operator_mode: None,
            outcome,
            live_generic_assessment: false,
            msi_discovery: None,
            msi_capture: None,
            msi_installed_operator: None,
            exe_install_capture: None,
            exe_installed_operator: None,
            assessment_report_run: None,
            run_id: review.run_id,
            workspace: review.workspace.display().to_string(),
            evidence_root: review.evidence_root.display().to_string(),
            summary,
            can_export_document: false,
            report_markdown,
        },
    ))
}
