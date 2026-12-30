//! Reviewed machine MSI capture: reuse the normal MSI preparation and Review/Start.
use crate::{
    MsiDiscoveryLocator, Phase, ResultOutcome, ResultView,
    application_assessment::{AssessmentDispatch, dispatch_with_gate},
    msi_launch::{hold, with_reviewed_install},
    results::LocalLocationKind,
};
use aiw_admin_workflow::{
    ApprovalGate, ApprovalReview, application_assessment,
    msi_replay_package::prepare_reviewed_capture,
};
use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiCaptureInputs {
    workspace: PathBuf,
    run_id: String,
    project: PathBuf,
    guest_agent_sha256: String,
    receipt_sha256: String,
    evidence_root_hash: String,
    entry_point: String,
    capture_root_relative_path: String,
    operator: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiCaptureExportInputs {
    workspace: PathBuf,
    run_id: String,
    project: PathBuf,
    guest_agent_sha256: String,
    receipt_sha256: String,
    evidence_root_hash: String,
    destination_parent: PathBuf,
    destination_leaf: String,
}

pub fn load(workspace: &Path, run_id: &str, project: &Path, pin: &str) -> Result<Value> {
    let workspace = hold(
        "retained capture workspace",
        workspace,
        LocalLocationKind::Directory,
    )?;
    let project = hold("retained capture project", project, LocalLocationKind::File)?;
    let project = application_assessment::read_assessment_project(project.resolved_path())?;
    let report = aiw_runner::report_windows_sandbox_msi_capture(
        workspace.resolved_path(),
        run_id,
        &project,
        &pin.to_ascii_lowercase(),
    )?;
    Ok(serde_json::to_value(report)?)
}

pub fn export(inputs: MsiCaptureExportInputs) -> Result<Value> {
    let workspace = hold(
        "retained capture workspace",
        &inputs.workspace,
        LocalLocationKind::Directory,
    )?;
    let project = hold(
        "retained capture project",
        &inputs.project,
        LocalLocationKind::File,
    )?;
    let project = application_assessment::read_assessment_project(project.resolved_path())?;
    let source = aiw_runner::export_verified_msi_captured_payload(
        workspace.resolved_path(),
        &inputs.run_id,
        &project,
        &inputs.guest_agent_sha256.to_ascii_lowercase(),
        &inputs.receipt_sha256,
        &inputs.evidence_root_hash,
        &inputs.destination_parent,
        &inputs.destination_leaf,
    )?;
    Ok(serde_json::to_value(source)?)
}

pub fn run(inputs: MsiCaptureInputs, gate: &dyn ApprovalGate) -> Result<(Phase, ResultView)> {
    if inputs.operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    let pin = inputs.guest_agent_sha256.to_ascii_lowercase();
    gate.progress("Rechecking the measured installer and executable before preparing capture.");
    let (prepared, project_path) = with_reviewed_install(
        &inputs.workspace,
        &inputs.project,
        &inputs.run_id,
        &pin,
        &inputs.entry_point,
        &inputs.receipt_sha256,
        &inputs.evidence_root_hash,
        |installer, install, selected, agent, parent| {
            prepare_reviewed_capture(
                installer,
                install,
                selected,
                &inputs.capture_root_relative_path,
                agent,
                &pin,
                parent,
            )
        },
    )?;
    let held_project = hold(
        "generated capture project",
        &project_path,
        LocalLocationKind::File,
    )?;
    let project = application_assessment::read_assessment_project(held_project.resolved_path())?;
    if aiw_orchestrator::project_revision_hash(&project)?
        != prepared.receipt.project_revision_sha256
    {
        bail!("The generated capture project changed after preparation.");
    }
    let scenario = &prepared
        .receipt
        .msi
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared capture is missing."))?
        .scenario;
    let selection = scenario
        .reviewed_entry_point
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared review has no measured executable."))?;
    if !scenario.is_reviewed_capture() {
        bail!("Prepared workflow is not a capture.");
    }
    let recipe = json!({
        "schemaVersion":"aiw.dev/msi-capture-review/v0alpha1",
        "entryPoint":selection.candidate.relative_path,
        "sourceSelection":selection,
        "captureRoot":scenario.capture_root_relative_path,
        "guestAgentSha256":pin,
        "mappings":prepared.wsb_plan.mappings,
        "installTimeoutSeconds":scenario.install_timeout_seconds,
        "maxEntries":aiw_provider_wsb::MAX_MSI_CAPTURE_ENTRIES,
        "maxBytes":aiw_provider_wsb::MAX_MSI_CAPTURE_BYTES,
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
        gate.progress("Reinstalling the measured MSI in a fresh Sandbox and capturing the reviewed directory. No application will be launched.");
        let result = aiw_runner::start_approved_windows_sandbox(
            &review.workspace,
            held_project.resolved_path(),
            &project,
            &pin,
            1200,
        )?;
        let aiw_runner::WsbApprovedExecution::ImportedMsi(result) = result else {
            bail!("Start returned a different workflow kind.");
        };
        if !result.cleanup_complete || result.scenario.captured_payload.is_none() {
            bail!("Capture or cleanup was not verified.");
        }
        Ok(())
    })?;
    let (phase, outcome, summary, observed, locator) = match dispatch {
        AssessmentDispatch::ApprovalDeclined => (
            Phase::Cancelled,
            ResultOutcome::NotRun,
            "Approval was not recorded. No new installer ran.".into(),
            String::new(),
            None,
        ),
        AssessmentDispatch::StartDeclined => (
            Phase::Cancelled,
            ResultOutcome::NotRun,
            "Start was not requested. No new installer ran.".into(),
            String::new(),
            None,
        ),
        AssessmentDispatch::Attempted(start) => {
            let report = aiw_runner::report_windows_sandbox_msi_capture(
                &review.workspace,
                &review.run_id,
                &project,
                &pin,
            );
            match (start,report) {
                (Ok(()),Ok(report)) if report.recorded_cleanup_verified=>{
                    let locator=MsiDiscoveryLocator {project:held_project.resolved_path().to_path_buf(),guest_agent_sha256:pin.clone(),
                        receipt_sha256:report.receipt_sha256.clone(),evidence_root_hash:report.evidence_root_hash.clone()};
                    (Phase::Completed,ResultOutcome::Verified,"Installed files captured and cleanup verified. No application launched.".into(),
                    format!("Captured directory: {}. Selected executable: {}. Verified archive SHA-256: {}.\n\n{}",
                        report.captured_payload.root_relative_path,report.entrypoint_relative_path,report.captured_payload.archive_sha256,report.limitations.join("\n")),Some(locator))
                }
                (start,report)=>(Phase::Failed,ResultOutcome::Incomplete,"No completed capture with verified cleanup was accepted. Inspect the retained run.".into(),
                    format!("Start detail: {}\n\nReport detail: {}",start.err().map(|e|format!("{e:#}")).unwrap_or_else(||"No start error.".into()),
                    report.err().map(|e|e.to_string()).unwrap_or_else(||"Cleanup was not verified.".into())),None)
            }
        }
    };
    let report_markdown = format!(
        "# Reviewed MSI installed-file capture\n\n{summary}\n\n{observed}\n\nRetained project: {}. Guest-agent SHA-256: {pin}. Export the verified directory as a portable candidate; registry, services and external dependencies were not measured.",
        held_project.resolved_path().display()
    );
    Ok((
        phase,
        ResultView {
            outcome,
            live_generic_assessment: false,
            msi_discovery: None,
            msi_capture: locator,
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
