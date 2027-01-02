//! Reviewed MSI capture: reuse the normal MSI preparation and Review/Start.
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
use aiw_runner::WsbMsiCaptureRunReport;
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
    #[serde(default)]
    entry_point: Option<String>,
    #[serde(default)]
    machine_x86_capture: bool,
    #[serde(default)]
    current_user_x86_capture: bool,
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
    match report {
        WsbMsiCaptureRunReport::CompletedCapture(report) => {
            let mut value = serde_json::to_value(report)?;
            value["reportKind"] = json!("completedCapture");
            Ok(value)
        }
        WsbMsiCaptureRunReport::CompletedCurrentUserCapture(report) => {
            let mut value = serde_json::to_value(report)?;
            value["reportKind"] = json!("completedCurrentUserCapture");
            Ok(value)
        }
        WsbMsiCaptureRunReport::CompletedMachineX86Capture(report) => {
            let mut value = serde_json::to_value(report)?;
            value["reportKind"] = json!("completedMachineX86Capture");
            Ok(value)
        }
        WsbMsiCaptureRunReport::CompletedCurrentUserX86Capture(report) => {
            let mut value = serde_json::to_value(report)?;
            value["reportKind"] = json!("completedCurrentUserX86Capture");
            Ok(value)
        }
        WsbMsiCaptureRunReport::UnsuccessfulAttempt(report) => {
            let mut value = json!({
                "reportKind": "unsuccessfulAttempt",
                "runId": report.run_id,
                "outcomeRecorded": report.outcome,
                "recordedCleanupVerified": report.recorded_cleanup_verified,
                "diagnostic": crate::retained_assessments::reviewed_msi_diagnostic(&report),
            });
            if let Some(root) = &report.current_user_capture_root_relative_path {
                value["currentUserCaptureRootRelativePath"] = json!(root);
            }
            if let Some(contract) = &report.machine_x86_capture_contract {
                value["machineX86CaptureContract"] = json!(contract);
            }
            if let Some(contract) = &report.current_user_x86_capture_contract {
                value["currentUserX86CaptureContract"] = json!(contract);
            }
            Ok(value)
        }
    }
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
    if inputs.machine_x86_capture && inputs.current_user_x86_capture {
        bail!("Choose exactly one reviewed MSI capture profile.");
    }
    let source = if inputs.current_user_x86_capture {
        let entry = inputs.entry_point.as_deref().ok_or_else(|| {
            anyhow!("Select a measured executable from the current-user x86 MSI capture.")
        })?;
        aiw_runner::export_verified_current_user_x86_msi_captured_payload(
            workspace.resolved_path(),
            &inputs.run_id,
            &project,
            &inputs.guest_agent_sha256.to_ascii_lowercase(),
            &inputs.receipt_sha256,
            &inputs.evidence_root_hash,
            entry,
            &inputs.destination_parent,
            &inputs.destination_leaf,
        )?
    } else if inputs.machine_x86_capture {
        let entry = inputs.entry_point.as_deref().ok_or_else(|| {
            anyhow!("Select a measured executable from the machine x86 MSI capture.")
        })?;
        aiw_runner::export_verified_machine_x86_msi_captured_payload(
            workspace.resolved_path(),
            &inputs.run_id,
            &project,
            &inputs.guest_agent_sha256.to_ascii_lowercase(),
            &inputs.receipt_sha256,
            &inputs.evidence_root_hash,
            entry,
            &inputs.destination_parent,
            &inputs.destination_leaf,
        )?
    } else if let Some(entry) = &inputs.entry_point {
        aiw_runner::export_verified_current_user_msi_captured_payload(
            workspace.resolved_path(),
            &inputs.run_id,
            &project,
            &inputs.guest_agent_sha256.to_ascii_lowercase(),
            &inputs.receipt_sha256,
            &inputs.evidence_root_hash,
            entry,
            &inputs.destination_parent,
            &inputs.destination_leaf,
        )?
    } else {
        aiw_runner::export_verified_msi_captured_payload(
            workspace.resolved_path(),
            &inputs.run_id,
            &project,
            &inputs.guest_agent_sha256.to_ascii_lowercase(),
            &inputs.receipt_sha256,
            &inputs.evidence_root_hash,
            &inputs.destination_parent,
            &inputs.destination_leaf,
        )?
    };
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
    run_prepared_capture(prepared, &project_path, &pin, &inputs.operator, gate)
}

#[allow(clippy::too_many_arguments)]
pub fn run_new_current_user(
    source: &Path,
    root: &str,
    agent: &Path,
    pin: &str,
    parent: &Path,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    if operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    let pin = pin.to_ascii_lowercase();
    let parent = hold("evidence folder", parent, LocalLocationKind::Directory)?;
    let agent = hold("enrolled guest agent", agent, LocalLocationKind::File)?;
    gate.progress("Measuring the MSI and preparing one current-user installed-file capture.");
    let (prepared, project_path, _) = {
        let source = hold("selected MSI", source, LocalLocationKind::File)?;
        aiw_admin_workflow::msi_replay_package::prepare_new_current_user_capture(
            source.resolved_path(),
            root,
            agent.resolved_path(),
            &pin,
            parent.resolved_path(),
        )?
    };
    run_prepared_capture(prepared, &project_path, &pin, operator, gate)
}

#[allow(clippy::too_many_arguments)]
pub fn run_new_machine_x86(
    source: &Path,
    root: &str,
    agent: &Path,
    pin: &str,
    parent: &Path,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    if operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    let pin = pin.to_ascii_lowercase();
    let parent = hold("evidence folder", parent, LocalLocationKind::Directory)?;
    let agent = hold("enrolled guest agent", agent, LocalLocationKind::File)?;
    gate.progress("Reading the held MSI package's declared platform and preparing one new Program Files (x86) directory capture. Nothing has started.");
    let (prepared, project_path, _) = {
        let source = hold("selected MSI", source, LocalLocationKind::File)?;
        aiw_admin_workflow::msi_replay_package::prepare_new_machine_x86_capture(
            source.resolved_path(),
            root,
            agent.resolved_path(),
            &pin,
            parent.resolved_path(),
        )?
    };
    run_prepared_capture(prepared, &project_path, &pin, operator, gate)
}
#[allow(clippy::too_many_arguments)]
pub fn run_new_current_user_x86(
    source: &Path,
    root: &str,
    agent: &Path,
    pin: &str,
    parent: &Path,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    if operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    let pin = pin.to_ascii_lowercase();
    let parent = hold("evidence folder", parent, LocalLocationKind::Directory)?;
    let agent = hold("enrolled guest agent", agent, LocalLocationKind::File)?;
    gate.progress("Reading the held MSI package declaration and preparing one new ordinary-user LocalAppData Programs capture. Nothing has started.");
    let (prepared, project_path, _) = {
        let source = hold("selected MSI", source, LocalLocationKind::File)?;
        aiw_admin_workflow::msi_replay_package::prepare_new_current_user_x86_capture(
            source.resolved_path(),
            root,
            agent.resolved_path(),
            &pin,
            parent.resolved_path(),
        )?
    };
    run_prepared_capture(prepared, &project_path, &pin, operator, gate)
}
pub(crate) fn run_prepared_capture(
    prepared: aiw_runner::PreparedWsbArtifacts,
    project_path: &Path,
    pin: &str,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    let held_project = hold(
        "generated capture project",
        project_path,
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
    let current_user = scenario.is_current_user_capture();
    let machine_x86 = scenario.machine_x86_capture.is_some();
    let current_user_x86 = scenario.current_user_x86_capture.is_some();
    let recipe = if let Some(contract) = scenario
        .current_user_x86_capture
        .as_ref()
        .or(scenario.machine_x86_capture.as_ref())
    {
        let schema_version = if current_user_x86 {
            "aiw.dev/msi-current-user-x86-capture-review/v0alpha1"
        } else {
            "aiw.dev/msi-machine-x86-capture-review/v0alpha1"
        };
        json!({"schemaVersion":schema_version,"capture":contract,"installerSha256":scenario.application_sha256,"guestAgentSha256":pin,"mappings":prepared.wsb_plan.mappings,"installTimeoutSeconds":scenario.install_timeout_seconds,"maxEntries":aiw_admin_workflow::msi_replay_package::MAX_MSI_CAPTURE_ENTRIES,"maxBytes":aiw_admin_workflow::msi_replay_package::MAX_MSI_CAPTURE_BYTES})
    } else if current_user {
        json!({
            "schemaVersion":"aiw.dev/msi-current-user-capture-review/v0alpha1",
            "installerSha256":scenario.application_sha256,
            "captureRoot":scenario.capture_root_relative_path,
            "guestAgentSha256":pin,
            "mappings":prepared.wsb_plan.mappings,
            "installTimeoutSeconds":scenario.install_timeout_seconds,
            "maxEntries":aiw_admin_workflow::msi_replay_package::MAX_MSI_CAPTURE_ENTRIES,
            "maxBytes":aiw_admin_workflow::msi_replay_package::MAX_MSI_CAPTURE_BYTES,
        })
    } else {
        let selection = scenario
            .reviewed_entry_point
            .as_ref()
            .ok_or_else(|| anyhow!("Prepared review has no measured executable."))?;
        if !scenario.is_reviewed_capture() {
            bail!("Prepared workflow is not a capture.");
        }
        json!({
            "schemaVersion":"aiw.dev/msi-capture-review/v0alpha1",
            "entryPoint":selection.candidate.relative_path,
            "sourceSelection":selection,
            "captureRoot":scenario.capture_root_relative_path,
            "guestAgentSha256":pin,
            "mappings":prepared.wsb_plan.mappings,
            "installTimeoutSeconds":scenario.install_timeout_seconds,
            "maxEntries":aiw_admin_workflow::msi_replay_package::MAX_MSI_CAPTURE_ENTRIES,
            "maxBytes":aiw_admin_workflow::msi_replay_package::MAX_MSI_CAPTURE_BYTES,
        })
    };
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    let review = ApprovalReview {
        run_id: prepared.receipt.run_id,
        evidence_root: workspace.clone(),
        workspace,
        recipe,
        proposed_approval: aiw_orchestrator::ApprovalRecord::for_plan(
            &prepared.run_plan,
            operator.trim(),
            prepared.receipt.created_at,
        )?,
        plan: prepared.run_plan,
    };
    let dispatch = dispatch_with_gate(gate, &review, || {
        gate.progress(if current_user_x86 {
            "Starting the reviewed fixed native MSI client as a fresh ordinary user with no AIW elevation or machine fallback. Capture only the approved LocalAppData Programs folder after normal exit, same-user unmanaged registration and empty owned client job; AIW does not independently launch an installed app."
        } else if machine_x86 {
            "Starting the reviewed fixed machine MSI client quietly in a fresh offline Sandbox. Capture only the reviewed new Program Files (x86) directory after normal exit, fresh machine registration and empty client job; AIW does not separately launch the captured application."
        } else if current_user {
            "Starting the MSI client as a fresh ordinary user without an AIW elevation fallback and capturing the reviewed LocalAppData Programs directory. AIW does not independently launch an installed application; installer service and custom-action behavior beyond the owned client job remains unmeasured."
        } else {
            "Reinstalling the measured MSI in a fresh Sandbox and capturing the reviewed directory. No application will be launched."
        });
        let result = aiw_runner::start_approved_windows_sandbox(
            &review.workspace,
            held_project.resolved_path(),
            &project,
            pin,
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
                pin,
            );
            match (start,report) {
                (Ok(()),Ok(WsbMsiCaptureRunReport::CompletedCapture(report))) if !current_user && !machine_x86 && !current_user_x86 && report.recorded_cleanup_verified=>{
                    let locator=MsiDiscoveryLocator {project:held_project.resolved_path().to_path_buf(),guest_agent_sha256:pin.to_owned(),
                        receipt_sha256:report.receipt_sha256.clone(),evidence_root_hash:report.evidence_root_hash.clone()};
                    (Phase::Completed,ResultOutcome::Verified,"Installed files captured and cleanup verified. No application launched.".into(),
                    format!("Captured directory: {}. Selected executable: {}. Verified archive SHA-256: {}.\n\n{}",
                        report.captured_payload.root_relative_path,report.entrypoint_relative_path,report.captured_payload.archive_sha256,report.limitations.join("\n")),Some(locator))
                }
                (Ok(()),Ok(WsbMsiCaptureRunReport::CompletedCurrentUserCapture(report))) if current_user && !current_user_x86 && report.recorded_cleanup_verified=>{
                    let locator=MsiDiscoveryLocator {project:held_project.resolved_path().to_path_buf(),guest_agent_sha256:pin.to_owned(),
                        receipt_sha256:report.receipt_sha256.clone(),evidence_root_hash:report.evidence_root_hash.clone()};
                    (Phase::Completed,ResultOutcome::Verified,"Current-user MSI installation, captured files and cleanup verified. AIW did not independently launch an installed application.".into(),
                    format!("Captured LocalAppData Programs directory: {}. {} measured x64 executable candidate(s); choose one in Results. Verified archive SHA-256: {}.\n\n{}",
                        report.captured_payload.root_relative_path,report.current_user_capture.candidates.len(),report.captured_payload.archive_sha256,report.limitations.join("\n")),Some(locator))
                }
                (Ok(()),Ok(WsbMsiCaptureRunReport::CompletedMachineX86Capture(report))) if machine_x86 && report.recorded_cleanup_verified=>{
                    let locator=MsiDiscoveryLocator {project:held_project.resolved_path().to_path_buf(),guest_agent_sha256:pin.to_owned(),receipt_sha256:report.receipt_sha256.clone(),evidence_root_hash:report.evidence_root_hash.clone()};
                    (Phase::Completed,ResultOutcome::Verified,"Machine x86 MSI registration, captured files and cleanup verified. AIW did not separately launch a captured app.".into(),
                    format!("Captured Program Files (x86) directory: {}. {} measured x86/x64 executable candidate(s); choose one in Results. Verified archive SHA-256: {}.\n\n{}",report.captured_payload.root_relative_path,report.machine_x86_capture.candidates.len(),report.captured_payload.archive_sha256,report.limitations.join("\n")),Some(locator))
                }
                (Ok(()),Ok(WsbMsiCaptureRunReport::CompletedCurrentUserX86Capture(report))) if current_user_x86 && report.recorded_cleanup_verified=>{
                    let locator=MsiDiscoveryLocator {project:held_project.resolved_path().to_path_buf(),guest_agent_sha256:pin.to_owned(),receipt_sha256:report.receipt_sha256.clone(),evidence_root_hash:report.evidence_root_hash.clone()};
                    (Phase::Completed,ResultOutcome::Verified,"Current-user x86 MSI registration, captured files and cleanup verified. AIW did not independently launch an installed application.".into(),
                    format!("Captured LocalAppData Programs directory: {}. {} measured x86/x64 executable candidate(s); choose one in Results. Verified archive SHA-256: {}.\n\n{}",report.captured_payload.root_relative_path,report.current_user_x86_capture.capture.candidates.len(),report.captured_payload.archive_sha256,report.limitations.join("\n")),Some(locator))
                }
                (start, Ok(WsbMsiCaptureRunReport::UnsuccessfulAttempt(report))) => {
                    let diagnostic = crate::retained_assessments::reviewed_msi_diagnostic(&report)
                        .map(|value| format!("{}: {}", if value.receipt_bound { "Receipt-bound diagnostic" } else { "Unverified guest diagnostic" }, value.summary))
                        .unwrap_or_else(|| "No accepted guest diagnostic.".into());
                    let phase = if report.outcome == aiw_orchestrator::RunOutcome::Cancelled {
                        Phase::Cancelled
                    } else { Phase::Failed };
                    let start_error = start.err().map(|error| format!("\n\nStart detail: {error:#}")).unwrap_or_default();
                    (phase, ResultOutcome::Incomplete,
                      "The capture attempt did not complete successfully. No exportable captured files were accepted.".into(),
                      format!("Recorded outcome: {:?}. Historical cleanup verified: {}.\n\n{diagnostic}{start_error}", report.outcome, report.recorded_cleanup_verified),
                      None)
                }
                (start,report)=>(Phase::Failed,ResultOutcome::Incomplete,"No completed capture with verified cleanup was accepted. Inspect the retained run.".into(),
                    format!("Start detail: {}\n\nReport detail: {}",start.err().map(|e|format!("{e:#}")).unwrap_or_else(||"No start error.".into()),
                    report.err().map(|e|e.to_string()).unwrap_or_else(||"Cleanup was not verified.".into())),None)
            }
        }
    };
    let report_markdown = format!(
        "# Reviewed MSI installed-file capture\n\n{summary}\n\n{observed}\n\nRetained project: {}. Guest-agent SHA-256: {pin}. Only a verified completed capture can be exported as a portable candidate; registry, services and external dependencies were not measured.",
        held_project.resolved_path().display()
    );
    Ok((
        phase,
        ResultView {
            portable_operator_mode: None,
            outcome,
            live_generic_assessment: false,
            msi_discovery: None,
            msi_capture: locator,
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

/// Shared installed-app controls; this entry derives its authority from a verified
/// current-user MSI capture rather than from a machine discovery or EXE capture.
pub fn run_installed_operator(
    inputs: crate::exe_install_capture::InstalledExeOperatorInputs,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    use aiw_admin_workflow::msi_replay_package::{
        InstalledCurrentUserMsiOperatorPrepareInput, prepare_installed_current_user_msi_operator,
    };
    use aiw_runner::WsbCurrentUserMsiInstalledOperatorReport;
    let prior_pin = inputs.guest_agent_sha256.to_ascii_lowercase();
    let fresh_pin = inputs
        .current_guest_agent_sha256
        .as_ref()
        .map(|pin| pin.to_ascii_lowercase());
    let current_agent = match (&inputs.current_guest_agent, &fresh_pin) {
        (Some(path), Some(_)) => Some(hold("replacement enrolled guest-agent file", path, File)?),
        (None, None) => None,
        _ => bail!(
            "Choose both a replacement guest agent and its independently recorded SHA-256, or keep the prior agent."
        ),
    };
    gate.progress("Rechecking the retained current-user MSI, measured executable and capture receipt. Nothing has started.");
    let prepared = {
        let workspace = hold(
            "retained MSI capture workspace",
            &inputs.workspace,
            Directory,
        )?;
        let project = hold("retained MSI capture project", &inputs.project, File)?;
        let project = application_assessment::read_assessment_project(project.resolved_path())?;
        let parent = workspace
            .resolved_path()
            .parent()
            .ok_or_else(|| anyhow!("Retained workspace has no evidence parent."))?;
        let parent = hold(
            "evidence parent for the fresh installed-app test",
            parent,
            Directory,
        )?;
        prepare_installed_current_user_msi_operator(InstalledCurrentUserMsiOperatorPrepareInput {
            workspace: workspace.resolved_path(),
            run_id: &inputs.run_id,
            project: &project,
            guest_agent_sha256: &prior_pin,
            current_guest_agent: current_agent.as_ref().map(|held| held.resolved_path()),
            current_guest_agent_sha256: fresh_pin.as_deref(),
            receipt_sha256: &inputs.receipt_sha256,
            evidence_root_hash: &inputs.evidence_root_hash,
            selected_entrypoint: &inputs.entry_point,
            task: &inputs.task,
            arguments: &inputs.arguments,
            window_wait_seconds: inputs.window_wait_seconds,
            operator_session_seconds: inputs.operator_session_seconds,
            evidence_parent: parent.resolved_path(),
            operator: &inputs.operator,
        })?
    };
    let pin = fresh_pin.as_deref().unwrap_or(&prior_pin);
    let held = hold("generated installed-app project", &prepared.project, File)?;
    let project = application_assessment::read_assessment_project(held.resolved_path())?;
    let review = prepared.review;
    if aiw_orchestrator::project_revision_hash(&project)? != review.plan.project_revision_hash {
        bail!("The generated installed-app project changed before approval.");
    }
    let dispatch = dispatch_with_gate(gate, &review, || {
        gate.progress("Installing the reviewed MSI with a fresh ordinary user in the offline Sandbox. Once the verified installed application window appears, use it in the same ordinary logon and close it normally. AIW does not elevate the client.");
        let result = aiw_runner::start_approved_windows_sandbox(
            &review.workspace,
            held.resolved_path(),
            &project,
            pin,
            1800,
        )?;
        let aiw_runner::WsbApprovedExecution::ImportedMsi(result) = result else {
            bail!("Start returned another workflow kind.");
        };
        if !result.cleanup_complete || result.scenario.current_user_installed_operator.is_none() {
            bail!("Installed-app observations or cleanup not verified.");
        }
        Ok(())
    })?;
    let (phase, outcome, summary, observed, locator) = match dispatch {
        AssessmentDispatch::ApprovalDeclined => (
            Phase::Cancelled,
            ResultOutcome::NotRun,
            "Approval was not recorded. No installer or app ran.".into(),
            String::new(),
            None,
        ),
        AssessmentDispatch::StartDeclined => (
            Phase::Cancelled,
            ResultOutcome::NotRun,
            "Start was not requested. No installer or app ran.".into(),
            String::new(),
            None,
        ),
        AssessmentDispatch::Attempted(start) => {
            match aiw_runner::report_windows_sandbox_current_user_msi_installed_operator(
                &review.workspace,
                &review.run_id,
                &project,
                pin,
            ) {
                Ok(WsbCurrentUserMsiInstalledOperatorReport::CompletedInstalledOperator(
                    report,
                )) if start.is_ok() && report.recorded_cleanup_verified => {
                    let locator = MsiDiscoveryLocator {
                        project: held.resolved_path().to_path_buf(),
                        guest_agent_sha256: pin.to_owned(),
                        receipt_sha256: report.receipt_sha256.clone(),
                        evidence_root_hash: report.evidence_root_hash.clone(),
                    };
                    (Phase::Completed,ResultOutcome::Verified,"Current-user MSI registration, same ordinary-user installed application window, natural exit and cleanup observed. The manual task itself was not independently measured.".into(),installed_operator_summary(&report),Some(locator))
                }
                Ok(WsbCurrentUserMsiInstalledOperatorReport::UnsuccessfulAttempt(report)) => {
                    let diagnostic = crate::retained_assessments::reviewed_msi_diagnostic(&report)
                        .map(|value| {
                            format!(
                                "{}: {}",
                                if value.receipt_bound {
                                    "Receipt-bound diagnostic"
                                } else {
                                    "Unverified guest diagnostic"
                                },
                                value.summary
                            )
                        })
                        .unwrap_or_else(|| "No accepted guest diagnostic.".into());
                    let phase = if report.outcome == aiw_orchestrator::RunOutcome::Cancelled {
                        Phase::Cancelled
                    } else {
                        Phase::Failed
                    };
                    (phase,ResultOutcome::Incomplete,"No fully verified installed-app test was accepted. See historical cleanup and diagnostic.".into(),format!("Recorded outcome: {:?}. Sandbox cleanup verified: {}. {diagnostic}\n\nStart detail: {}",report.outcome,report.recorded_cleanup_verified,start.err().map(|e|format!("{e:#}")).unwrap_or_default()),None)
                }
                report => (
                    Phase::Failed,
                    ResultOutcome::Incomplete,
                    "No matching completed installed-app and cleanup report was accepted.".into(),
                    format!(
                        "Start detail: {}\n\nReport detail: {}",
                        start.err().map(|e| format!("{e:#}")).unwrap_or_default(),
                        report.err().map(|e| e.to_string()).unwrap_or_default()
                    ),
                    None,
                ),
            }
        }
    };
    let report_markdown = format!(
        "# Current-user MSI installed application test\n\n{summary}\n\n{observed}\n\nRetained project: {}. Guest-agent SHA-256: {pin}. No export is produced. MSI service and custom-action behavior beyond the owned client job, other app processes, external dependencies, manual task functionality and effective isolation remain unmeasured.",
        held.resolved_path().display()
    );
    Ok((
        phase,
        ResultView {
            portable_operator_mode: None,
            outcome,
            live_generic_assessment: false,
            msi_discovery: None,
            msi_capture: None,
            msi_installed_operator: locator,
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

pub fn load_installed_operator(
    workspace: &Path,
    run_id: &str,
    project: &Path,
    pin: &str,
) -> Result<Value> {
    use aiw_runner::WsbCurrentUserMsiInstalledOperatorReport;
    let workspace = hold(
        "retained installed-app workspace",
        workspace,
        LocalLocationKind::Directory,
    )?;
    let project = hold(
        "retained installed-app project",
        project,
        LocalLocationKind::File,
    )?;
    let project = application_assessment::read_assessment_project(project.resolved_path())?;
    match aiw_runner::report_windows_sandbox_current_user_msi_installed_operator(
        workspace.resolved_path(),
        run_id,
        &project,
        &pin.to_ascii_lowercase(),
    )? {
        WsbCurrentUserMsiInstalledOperatorReport::CompletedInstalledOperator(report) => {
            let mut value = serde_json::to_value(report)?;
            value["reportKind"] = json!("completedInstalledOperator");
            value["evidenceStatus"] = json!("receiptBound");
            Ok(value)
        }
        WsbCurrentUserMsiInstalledOperatorReport::UnsuccessfulAttempt(report) => Ok(
            json!({"reportKind":"unsuccessfulAttempt","runId":report.run_id,"outcomeRecorded":report.outcome,"recordedCleanupVerified":report.recorded_cleanup_verified,"currentUserInstalledOperatorContract":report.current_user_installed_operator_contract,"diagnostic":crate::retained_assessments::reviewed_msi_diagnostic(&report)}),
        ),
    }
}
fn installed_operator_summary(report: &aiw_runner::WsbMsiAssessmentReport) -> String {
    let observation = report.scenario.current_user_installed_operator.as_ref();
    let discovery = report.scenario.install_discovery.as_ref();
    let contract = report.current_user_installed_operator_contract.as_ref();
    let same_logon = observation
        .zip(discovery)
        .is_some_and(|(observed, discovery)| observed.same_logon_verified(discovery));
    let app = observation.map(|observed| &observed.operator);
    let fact = |verified: bool| {
        if verified {
            "verified"
        } else {
            "unverified or not observed"
        }
    };
    let intel = observation
        .and_then(|o| o.intel_client.as_ref())
        .zip(contract.and_then(|c| c.intel_capture.as_ref().map(|_| &c.operator.selected)));
    let architecture_facts = intel.map(|(client, selected)| format!(" Intel MSI package template {}; measured native {:?} MSI client; measured selected {:?} executable.", client.package_template, client.client_architecture, selected.architecture)).unwrap_or_default();
    format!(
        "Requested executable: {}. Requested task (not independently measured): {}. MSI client exit: {}. Ordinary same-account, session and logon: {}. Installer job empty: {}. Application window: {}. Natural application exit: {}. Application job empty: {}. Temporary ordinary account cleanup: {}. Historical Sandbox cleanup: {}.{}",
        contract
            .map(|c| c.operator.selected.relative_path.as_str())
            .unwrap_or("not recorded"),
        contract
            .map(|c| c.operator.task.as_str())
            .unwrap_or("not recorded"),
        report.scenario.install_exit_code,
        fact(same_logon),
        fact(observation.is_some_and(|o| o.job_empty)),
        fact(app.is_some_and(|a| a.window_observed)),
        app.and_then(|a| a.exit_code)
            .map(|v| v.to_string())
            .unwrap_or_else(|| "not observed".into()),
        fact(app.is_some_and(|a| a.job_empty == Some(true))),
        fact(
            observation.is_some_and(|o| o.account_cleanup.environment_destroyed == Some(true)
                && o.account_cleanup.profile_unloaded == Some(true)
                && o.account_cleanup.account_deleted == Some(true)
                && o.account_cleanup.errors.is_empty())
        ),
        fact(report.recorded_cleanup_verified),
        architecture_facts
    )
}
