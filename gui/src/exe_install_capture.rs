//! Desktop EXE installer capture: one normal prepared Review and Start.
use crate::{
    Phase, ResultOutcome, ResultView, RetainedInstallerLocator,
    application_assessment::{AssessmentDispatch, dispatch_with_gate},
    msi_launch::hold,
    results::LocalLocationKind,
};
use aiw_admin_workflow::{
    ApprovalGate, application_assessment,
    exe_install_capture::{ExeInstallCaptureScope, prepare_new_exe_install_capture},
};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExeInstallCaptureInputs {
    source: PathBuf,
    arguments: Vec<String>,
    root_relative_path: String,
    timeout_seconds: u32,
    #[serde(default)]
    scope: ExeInstallCaptureScope,
    guest_agent: PathBuf,
    guest_agent_sha256: String,
    evidence_parent: PathBuf,
    operator: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExeInstallCaptureExportInputs {
    workspace: PathBuf,
    run_id: String,
    project: PathBuf,
    guest_agent_sha256: String,
    receipt_sha256: String,
    evidence_root_hash: String,
    entry_point: String,
    destination_parent: PathBuf,
    destination_leaf: String,
}

pub fn run(
    inputs: ExeInstallCaptureInputs,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    let pin = inputs.guest_agent_sha256.to_ascii_lowercase();
    gate.progress(
        "Measuring EXE installer and preparing the offline capture plan. Nothing has started.",
    );
    let prepared = {
        let source = hold("EXE installer", &inputs.source, File)?;
        let agent = hold("enrolled guest agent", &inputs.guest_agent, File)?;
        let evidence = hold("evidence parent", &inputs.evidence_parent, Directory)?;
        prepare_new_exe_install_capture(
            source.resolved_path(),
            &inputs.arguments,
            &inputs.root_relative_path,
            inputs.timeout_seconds,
            inputs.scope,
            agent.resolved_path(),
            &pin,
            evidence.resolved_path(),
            &inputs.operator,
        )?
    };
    let held = hold("generated capture project", &prepared.project, File)?;
    let project = application_assessment::read_assessment_project(held.resolved_path())?;
    let review = prepared.review;
    let dispatch = dispatch_with_gate(gate, &review, || {
        gate.progress(if inputs.scope.is_current_user() {
            "Install the reviewed EXE as the fresh ordinary user in the disposable Sandbox. Use its UI if needed; do not elevate or open the installed app. Close normally before the deadline."
        } else {
            "Install the reviewed EXE in the disposable Sandbox; use the installer if interactive, and close it normally before the deadline. Do not open the installed app."
        });
        let result = aiw_runner::start_approved_windows_sandbox(
            &review.workspace,
            held.resolved_path(),
            &project,
            &pin,
            1200,
        )?;
        let aiw_runner::WsbApprovedExecution::ExeInstallCapture(result) = result else {
            bail!("Start returned another workflow kind.");
        };
        if !result.lifecycle.cleanup_complete || !result.observation.passed() {
            bail!("Installer capture or cleanup did not complete.");
        }
        Ok(())
    })?;
    let (phase,outcome,summary,observed,locator)=match dispatch{
        AssessmentDispatch::ApprovalDeclined=>(Phase::Cancelled,ResultOutcome::NotRun,"Approval was not recorded. No installer ran.".into(),String::new(),None),
        AssessmentDispatch::StartDeclined=>(Phase::Cancelled,ResultOutcome::NotRun,"Start was not requested. No installer ran.".into(),String::new(),None),
        AssessmentDispatch::Attempted(start)=>{
            match aiw_runner::report_windows_sandbox_exe_install_capture(&review.workspace,&review.run_id,&project,&pin){
                Ok(report)=>{
                    let verified=start.is_ok() && report.recorded_cleanup_verified==Some(true) && report.observation.as_ref().is_some_and(|o|o.passed());
                    let locator=match (&report.receipt_sha256,&report.evidence_root_hash){
                        (Some(receipt),Some(root))=>Some(RetainedInstallerLocator{project:held.resolved_path().to_path_buf(),guest_agent_sha256:pin.clone(),
                            receipt_sha256:receipt.clone(),evidence_root_hash:root.clone()}),
                        _=>None,
                    };
                    let observed = capture_summary(&report);
                    if verified && locator.is_some(){
                        (Phase::Completed,ResultOutcome::Verified,"Installed files captured and cleanup verified. Choose a measured executable to export the portable candidate.".into(),observed,locator)
                    }else {
                        let phase=if report.recorded_outcome==Some(aiw_orchestrator::RunOutcome::Cancelled){Phase::Cancelled}else{Phase::Failed};
                        (phase,ResultOutcome::Incomplete,"Installer capture did not complete with verified cleanup. No exportable capture accepted.".into(),observed,None)
                    }
                }
                Err(error)=>(Phase::Failed,ResultOutcome::Incomplete,"No completed capture with verified cleanup was accepted. Inspect the retained run.".into(),
                    format!("Start detail: {}\n\nReport detail: {error}",start.err().map(|e|format!("{e:#}")).unwrap_or_else(||"No start error.".into())),None),
            }
        }
    };
    let report_markdown = format!(
        "# EXE installed-file capture\n\n{summary}\n\n{observed}\n\nRetained project: {}. Guest-agent SHA-256: {pin}. AIW does not separately launch installed applications; installer child behavior beyond owned-job completion and compatibility/isolation are unmeasured.",
        held.resolved_path().display()
    );
    Ok((
        phase,
        ResultView {
            outcome,
            portable_operator_mode: None,
            msi_discovery: None,
            msi_capture: None,
            exe_install_capture: locator,
            live_generic_assessment: false,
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

fn capture_summary(report: &aiw_runner::WsbExeInstallCaptureReport) -> String {
    let cleanup = if report.recorded_cleanup_verified == Some(true) {
        "Verified"
    } else {
        "Not verified"
    };
    let requested_scope = if report.requested_scope.is_current_user() {
        "Requested: for this user, below the fresh ordinary user’s LocalAppData\\Programs."
    } else {
        "Requested: for everyone, below Program Files."
    };
    let observation = match &report.observation {
        Some(o) => {
            let mut result = format!(
                "Installer root exit: {}. Owned job empty: {}. Historical cleanup: {cleanup}.",
                o.exit_code
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "not observed".into()),
                o.job_empty
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unmeasured".into())
            );
            if let Some(process) = &o.process {
                result.push_str(&format!("\n\nObserved installer root: {:?} integrity; elevated: {}. Process session: {}.", process.token.integrity.level, process.token.is_elevated, process.process_session_id));
            }
            if report.requested_scope.is_current_user() {
                if let Some(context) = &o.standard_context {
                    result.push_str(&format!("\n\nObserved fresh user profile: {}; local app data: {}; administrators enabled: {}.", context.profile_path, context.local_app_data, context.administrators_enabled));
                } else {
                    result.push_str("\n\nFresh ordinary-user context not recorded.");
                }
                if let Some(account) = &o.account_cleanup {
                    let fact = |value: Option<bool>| match value {
                        Some(true) => "verified",
                        Some(false) => "not verified",
                        None => "not recorded",
                    };
                    result.push_str(&format!("\n\nTemporary user cleanup: environment destroyed {}; profile unloaded {}; account deleted {}.", fact(account.environment_destroyed), fact(account.profile_unloaded), fact(account.account_deleted)));
                    if !account.errors.is_empty() {
                        result.push_str(&format!(
                            " Cleanup diagnostics: {}",
                            account.errors.join("; ")
                        ));
                    }
                } else {
                    result.push_str("\n\nTemporary user cleanup not recorded.");
                }
            }
            if let Some(payload) = &o.captured_payload {
                format!(
                    "{result}\n\nCaptured {} entries ({} bytes). Archive: {} bytes, SHA-256 {}. {} measured executable candidates.",
                    payload.manifest.entries.len(),
                    payload.manifest.total_size_bytes,
                    payload.archive_size_bytes,
                    payload.archive_sha256,
                    o.candidates.len()
                )
            } else {
                format!(
                    "{result}\n\n{}",
                    o.error
                        .as_deref()
                        .unwrap_or("No exportable capture accepted.")
                )
            }
        }
        None => format!(
            "No accepted installer observation. Historical cleanup: {cleanup}. Evidence: {}.",
            report.evidence_status
        ),
    };
    format!(
        "{requested_scope}\n\n{observation}\n\n{}",
        report.limitations.join("\n")
    )
}
pub fn load(workspace: &Path, run_id: &str, project: &Path, pin: &str) -> Result<Value> {
    let workspace = hold(
        "retained capture workspace",
        workspace,
        LocalLocationKind::Directory,
    )?;
    let project = hold("retained capture project", project, LocalLocationKind::File)?;
    let project = application_assessment::read_assessment_project(project.resolved_path())?;
    Ok(serde_json::to_value(
        aiw_runner::report_windows_sandbox_exe_install_capture(
            workspace.resolved_path(),
            run_id,
            &project,
            &pin.to_ascii_lowercase(),
        )?,
    )?)
}
pub fn export(inputs: ExeInstallCaptureExportInputs) -> Result<Value> {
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
    Ok(serde_json::to_value(
        aiw_runner::export_verified_exe_captured_payload(
            workspace.resolved_path(),
            &inputs.run_id,
            &project,
            &inputs.guest_agent_sha256.to_ascii_lowercase(),
            &inputs.receipt_sha256,
            &inputs.evidence_root_hash,
            &inputs.entry_point,
            &inputs.destination_parent,
            &inputs.destination_leaf,
        )?,
    )?)
}
