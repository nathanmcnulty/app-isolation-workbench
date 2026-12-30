//! Reviewed MSI capture uses the shared installed-payload archive and materialization authority.
use super::*;
#[cfg(windows)]
pub(crate) use crate::installed_payload::hold_capture_output;
pub(crate) use crate::installed_payload::verify_output;
#[cfg(windows)]
use crate::installed_payload::{held_capture_archive_reader, materialize_capture, rejected};
use aiw_provider_wsb::MsiCapturedPayload;

/// The same bound terminal report is available on failure. Only a completed
/// capture carries the receipt/evidence locator of an exportable archive.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(tag = "reportKind", content = "report", rename_all = "camelCase")]
pub enum WsbMsiCaptureRunReport {
    CompletedCapture(Box<WsbMsiCapturedPayloadReport>),
    UnsuccessfulAttempt(Box<WsbMsiUnsuccessfulReport>),
}
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WsbMsiCapturedPayloadReport {
    pub run_id: String,
    pub installer_sha256: String,
    pub project_revision_sha256: String,
    pub receipt_sha256: String,
    pub evidence_root_hash: String,
    pub recorded_cleanup_verified: bool,
    pub discovery: aiw_provider_wsb::MsiInstallDiscovery,
    pub captured_payload: MsiCapturedPayload,
    pub reviewed_entry_point: aiw_provider_wsb::MsiReviewedEntryPoint,
    pub entrypoint_relative_path: String,
    pub limitations: Vec<String>,
}
pub type WsbMsiCapturedSource = crate::installed_payload::WsbInstalledPayloadSource;

#[cfg(windows)]
pub fn report_windows_sandbox_msi_capture(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
) -> Result<WsbMsiCaptureRunReport, RunnerError> {
    let report = match assessment_report::report_windows_sandbox_msi_run_bound(
        root,
        run_id,
        project,
        expected_agent,
        assessment_report::MsiRunReportScope::ReviewedCapture,
    )? {
        WsbMsiRunReport::CompletedAssessment(report) => report,
        WsbMsiRunReport::UnsuccessfulAttempt(report) => {
            return Ok(WsbMsiCaptureRunReport::UnsuccessfulAttempt(report));
        }
        WsbMsiRunReport::InteractiveSession(_) => {
            return Err(rejected("reviewed capture returned an interactive session"));
        }
    };
    let captured_payload = report
        .scenario
        .captured_payload
        .clone()
        .ok_or_else(|| rejected("capture absent"))?;
    let reviewed_entry_point = report
        .capture_reviewed_entry_point
        .clone()
        .ok_or_else(|| rejected("reviewed entry absent"))?;
    let entrypoint_relative_path = aiw_provider_wsb::capture_entry_relative(
        &captured_payload.root_relative_path,
        &reviewed_entry_point.candidate.relative_path,
    )
    .ok_or_else(|| rejected("reviewed entry outside captured subtree"))?;
    let discovery = report
        .scenario
        .install_discovery
        .clone()
        .ok_or_else(|| rejected("fresh registration absent"))?;
    Ok(WsbMsiCaptureRunReport::CompletedCapture(Box::new(WsbMsiCapturedPayloadReport{
        run_id:report.run_id,installer_sha256:report.scenario.installer_sha256,
        project_revision_sha256:report.project_revision_sha256,receipt_sha256:report.receipt_sha256,
        evidence_root_hash:report.evidence_root_hash,recorded_cleanup_verified:report.recorded_cleanup_verified,
        captured_payload,reviewed_entry_point,entrypoint_relative_path,discovery,
        limitations:vec!["Only the reviewed Program Files subtree was captured; registry, services, drivers, shared files, profile data and external dependencies are unmeasured.".into(),
            "The captured files were not launched. Reassess the folder as a portable candidate; no conversion or isolation claim.".into()],
    })))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn export_verified_msi_captured_payload(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
    expected_receipt_sha256: &str,
    expected_evidence_root_hash: &str,
    destination_parent: &Path,
    destination_leaf: &str,
) -> Result<WsbMsiCapturedSource, RunnerError> {
    use aiw_windows_platform::HeldRunWorkspace;
    // Hold all output objects through report verification and extraction. The
    // report rederives the exact approved capture and committed result.
    let (_, receipt) = preparation::open_preparation_receipt(root)
        .map_err(|error| rejected(format!("open retained preparation: {error}")))?;
    let held = HeldRunWorkspace::reopen_bound(&receipt.workspace)
        .map_err(|error| rejected(format!("reopen retained workspace: {error}")))?;
    if !same_windows_path(
        root.canonicalize()
            .map_err(|error| rejected(format!("canonicalize retained root: {error}")))?,
        held.root_path(),
    ) {
        return Err(rejected("retained root differs from the bound workspace"));
    }
    let custody = hold_capture_output(&held.output_path())
        .map_err(|error| rejected(format!("hold verified output: {error}")))?;
    let WsbMsiCaptureRunReport::CompletedCapture(report) =
        report_windows_sandbox_msi_capture(root, run_id, project, expected_agent)
            .map_err(|error| rejected(format!("reopen verified captured report: {error}")))?
    else {
        return Err(rejected("unsuccessful capture cannot be exported"));
    };
    if !report.recorded_cleanup_verified
        || report.receipt_sha256 != expected_receipt_sha256
        || report.evidence_root_hash != expected_evidence_root_hash
    {
        return Err(RunnerError::ApprovalBinding);
    }
    // The archive is a guest-created mapped output, not a host-created fixed
    // workspace child. Windows can give it a generated 8.3 alias even though
    // the exact approved long leaf is present. Reuse the native ordinary-file
    // custody already held across the accepted report instead of reopening
    // it through a different fixed-child policy. The shared fixed-child API
    // still refuses aliases elsewhere.
    let archive = custody
        .last()
        .ok_or_else(|| rejected("held archive absent"))?;
    let archive_reader = held_capture_archive_reader(
        archive,
        &held.output_path(),
        &held.evidence().output.volume_serial_number,
        &report.captured_payload,
    )?;
    let source = materialize_capture(
        archive_reader,
        &report.captured_payload,
        held.root_path(),
        destination_parent,
        destination_leaf,
    )?;
    let manifest = source.manifest();
    source.revalidate().map_err(rejected)?;
    held.revalidate()
        .map_err(|error| rejected(format!("revalidate capture workspace: {error}")))?;

    for file in custody {
        file.revalidate()
            .map_err(|error| rejected(format!("revalidate held output: {error}")))?;
    }
    Ok(WsbMsiCapturedSource {
        source_path: source.authority().root_identity.final_path.clone(),
        manifest_sha256: manifest.manifest_sha256.clone(),
        entrypoint_relative_path: report.entrypoint_relative_path,
        source_run_id: report.run_id,
        source_receipt_sha256: report.receipt_sha256,
        source_evidence_root_hash: report.evidence_root_hash,
        entry_count: manifest.entries.len(),
        total_size_bytes: manifest.total_size_bytes,
    })
}
