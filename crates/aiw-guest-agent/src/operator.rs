//! Closed portable operator guest request using the existing interactive
//! completion channel. Never routes through the SYSTEM0 CLI collector.
use super::*;
use aiw_provider_wsb::operator_execution::{
    OPERATOR_SESSION_EVENT, OPERATOR_SESSION_REQUEST_PATH, OperatorSessionGuestRequest,
};

pub(super) fn request_path_allowed(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|p| p.eq_ignore_ascii_case(OPERATOR_SESSION_REQUEST_PATH))
}
pub(super) fn read_request(path: &Path) -> Result<OperatorSessionGuestRequest> {
    if !request_path_allowed(path) {
        bail!("operator request path refused");
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || has_reparse_point(&metadata) {
        bail!("operator request must be an ordinary file");
    }
    let mut bytes = Vec::new();
    const LIMIT: u64 = 2 * 1024 * 1024;
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        bail!("operator request exceeds its fixed bound");
    }
    let request: OperatorSessionGuestRequest =
        serde_json::from_slice(&bytes).context("strict operator request")?;
    request.validate().map_err(anyhow::Error::msg)?;
    Ok(request)
}
#[cfg(windows)]
pub(super) fn execute(request: &OperatorSessionGuestRequest) -> Result<()> {
    let outcome = execute_owned(request);
    if let Err(error) = &outcome {
        let root = Path::new(r"C:\AIW\Output");
        // Only a prepublication failure is a diagnostic. Never append another
        // file to an already completed receipt or adopt a redirected root.
        if fs::symlink_metadata(root)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink() && !has_reparse_point(&m))
            && fs::symlink_metadata(root.join("completion.json"))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            let _ = write_new_json(
                &root.join("guest-failure.json"),
                &GuestFailureDiagnostic {
                    schema_version: "aiw.dev/wsb-guest-failure/v0alpha1",
                    code: "AIW_GUEST_AGENT_FAILED",
                    summary: bounded_diagnostic(&format!("{error:#}")),
                },
            );
        }
    }
    outcome
}
#[cfg(windows)]
fn execute_owned(request: &OperatorSessionGuestRequest) -> Result<()> {
    request.validate().map_err(anyhow::Error::msg)?;
    if hash_file(&std::env::current_exe()?)? != request.agent_sha256 {
        bail!("guest agent identity differs");
    }
    let root = Path::new(r"C:\AIW\Output");
    ensure_output_root(root)?;
    let result = aiw_windows_platform::execute_portable_operator_session(request)
        .map_err(anyhow::Error::msg)?;
    result.validate_for(request).map_err(anyhow::Error::msg)?;
    let status = if result.passed() {
        CompletionStatus::Succeeded
    } else {
        CompletionStatus::Failed
    };
    // The receipt-bound operator channel must never adopt files created
    // while the application was running. This is not signedCollector proof.
    ensure_output_root(root)?;
    let mut evidence = EvidenceLog::new();
    evidence.append(EvidenceEvent {
        observed_utc: "guest-agent-time-not-trusted".into(),
        kind: OPERATOR_SESSION_EVENT.into(),
        source: "aiw-guest-agent".into(),
        payload: serde_json::to_value(&result)?,
    })?;
    let hash = evidence.manifest()?.root_hash;
    let bytes = evidence_bytes(&evidence)?;
    let result_path = root.join("operator-session-result.json");
    let log_path = root.join("evidence.jsonl");
    write_new_json(&result_path, &result)?;
    write_new_bytes(&log_path, &bytes)?;
    let receipt = WindowsSandboxCompletionReceipt {
        schema_version: WINDOWS_SANDBOX_COMPLETION_RECEIPT_SCHEMA_VERSION.into(),
        run_id: request.run_id.clone(),
        sandbox_id: request.sandbox_id.clone(),
        config_sha256: request.config_sha256.clone(),
        request_sha256: request.request_sha256.clone(),
        agent_sha256: request.agent_sha256.clone(),
        status,
        exit_code: if result.passed() { 0 } else { 1 },
        evidence_root_hash: hash,
        artifacts: vec![
            completion_artifact(
                &result_path,
                "operator-session-result.json",
                ArtifactRole::ScenarioResults,
                "application/json",
            )?,
            completion_artifact(
                &log_path,
                "evidence.jsonl",
                ArtifactRole::EvidenceLog,
                "application/x-ndjson",
            )?,
        ],
    };
    write_new_json(&root.join("completion.json"), &receipt)?;
    if !result.passed() {
        bail!("operator session not fully observed; see retained result");
    }
    Ok(())
}
#[cfg(not(windows))]
pub(super) fn execute(_: &OperatorSessionGuestRequest) -> Result<()> {
    bail!("visible operator session requires the disposable Windows Sandbox");
}
