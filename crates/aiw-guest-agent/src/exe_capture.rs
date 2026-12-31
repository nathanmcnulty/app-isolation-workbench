//! Exact reviewed EXE installer capture request on the existing interactive
//! guest route. No SYSTEM collector fallback or arbitrary request path.
use super::*;
#[cfg(windows)]
use aiw_provider_wsb::exe_install_capture::EXE_INSTALL_CAPTURE_EVENT;
use aiw_provider_wsb::exe_install_capture::{
    EXE_INSTALL_CAPTURE_REQUEST_PATH, ExeInstallCaptureGuestRequest,
    MAX_EXE_INSTALL_CAPTURE_REQUEST_BYTES,
};

pub(super) fn request_path_allowed(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|p| p.eq_ignore_ascii_case(EXE_INSTALL_CAPTURE_REQUEST_PATH))
}
pub(super) fn read_request_bytes(path: &Path) -> Result<Vec<u8>> {
    if !request_path_allowed(path) {
        bail!("EXE installer capture request path refused");
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || has_reparse_point(&metadata) {
        bail!("EXE capture request must be an ordinary file");
    }
    // 16,000 reviewed UTF-16 argument units may expand to six-byte JSON
    // escapes. Preserve the exact bounded contract, not a guessed argv limit.
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_EXE_INSTALL_CAPTURE_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn parse_request(path: &Path, bytes: &[u8]) -> Result<ExeInstallCaptureGuestRequest> {
    if !request_path_allowed(path) {
        bail!("EXE installer capture request path refused");
    }
    if bytes.len() as u64 > MAX_EXE_INSTALL_CAPTURE_REQUEST_BYTES {
        bail!("EXE installer capture request exceeds its fixed bound");
    }
    let request: ExeInstallCaptureGuestRequest =
        serde_json::from_slice(bytes).context("strict EXE capture request")?;
    request.validate().map_err(anyhow::Error::msg)?;
    Ok(request)
}

#[cfg(windows)]
pub(super) fn execute(request: &ExeInstallCaptureGuestRequest) -> Result<()> {
    let outcome = execute_owned(request);
    if let Err(error) = &outcome {
        let root = Path::new(r"C:\AIW\Output");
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
fn execute_owned(request: &ExeInstallCaptureGuestRequest) -> Result<()> {
    request.validate().map_err(anyhow::Error::msg)?;
    if hash_file(&std::env::current_exe()?)? != request.agent_sha256 {
        bail!("guest agent identity differs");
    }
    let root = Path::new(r"C:\AIW\Output");
    ensure_output_root(root)?;
    let (result, archive) =
        aiw_windows_platform::execute_exe_install_capture(request).map_err(anyhow::Error::msg)?;
    result.validate_for(request).map_err(anyhow::Error::msg)?;
    ensure_output_root(root)?;
    let mut evidence = EvidenceLog::new();
    evidence.append(EvidenceEvent {
        observed_utc: "guest-agent-time-not-trusted".into(),
        kind: EXE_INSTALL_CAPTURE_EVENT.into(),
        source: "aiw-guest-agent".into(),
        payload: serde_json::to_value(&result)?,
    })?;
    let evidence_root_hash = evidence.manifest()?.root_hash;
    let evidence_data = evidence_bytes(&evidence)?;
    let result_data = serde_json::to_vec(&result)?;
    if result_data.len() as u64 + 1 > aiw_provider_wsb::MAX_INSTALLED_CAPTURE_RESULT_BYTES
        || evidence_data.len() as u64 + 1 > aiw_provider_wsb::MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES
    {
        bail!("bounded EXE capture result/evidence exceeded");
    }
    // Keep the mapped create-new output handle through receipt-last. Same
    // proven MSI capture byte transport; FileIdInfo is not required on WSB's
    // mapped output, but native local source custody and host ZIP checks are.
    let mut held_output = None;
    let artifact = match (
        result.captured_payload.as_ref(),
        archive.as_ref(),
        result.passed(),
    ) {
        (Some(payload), Some(archive), true) => {
            let source = archive.observation();
            if source.size_bytes != payload.archive_size_bytes
                || source.sha256 != payload.archive_sha256
            {
                bail!("captured archive differs from measured result");
            }
            let mut output = open_new_capture_output(&output_path(
                root,
                aiw_provider_wsb::INSTALLED_CAPTURE_ARCHIVE_LEAF,
            )?)?;
            archive.copy_to(&mut output)?;
            let artifact = measure_capture_output(
                &mut output,
                payload.archive_size_bytes,
                &payload.archive_sha256,
            )?;
            archive.revalidate()?;
            held_output = Some(output);
            Some(artifact)
        }
        (None, None, false) => None,
        (None, None, true)
            if request.capture.is_installed_operator()
                || request.capture.scope.is_location_discovery() =>
        {
            None
        }
        _ => bail!("EXE capture result/archive status differs"),
    };
    let result_path = root.join("scenario-result.json");
    let evidence_path = root.join("evidence.jsonl");
    write_new_bytes(&result_path, &result_data)?;
    write_new_bytes(&evidence_path, &evidence_data)?;
    let mut artifacts = vec![
        completion_artifact(
            &result_path,
            "scenario-result.json",
            ArtifactRole::ScenarioResults,
            "application/json",
        )?,
        completion_artifact(
            &evidence_path,
            "evidence.jsonl",
            ArtifactRole::EvidenceLog,
            "application/x-ndjson",
        )?,
    ];
    if let Some(artifact) = artifact {
        artifacts.push(artifact);
    }
    let receipt = WindowsSandboxCompletionReceipt {
        schema_version: WINDOWS_SANDBOX_COMPLETION_RECEIPT_SCHEMA_VERSION.into(),
        run_id: request.run_id.clone(),
        sandbox_id: request.sandbox_id.clone(),
        config_sha256: request.config_sha256.clone(),
        request_sha256: request.request_sha256.clone(),
        agent_sha256: request.agent_sha256.clone(),
        status: if result.passed() {
            CompletionStatus::Succeeded
        } else {
            CompletionStatus::Failed
        },
        exit_code: if result.passed() { 0 } else { 1 },
        evidence_root_hash,
        artifacts,
    };
    write_receipt_last(&root.join("completion.json"), &receipt)?;
    drop(held_output);
    if !result.passed() {
        bail!("EXE installer capture not fully observed; see retained result");
    }
    Ok(())
}
#[cfg(not(windows))]
pub(super) fn execute(_: &ExeInstallCaptureGuestRequest) -> Result<()> {
    bail!("EXE installer capture requires the disposable interactive Windows Sandbox");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exe_capture_accepts_only_its_fixed_request_path() {
        assert!(request_path_allowed(Path::new(
            EXE_INSTALL_CAPTURE_REQUEST_PATH
        )));
        assert!(!request_path_allowed(Path::new(
            "exe-install-capture-request.json"
        )));
        assert!(!request_path_allowed(Path::new(
            r"C:\AIW\Tools\operator-session-request.json"
        )));
        assert!(read_request_bytes(Path::new("exe-install-capture-request.json")).is_err());
    }
}
