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
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    parse_request(path, &bytes)
}
const LIMIT: u64 = 2 * 1024 * 1024;

// The top-level guest dispatch selects the fixed operator request path before
// the generic schema router. This exact decoder is shared with offline
// controls for newly admitted operator contracts; never a generic path.
fn parse_request(path: &Path, bytes: &[u8]) -> Result<OperatorSessionGuestRequest> {
    if !request_path_allowed(path) {
        bail!("operator request path refused");
    }
    if bytes.len() as u64 > LIMIT {
        bail!("operator request exceeds its fixed bound");
    }
    let request: OperatorSessionGuestRequest =
        serde_json::from_slice(bytes).context("strict operator request")?;
    request.validate().map_err(anyhow::Error::msg)?;
    Ok(request)
}
#[cfg(any(windows, test))]
fn checked_output<'a>(
    expected: Option<&aiw_provider_wsb::OperatorArtifactContract>,
    observed: Option<&aiw_provider_wsb::OperatorArtifactContract>,
    output: Option<&'a [u8]>,
    passed: bool,
) -> Result<Option<&'a [u8]>> {
    match (expected, observed, output, passed) {
        (Some(expected), Some(observed), Some(output), true)
            if expected == observed
                && output.len() as u64 == observed.output.size_bytes
                && hex::encode(Sha256::digest(output)) == observed.output.sha256 =>
        {
            Ok(Some(output))
        }
        (None, None, None, _) | (_, None, None, false) => Ok(None),
        _ => bail!("operator output artifact differs from the reviewed contract"),
    }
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
    let (result, artifact_bytes) = aiw_windows_platform::execute_portable_operator_session(request)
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
    // Check the exact reviewed contract independently before writing output
    // to the mapped receipt directory. Failed or legacy runs have no file.
    let artifact = checked_output(
        request.session.operator_artifact.as_ref(),
        result.operator_artifact.as_ref(),
        artifact_bytes.as_deref(),
        result.passed(),
    )?
    .map(|output| {
        let observed = result
            .operator_artifact
            .as_ref()
            .context("missing verified output")?;
        let leaf = aiw_provider_wsb::OPERATOR_ARTIFACT_OUTPUT_FILE;
        let path = output_path(root, leaf)?;
        write_new_raw_bytes(&path, output)?;
        let artifact = completion_artifact(
            &path,
            leaf,
            ArtifactRole::ScenarioResults,
            "application/octet-stream",
        )?;
        if artifact.size_bytes != observed.output.size_bytes
            || artifact.sha256 != observed.output.sha256
        {
            bail!("published operator output differs from the reviewed file");
        }
        Ok(artifact)
    })
    .transpose()?;
    write_new_json(&result_path, &result)?;
    write_new_bytes(&log_path, &bytes)?;
    let mut receipt = WindowsSandboxCompletionReceipt {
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
    if let Some(artifact) = artifact {
        receipt.artifacts.push(artifact);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_operator_decoder_accepts_exact_x86_review_and_refuses_other_routes() {
        use aiw_provider_wsb::{
            assessment::assessment_exe_manifest, operator_session::compile_operator_session,
        };
        let hash = "a".repeat(64);
        let manifest = assessment_exe_manifest(&hash, 3);
        for (architecture, state) in [("x64", false), ("x86", false), ("x64", true), ("x86", true)]
        {
            let mut document = serde_json::json!({
                "schemaVersion":"aiw.dev/v0alpha2", "kind":"AppIsolationProject",
                "metadata":{"name":"wire-control","displayName":"Fixed decoder control","owner":"local"},
                "application":{"type":"exe","path":"payload.exe","sha256":hash,"architecture":architecture,
                    "entryPoints":[{"id":"main","path":"payload.exe","arguments":[]}]},
                "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","allowClipboard":false,
                    "allowHostFileAccess":false,"allowHostRegistryAccess":false,"requireDescendantCoverage":false},
                "candidates":[{"id":"ordinary","type":"unpackagedBaseline","config":{"type":"baseline"}}],
                "scenarios":[{"id":"operator","description":"Decode only","steps":[
                    {"type":"launch","entrypoint":"main","arguments":[]},
                    {"type":"waitForProcess","image":"payload.exe","timeoutSeconds":30},
                    {"type":"waitForUserClose","timeoutSeconds":60},
                    {"type":"expectExitCode","value":0}]}],
                "assertions":{"requireEffectiveBackendMatch":true,"requireTargetTokenEvidence":true,
                    "requireExpectedChildCoverage":false,"requireOfflineCanaryDenied":false,"failOnEvidenceTruncation":true}
            });
            if state {
                document["scenarios"][0]["steps"].as_array_mut().unwrap().insert(3, serde_json::json!({
                    "type":"observeOperatorState", "scope":{"registrySoftwareSubtree":"AIW-X86-Decoder"}
                }));
            }
            let project = serde_json::from_value(document).unwrap();
            let session = compile_operator_session(&project, "operator", &manifest).unwrap();
            let request = OperatorSessionGuestRequest::new(
                "operator",
                "4a0f039f-4bb7-4d14-b1d8-4c9891bc44a3",
                &hash,
                &hash,
                &hash,
                session,
            )
            .unwrap();
            assert_eq!(request.session.state_scope.is_some(), state);
            if architecture == "x86" {
                assert_eq!(
                    request.schema_version,
                    "aiw.dev/portable-operator-session-request/v0alpha7"
                );
            } else if state {
                assert_eq!(
                    request.schema_version,
                    "aiw.dev/portable-operator-session-request/v0alpha5"
                );
            } else {
                assert_eq!(
                    request.schema_version,
                    "aiw.dev/portable-operator-session-request/v0alpha1"
                );
            }
            let bytes = serde_json::to_vec(&request).unwrap();
            assert_eq!(
                parse_request(Path::new(OPERATOR_SESSION_REQUEST_PATH), &bytes).unwrap(),
                request
            );
            assert!(parse_request(Path::new("operator-session-request.json"), &bytes).is_err());
            let mut altered = serde_json::to_value(&request).unwrap();
            altered["schemaVersion"] =
                serde_json::json!("aiw.dev/portable-operator-session-request/unknown");
            assert!(
                parse_request(
                    Path::new(OPERATOR_SESSION_REQUEST_PATH),
                    &serde_json::to_vec(&altered).unwrap()
                )
                .is_err()
            );
        }
    }
    #[test]
    fn checked_output_only_publishes_the_exact_successful_contract() {
        let bytes = b"result\0";
        let contract = aiw_provider_wsb::OperatorArtifactContract {
            input: None,
            output: aiw_provider_wsb::OperatorArtifactFile {
                leaf: "result.bin".into(),
                size_bytes: bytes.len() as u64,
                sha256: hex::encode(Sha256::digest(bytes)),
            },
        };
        let mut wrong = contract.clone();
        wrong.output.leaf = "other.bin".into();
        let expected = Some(&contract);
        let output = Some(bytes.as_slice());
        assert_eq!(
            checked_output(expected, expected, output, true).unwrap(),
            output
        );
        assert!(checked_output(expected, Some(&wrong), output, true).is_err());
        assert!(checked_output(expected, expected, Some(b"wrong!\0"), true).is_err());
        assert!(checked_output(expected, expected, output, false).is_err());
        assert!(checked_output(expected, None, None, true).is_err());
        assert!(checked_output(None, expected, output, true).is_err());
        assert_eq!(checked_output(expected, None, None, false).unwrap(), None);
        assert_eq!(checked_output(None, None, None, true).unwrap(), None);
    }
}
