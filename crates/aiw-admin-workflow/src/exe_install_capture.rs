//! Guided authoring for a reviewed EXE installer. Use the existing protected
//! EXE intake and prepared Sandbox plan, rather than a special runner.
use super::*;
pub use aiw_provider_wsb::exe_install_capture::ExeInstallCaptureScope;
use aiw_provider_wsb::exe_install_capture::compile_exe_install_capture_with_scope;
use aiw_windows_platform::CreatedWorkspaceDirectory;

pub struct PreparedExeInstallCapture {
    pub review: ApprovalReview,
    pub project: PathBuf,
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_new_exe_install_capture(
    source: &Path,
    arguments: &[String],
    root_relative_path: &str,
    timeout_seconds: u32,
    scope: ExeInstallCaptureScope,
    agent: &Path,
    agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
) -> Result<PreparedExeInstallCapture> {
    if operator.trim().is_empty() || !valid_sha256(agent_sha256) {
        bail!("Enter the operator identity and independently enrolled guest-agent SHA-256.");
    }
    let source_held = aiw_runner::hold_exe_install_capture_source(source)?;
    let observed = source_held.observation();
    let identity =
        aiw_windows_platform::inspect_windows_sandbox_static().map_err(anyhow::Error::msg)?;
    let description = if scope.is_current_user() {
        "Install as a fresh ordinary user in an offline Sandbox and capture one new LocalAppData\\Programs directory; no separate AIW application launch."
    } else {
        "Install in a fresh Sandbox and capture one new Program Files directory; no separate AIW application launch."
    };
    let project: Project = serde_json::from_value(serde_json::json!({
        "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
        "metadata":{"name":"exe-install-capture","displayName":"EXE installed-file capture","owner":"workbench"},
        "application":{"type":"exe","path":"payload.exe","sha256":observed.sha256,"architecture":"x64","silentArguments":arguments},
        "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","requireDescendantCoverage":false},
        "executionProviders":[{"type":"windowsSandbox","id":"sandbox","version":identity.package.version,"executableSha256":identity.provider.sha256}],
        "candidates":[{"type":"isolationSession","id":"sandbox","config":{"type":"windowsSandbox","providerId":"sandbox","network":"blocked"}}],
        "scenarios":[{"id":"capture","description":description,"required":true,"steps":[{"type":"install"}]}]
    }))?;
    compile_exe_install_capture_with_scope(
        &project,
        "capture",
        observed.size_bytes,
        root_relative_path,
        timeout_seconds,
        scope,
    )
    .map_err(anyhow::Error::msg)?;
    aiw_runner::preflight_windows_sandbox_guest_agent(agent, agent_sha256)?;
    let run_id = format!("exe-capture-{}", nonce());
    let root = CreatedWorkspaceDirectory::create_protected(evidence_parent, &run_id)?;
    let evidence_root = root.final_path().to_path_buf();
    let project_path = evidence_root.join("project.json");
    {
        let mut file = root.create_file_new("project.json")?;
        serde_json::to_writer_pretty(file.as_file_mut(), &project)?;
        file.as_file_mut().sync_all()?;
    }
    root.revalidate()?;
    drop(root);
    let prepared = aiw_runner::prepare_windows_sandbox_exe_install_capture(
        &evidence_root,
        &run_id,
        &project,
        agent,
        agent_sha256,
        &now_rfc3339(),
        aiw_runner::WsbExeInstallCapturePreparationInput {
            source,
            scenario_id: "capture",
            root_relative_path,
            timeout_seconds,
            scope,
        },
    )?;
    source_held.revalidate()?;
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    aiw_runner::import_windows_sandbox_preparation(
        &workspace,
        &project,
        agent_sha256,
        &now_rfc3339(),
    )?;
    let capture = &prepared
        .receipt
        .exe_install_capture
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared EXE capture is missing."))?
        .compiled;
    let recipe = serde_json::json!({
        "schemaVersion":"aiw.dev/exe-install-capture-review/v0alpha1",
        "capture":capture,"guestAgentSha256":agent_sha256,
        "downloadMetadataArchived":!source_held.observation().download_metadata.is_empty(),
        "maxEntries":aiw_provider_wsb::MAX_INSTALLED_CAPTURE_ENTRIES,
        "maxBytes":aiw_provider_wsb::MAX_INSTALLED_CAPTURE_BYTES,
        "mappings":prepared.wsb_plan.mappings,
    });
    let review = ApprovalReview {
        run_id,
        workspace,
        evidence_root,
        recipe,
        proposed_approval: ApprovalRecord::for_plan(
            &prepared.run_plan,
            operator.trim(),
            prepared.receipt.created_at,
        )?,
        plan: prepared.run_plan,
    };
    Ok(PreparedExeInstallCapture {
        review,
        project: project_path,
    })
}
