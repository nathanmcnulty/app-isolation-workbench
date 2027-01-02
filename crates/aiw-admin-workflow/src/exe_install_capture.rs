//! Guided authoring for a reviewed EXE installer. Use the existing protected
//! EXE intake and prepared Sandbox plan, rather than a special runner.
use super::*;
use aiw_provider_wsb::exe_install_capture::compile_exe_install_capture_with_state;
pub use aiw_provider_wsb::exe_install_capture::{ExeInstallCaptureScope, InstalledLocationAnchor};
use aiw_windows_platform::CreatedWorkspaceDirectory;

pub struct PreparedExeInstallCapture {
    pub review: ApprovalReview,
    pub project: PathBuf,
    pub scope: ExeInstallCaptureScope,
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_new_exe_install_capture(
    source: &Path,
    arguments: &[String],
    root_relative_path: &str,
    timeout_seconds: u32,
    scope: ExeInstallCaptureScope,
    installation_state_scope: Option<aiw_schema::OperatorStateScope>,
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
    // New legacy-install destination is an explicit capture profile, not an
    // architecture guess from the folder or from the installed payload.
    let discovery = scope == ExeInstallCaptureScope::MachineProgramFilesDiscovery;
    let installer_architecture = if scope.allows_mixed_pe() {
        source_held
            .execution_architecture()
            .map_err(anyhow::Error::msg)?
    } else {
        aiw_schema::ApplicationArchitecture::X64
    };
    let identity =
        aiw_windows_platform::inspect_windows_sandbox_static().map_err(anyhow::Error::msg)?;
    let description = if discovery {
        "Discover newly created Program Files and Program Files (x86) subtrees and measured executable candidates after an offline machine EXE install. No capture archive or independent AIW application launch."
    } else if scope.is_current_user() && scope.allows_mixed_pe() {
        "Install as a fresh ordinary user in an offline Sandbox and capture one new LocalAppData\\Programs directory; measure x86/x64 executable candidates, with no separate installed application test."
    } else if scope.is_current_user() {
        "Install as a fresh ordinary user in an offline Sandbox and capture one new LocalAppData\\Programs directory; no separate AIW application launch."
    } else if scope.is_machine_x86() {
        "Install in a fresh Sandbox and capture one new Program Files (x86) directory; measure x86/x64 executable candidates, with no separate installed application test."
    } else {
        "Install in a fresh Sandbox and capture one new Program Files directory; no separate AIW application launch."
    };
    let project: Project = serde_json::from_value(serde_json::json!({
        "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
        "metadata":{"name":if discovery {"exe-installer-location-discovery"} else {"exe-install-capture"},"displayName":if discovery {"EXE installer location discovery"} else {"EXE installed-file capture"},"owner":"workbench"},
        "application":{"type":"exe","path":"payload.exe","sha256":observed.sha256,"architecture":installer_architecture,"silentArguments":arguments},
        "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","requireDescendantCoverage":false},
        "executionProviders":[{"type":"windowsSandbox","id":"sandbox","version":identity.package.version,"executableSha256":identity.provider.sha256}],
        "candidates":[{"type":"isolationSession","id":"sandbox","config":{"type":"windowsSandbox","providerId":"sandbox","network":"blocked"}}],
        "scenarios":[{"id":"capture","description":description,"required":true,"steps":[{"type":"install"}]}]
    }))?;
    compile_exe_install_capture_with_state(
        &project,
        "capture",
        observed.size_bytes,
        root_relative_path,
        timeout_seconds,
        scope,
        None,
        installation_state_scope.clone(),
    )
    .map_err(anyhow::Error::msg)?;
    aiw_runner::preflight_windows_sandbox_guest_agent(agent, agent_sha256)?;
    let run_id = if discovery {
        format!("exe-discovery-{}", nonce())
    } else {
        format!("exe-capture-{}", nonce())
    };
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
            installation_state_scope,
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
    let recipe = if discovery {
        serde_json::json!({
            "schemaVersion":"aiw.dev/exe-installer-location-discovery-review/v0alpha1",
            "maxDepth":aiw_provider_wsb::exe_install_capture::MAX_LOCATION_DISCOVERY_DEPTH,
            "maxDirectories":aiw_provider_wsb::exe_install_capture::MAX_LOCATION_DISCOVERY_DIRECTORIES,
            "maxMetadataEntries":aiw_provider_wsb::exe_install_capture::MAX_LOCATION_DISCOVERY_METADATA_ENTRIES,
            "phaseSeconds":aiw_provider_wsb::exe_install_capture::MAX_LOCATION_DISCOVERY_PHASE_SECONDS,
            "maxLocations":aiw_provider_wsb::exe_install_capture::MAX_LOCATION_DISCOVERY_LOCATIONS,
            "maxCandidates":aiw_provider_wsb::exe_install_capture::MAX_LOCATION_DISCOVERY_CANDIDATES,
            "capture":capture,"guestAgentSha256":agent_sha256,
            "downloadMetadataArchived":!source_held.observation().download_metadata.is_empty(),
            "mappings":prepared.wsb_plan.mappings,
        })
    } else {
        serde_json::json!({
            "schemaVersion":"aiw.dev/exe-install-capture-review/v0alpha1",
            "capture":capture,"guestAgentSha256":agent_sha256,
            "downloadMetadataArchived":!source_held.observation().download_metadata.is_empty(),
            "maxEntries":aiw_provider_wsb::MAX_INSTALLED_CAPTURE_ENTRIES,
            "maxBytes":aiw_provider_wsb::MAX_INSTALLED_CAPTURE_BYTES,
            "mappings":prepared.wsb_plan.mappings,
        })
    };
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
        scope,
    })
}

/// Prepare a separate capture from one exact receipt-bound discovered location.
/// The runner reverifies the retained installer, original arguments, timeout,
/// agent and selected location; the operator is not asked to reacquire them.
pub struct DiscoveredExeCapturePrepareInput<'a> {
    pub workspace: &'a Path,
    pub run_id: &'a str,
    pub project: &'a Project,
    pub guest_agent_sha256: &'a str,
    pub receipt_sha256: &'a str,
    pub evidence_root_hash: &'a str,
    pub anchor: aiw_provider_wsb::exe_install_capture::InstalledLocationAnchor,
    pub root_relative_path: &'a str,
    pub evidence_parent: &'a Path,
    pub operator: &'a str,
}

pub fn prepare_discovered_exe_capture(
    input: DiscoveredExeCapturePrepareInput<'_>,
) -> Result<PreparedExeInstallCapture> {
    if input.operator.trim().is_empty() || !valid_sha256(input.guest_agent_sha256) {
        bail!("Enter the operator identity and independently enrolled guest-agent SHA-256.");
    }
    let run_id = format!("exe-capture-{}", nonce());
    let root = CreatedWorkspaceDirectory::create_protected(input.evidence_parent, &run_id)?;
    let evidence_root = root.final_path().to_path_buf();
    let project_path = evidence_root.join("project.json");
    {
        let mut file = root.create_file_new("project.json")?;
        serde_json::to_writer_pretty(file.as_file_mut(), input.project)?;
        file.as_file_mut().sync_all()?;
    }
    root.revalidate()?;
    drop(root);
    let (prepared, prior_download_metadata_archived) =
        aiw_runner::prepare_verified_exe_discovered_location_capture(
            aiw_runner::WsbDiscoveredExeLocationPrepareInput {
                workspace: input.workspace,
                run_id: input.run_id,
                project: input.project,
                expected_agent: input.guest_agent_sha256,
                current_agent: None,
                receipt_sha256: input.receipt_sha256,
                evidence_root_hash: input.evidence_root_hash,
                anchor: input.anchor,
                root_relative_path: input.root_relative_path,
                workspace_parent: &evidence_root,
                new_run_id: &run_id,
                created_at: &now_rfc3339(),
            },
        )?;
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    aiw_runner::import_windows_sandbox_preparation(
        &workspace,
        input.project,
        input.guest_agent_sha256,
        &now_rfc3339(),
    )?;
    let capture = &prepared
        .receipt
        .exe_install_capture
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared EXE capture is missing."))?
        .compiled;
    let scope = capture.scope;
    if scope == ExeInstallCaptureScope::MachineProgramFilesDiscovery
        || scope.is_current_user()
        || capture.root_relative_path != input.root_relative_path
    {
        bail!("Fresh capture review does not match the selected machine location.");
    }
    let recipe = serde_json::json!({
        "schemaVersion":"aiw.dev/exe-install-capture-review/v0alpha1",
        "capture":capture,"guestAgentSha256":input.guest_agent_sha256,
        "downloadMetadataArchived":false,
        "priorDownloadMetadataArchived":prior_download_metadata_archived,
        "sourceDiscovery":{"runId":input.run_id,"receiptSha256":input.receipt_sha256,"evidenceRootHash":input.evidence_root_hash,"anchor":input.anchor,"rootRelativePath":input.root_relative_path},
        "maxEntries":aiw_provider_wsb::MAX_INSTALLED_CAPTURE_ENTRIES,"maxBytes":aiw_provider_wsb::MAX_INSTALLED_CAPTURE_BYTES,
        "mappings":prepared.wsb_plan.mappings,
    });
    let review = ApprovalReview {
        run_id,
        workspace,
        evidence_root,
        recipe,
        proposed_approval: ApprovalRecord::for_plan(
            &prepared.run_plan,
            input.operator.trim(),
            prepared.receipt.created_at,
        )?,
        plan: prepared.run_plan,
    };
    Ok(PreparedExeInstallCapture {
        review,
        project: project_path,
        scope,
    })
}

/// A new reviewed installed-context test derived only from a receipt-bound
/// eligible installation capture. The prior source and enrolled agent are reused
/// under held custody rather than asking the operator to find them again.
pub struct InstalledExeOperatorPrepareInput<'a> {
    pub workspace: &'a Path,
    pub run_id: &'a str,
    pub project: &'a Project,
    pub guest_agent_sha256: &'a str,
    pub current_guest_agent: Option<&'a Path>,
    pub current_guest_agent_sha256: Option<&'a str>,
    pub receipt_sha256: &'a str,
    pub evidence_root_hash: &'a str,
    pub selected_entrypoint: &'a str,
    pub task: &'a str,
    pub arguments: &'a [String],
    pub window_wait_seconds: u32,
    pub operator_session_seconds: u32,
    pub evidence_parent: &'a Path,
    pub operator: &'a str,
}

pub fn prepare_installed_exe_operator(
    input: InstalledExeOperatorPrepareInput<'_>,
) -> Result<PreparedExeInstallCapture> {
    if input.operator.trim().is_empty() || !valid_sha256(input.guest_agent_sha256) {
        bail!("Enter the operator identity and independently enrolled guest-agent SHA-256.");
    }
    let current_agent = match (input.current_guest_agent, input.current_guest_agent_sha256) {
        (None, None) => None,
        (Some(path), Some(pin)) if valid_sha256(pin) => Some((path, pin)),
        _ => bail!(
            "Choose a current guest-agent file and its independently enrolled SHA-256 together."
        ),
    };
    let fresh_agent_pin = current_agent.map_or(input.guest_agent_sha256, |(_, pin)| pin);
    let task = input.task.trim();
    let prior = aiw_runner::report_windows_sandbox_exe_install_capture(
        input.workspace,
        input.run_id,
        input.project,
        input.guest_agent_sha256,
    )?;
    if prior.requested_operator.is_some()
        || prior.recorded_cleanup_verified != Some(true)
        || prior.evidence_status != "receiptBound"
        || prior.receipt_sha256.as_deref() != Some(input.receipt_sha256)
        || prior.evidence_root_hash.as_deref() != Some(input.evidence_root_hash)
        || !prior
            .observation
            .as_ref()
            .is_some_and(|observation| observation.passed())
    {
        bail!("Choose a settled receipt-bound installer capture with matching evidence.");
    }
    let scope = prior.requested_scope;
    if !scope.supports_installed_operator() {
        bail!("Choose a verified installer capture eligible for installed-context testing.");
    }
    let project =
        aiw_runner::installed_exe_operator_project_with_scope(input.project, task, scope)?;
    let run_id = format!("exe-installed-operator-{}", nonce());
    let root = CreatedWorkspaceDirectory::create_protected(input.evidence_parent, &run_id)?;
    let evidence_root = root.final_path().to_path_buf();
    let project_path = evidence_root.join("project.json");
    {
        let mut file = root.create_file_new("project.json")?;
        serde_json::to_writer_pretty(file.as_file_mut(), &project)?;
        file.as_file_mut().sync_all()?;
    }
    root.revalidate()?;
    drop(root);
    let (prepared, prior_download_metadata_archived) =
        aiw_runner::prepare_verified_installed_exe_operator(
            aiw_runner::WsbInstalledExeOperatorPrepareInput {
                workspace: input.workspace,
                run_id: input.run_id,
                project: input.project,
                expected_agent: input.guest_agent_sha256,
                current_agent,
                receipt_sha256: input.receipt_sha256,
                evidence_root_hash: input.evidence_root_hash,
                selected_entrypoint: input.selected_entrypoint,
                task,
                arguments: input.arguments,
                window_wait_seconds: input.window_wait_seconds,
                operator_session_seconds: input.operator_session_seconds,
                workspace_parent: &evidence_root,
                new_run_id: &run_id,
                new_project: &project,
                created_at: &now_rfc3339(),
            },
        )?;
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    aiw_runner::import_windows_sandbox_preparation(
        &workspace,
        &project,
        fresh_agent_pin,
        &now_rfc3339(),
    )?;
    let capture = &prepared
        .receipt
        .exe_install_capture
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared installed-context assessment is missing."))?
        .compiled;
    if !capture.is_installed_operator() {
        bail!("Fresh review did not bind an installed-context assessment.");
    }
    let recipe = serde_json::json!({
        "schemaVersion":"aiw.dev/exe-installed-operator-review/v0alpha1",
        "capture":capture,"guestAgentSha256":fresh_agent_pin,
        "downloadMetadataArchived":false,
        "priorDownloadMetadataArchived":prior_download_metadata_archived,
        "mappings":prepared.wsb_plan.mappings,
    });
    let review = ApprovalReview {
        run_id,
        workspace,
        evidence_root,
        recipe,
        proposed_approval: ApprovalRecord::for_plan(
            &prepared.run_plan,
            input.operator.trim(),
            prepared.receipt.created_at,
        )?,
        plan: prepared.run_plan,
    };
    Ok(PreparedExeInstallCapture {
        review,
        project: project_path,
        scope,
    })
}
