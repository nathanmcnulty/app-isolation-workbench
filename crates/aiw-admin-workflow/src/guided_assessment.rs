//! Author normal assessment documents from protected source observations. This module
//! does not prepare, approve, execute, or introduce another assessment format.
use super::*;
use aiw_probe::{PortableContentEntry, PortableContentEntryKind, PortableContentManifest};
use aiw_provider_wsb::assessment::{
    self, AssessmentAssertion, AssessmentAssertionTarget, AssessmentSettings,
};
pub use aiw_provider_wsb::assessment::{AssessmentMode, safe_assessment_relative_path};
pub use aiw_schema::{
    ApplicationArchitecture, OperatorStateFileRoot, OperatorStateFileScope, OperatorStateScope,
    Project,
};
use aiw_schema::{
    Assertions, Candidate, CandidateConfiguration, CandidateType, EntryPoint,
    FileApplicationSource, IsolationIntent, NetworkIntent, PortableDirectoryApplicationSource,
    ProjectMetadata, RuntimeBoundary, Scenario, ScenarioStep,
};
use aiw_windows_platform::HeldPortableDirectory;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PortableKind {
    Folder,
    Exe,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutableChoices {
    pub manifest_sha256: String,
    pub executables: Vec<String>,
    /// Recognized architectures measured from the exact held executable bytes.
    pub architectures: BTreeMap<String, ApplicationArchitecture>,
}

#[derive(Clone, Copy)]
enum ArchitectureInspection<'a> {
    All,
    Selected(&'a str),
}

fn inspect(
    source: &Path,
    kind: PortableKind,
    architecture: ArchitectureInspection<'_>,
) -> Result<(
    PortableContentManifest,
    BTreeMap<String, ApplicationArchitecture>,
)> {
    if !application_assessment::is_local_disk_path(source) {
        bail!("Choose an application on a local drive.");
    }
    let mut architectures = BTreeMap::new();
    let manifest = match kind {
        PortableKind::Exe => {
            let held = application_assessment::hold_standalone_exe(source)?;
            let observation = held.observation();
            let manifest =
                assessment::assessment_exe_manifest(&observation.sha256, observation.size_bytes);
            if matches!(architecture, ArchitectureInspection::All)
                || matches!(architecture, ArchitectureInspection::Selected(entry) if entry == assessment::ASSESSMENT_EXE_LEAF)
            {
                // An unrecognized PE is not labelled x64. The legacy basic
                // preview is still available as a document path but cannot
                // launch unsupported bytes; operator authoring is strict.
                if let Ok(arch) = held.execution_architecture() {
                    architectures.insert(assessment::ASSESSMENT_EXE_LEAF.into(), arch);
                }
            }
            held.revalidate()?;
            manifest
        }
        PortableKind::Folder => {
            let held = HeldPortableDirectory::open(source)?;
            let manifest = held.manifest().clone();
            match architecture {
                ArchitectureInspection::All => {
                    architectures = held.execution_architectures().map_err(anyhow::Error::msg)?;
                }
                ArchitectureInspection::Selected(entry) => {
                    if let Ok(arch) = held.execution_architecture(entry) {
                        architectures.insert(entry.into(), arch);
                    }
                }
            }
            held.revalidate()?;
            manifest
        }
    };
    Ok((manifest, architectures))
}

fn eligible(entry: &PortableContentEntry) -> bool {
    entry.kind == PortableContentEntryKind::File
        && entry.size_bytes != 0
        && entry.relative_path.to_ascii_lowercase().ends_with(".exe")
        && assessment::safe_assessment_relative_path(&entry.relative_path)
}

pub fn inspect_executables(source: &Path, kind: PortableKind) -> Result<ExecutableChoices> {
    let (manifest, mut architectures) = inspect(source, kind, ArchitectureInspection::All)?;
    let executable_paths: std::collections::BTreeSet<_> = manifest
        .entries
        .iter()
        .filter(|entry| eligible(entry))
        .map(|entry| entry.relative_path.as_str())
        .collect();
    architectures.retain(|path, _| executable_paths.contains(path.as_str()));
    Ok(ExecutableChoices {
        manifest_sha256: manifest.manifest_sha256,
        executables: manifest
            .entries
            .into_iter()
            .filter(eligible)
            .map(|e| e.relative_path)
            .collect(),
        architectures,
    })
}

fn project_for_entry(
    kind: PortableKind,
    manifest: &PortableContentManifest,
    entry: &str,
    mode: assessment::AssessmentMode,
    architecture: ApplicationArchitecture,
) -> Result<Project> {
    let selected = manifest
        .entries
        .iter()
        .find(|e| eligible(e) && e.relative_path == entry)
        .ok_or_else(|| anyhow!("Choose an executable from the inspected source."))?;
    let entry_points = vec![EntryPoint {
        id: "selected".into(),
        path: entry.into(),
        arguments: vec![],
    }];
    let application = match kind {
        PortableKind::Exe => ApplicationSource::Exe(FileApplicationSource {
            path: assessment::ASSESSMENT_EXE_LEAF.into(),
            sha256: selected
                .sha256
                .clone()
                .ok_or_else(|| anyhow!("Missing executable digest"))?,
            entry_points,
            architecture,
            expected_signer: None,
            silent_arguments: vec![],
            may_reboot: false,
            update_uninstall: None,
        }),
        PortableKind::Folder => {
            ApplicationSource::PortableDirectory(PortableDirectoryApplicationSource {
                path: "source".into(),
                content_manifest_sha256: manifest.manifest_sha256.clone(),
                entry_points,
                architecture,
                expected_signer: None,
                update_uninstall: None,
            })
        }
    };
    let (candidate_id, candidate_type, config) = match mode {
        assessment::AssessmentMode::Ordinary => (
            "ordinary",
            CandidateType::UnpackagedBaseline,
            CandidateConfiguration::Baseline,
        ),
        assessment::AssessmentMode::ClassicAppContainer => (
            "restricted",
            CandidateType::ClassicAppContainer,
            CandidateConfiguration::ClassicAppContainer {
                network: NetworkIntent::Blocked,
            },
        ),
    };
    let mut steps = vec![];
    if kind == PortableKind::Folder {
        steps.push(ScenarioStep::Install);
    }
    steps.extend([
        ScenarioStep::Launch {
            entrypoint: "selected".into(),
            arguments: vec![],
        },
        ScenarioStep::ExpectExitCode { value: 0 },
    ]);
    let project = Project {
        schema_version: aiw_schema::PROJECT_SCHEMA_VERSION.into(),
        kind: aiw_schema::PROJECT_KIND.into(),
        metadata: ProjectMetadata {
            name: "portable-check".into(),
            display_name: format!("Portable check: {entry}"),
            owner: "local".into(),
            labels: Default::default(),
        },
        application,
        isolation_intent: IsolationIntent {
            runtime_boundary: RuntimeBoundary::WindowsSandbox,
            require_descendant_coverage: false,
            ..Default::default()
        },
        execution_providers: vec![],
        secrets: vec![],
        candidates: vec![Candidate {
            id: candidate_id.into(),
            candidate_type,
            experimental: false,
            config,
            extensions: Default::default(),
        }],
        scenarios: vec![Scenario {
            id: "basic".into(),
            description: "Launch without arguments; require exit 0 and empty stderr.".into(),
            required: true,
            steps,
        }],
        assertions: Assertions {
            require_expected_child_coverage: false,
            require_offline_canary_denied: false,
            ..Default::default()
        },
        analyst: None,
        migration_review: None,
        extensions: Default::default(),
    };
    Ok(project)
}
fn basic_check(
    kind: PortableKind,
    manifest: &PortableContentManifest,
    entry: &str,
    mode: AssessmentMode,
) -> Result<(Project, AssessmentSettings)> {
    let project = project_for_entry(kind, manifest, entry, mode, ApplicationArchitecture::X64)?;
    let settings = basic_settings(&project);
    assessment::compile_assessment(&project, &settings, manifest)
        .map_err(|e| anyhow!("Cannot author this check: {e:?}"))?;
    Ok((project, settings))
}

fn basic_settings(project: &Project) -> AssessmentSettings {
    let candidate_id = project.candidates[0].id.clone();
    AssessmentSettings {
        schema_version: assessment::ASSESSMENT_SETTINGS_SCHEMA.into(),
        scenario_id: "basic".into(),
        candidate_id,
        working_directory: ".".into(),
        inputs: vec![],
        assertions: vec![AssessmentAssertion {
            id: "no-stderr".into(),
            target: AssessmentAssertionTarget::Stderr { launch_step: 1 },
            expected_sha256: None,
            expected_size_bytes: Some(0),
        }],
        total_timeout_seconds: 60,
        process_timeout_seconds: 30,
        stdout_max_bytes: 65536,
        stderr_max_bytes: 65536,
        file_max_bytes: 65536,
    }
}

/// Package-first uses the same held source inventory and normalized portable
/// entry as assessment authoring, without inventing a run, test, or output.
pub fn export_direct_packaging_source(
    source: &Path,
    kind: PortableKind,
    manifest_sha256: &str,
    entry: &str,
    mode: AssessmentMode,
    parent: &Path,
    leaf: &str,
) -> Result<(PathBuf, String)> {
    if !application_assessment::is_local_disk_path(source) {
        bail!("Choose an application on a local drive.");
    }
    crate::application_package::export_direct_packaging_source(
        source,
        kind,
        manifest_sha256,
        entry,
        mode,
        parent,
        leaf,
    )
}

/// Reuse the existing portable entry projection, but remove executable
/// assessment assertions and never construct old run provenance.
pub(super) fn direct_packaging_projection(
    manifest: &PortableContentManifest,
    entry: &str,
    mode: AssessmentMode,
    architecture: ApplicationArchitecture,
) -> Result<(Project, AssessmentSettings)> {
    let mut project = project_for_entry(PortableKind::Folder, manifest, entry, mode, architecture)?;
    project.metadata.name = "portable-msix-source".into();
    project.metadata.display_name = format!("Packaging source: {entry}");
    project.scenarios[0].steps.pop();
    project.scenarios[0].description =
        "Reviewed no-argument packaging entry only; no assessment or runtime claim.".into();
    let mut settings = basic_settings(&project);
    settings.assertions.clear();
    Ok((project, settings))
}

/// Use the existing portable replay format as a new packaging input. Only
/// the exact retained application manifest and selected no-argument entry
/// are copied. The original manual task, input/reference/output and approval
/// stay in its historical assessment; this new check has not run.
pub fn export_operator_packaging_source(
    retained: aiw_runner::WsbPortableOperatorPackageSource,
    parent: &Path,
    leaf: &str,
) -> Result<(PathBuf, String)> {
    let x86 = retained.architecture == ApplicationArchitecture::X86;
    let (mut project, settings) = if x86 {
        let mut project = project_for_entry(
            PortableKind::Folder,
            &retained.manifest,
            &retained.executable,
            retained.mode,
            ApplicationArchitecture::X86,
        )?;
        // Packaging-only entry projection, not a fabricated unattended check.
        project.scenarios[0].steps.pop();
        let mut settings = basic_settings(&project);
        settings.assertions.clear();
        (project, settings)
    } else if retained.architecture == ApplicationArchitecture::X64 {
        basic_check(
            PortableKind::Folder,
            &retained.manifest,
            &retained.executable,
            retained.mode,
        )?
    } else {
        bail!("Unsupported measured packaging source architecture.");
    };
    project.metadata.name = "portable-msix-source".into();
    project.metadata.display_name = format!("Packaging source: {}", retained.executable);
    project.metadata.labels.extend([
        ("aiw.sourceRunId".into(), retained.run_id),
        (
            "aiw.sourceProjectRevisionSha256".into(),
            retained.project_revision_sha256,
        ),
        (
            "aiw.sourceManifestSha256".into(),
            retained.manifest.manifest_sha256.clone(),
        ),
    ]);
    if let Some(pin) = retained.receipt_sha256 {
        project
            .metadata
            .labels
            .insert("aiw.sourceReceiptSha256".into(), pin);
    }
    if x86 {
        project.scenarios[0].description =
            "Reviewed x86 no-argument packaging entry only; no unattended replay or runtime claim."
                .into();
        return crate::application_package::export_x86_packaging_source(
            &project,
            &settings,
            &retained.source,
            retained.standalone_exe,
            &retained.manifest.manifest_sha256,
            parent,
            leaf,
        );
    }
    project.scenarios[0].description =
        "New no-argument basic check for packaging; not executed by the source assessment.".into();
    let preview = assessment::compile_assessment(&project, &settings, &retained.manifest)
        .map_err(|e| anyhow!("Cannot prepare this packaging source: {e:?}"))?;
    if retained.standalone_exe {
        crate::application_package::export_standalone_packaging_source(
            &project,
            &settings,
            &retained.source,
            &retained.manifest.manifest_sha256,
            parent,
            leaf,
        )
    } else {
        crate::application_package::export_package_with_pin(
            &project,
            &settings,
            &retained.source,
            &Default::default(),
            parent,
            leaf,
            Some(&preview.semantic_sha256),
        )
    }
}

/// Return ordinary typed assessment documents after rechecking the exact inspected tree.
/// This service never writes to the application, the evidence folder, or any destination.
pub fn author_basic_check(
    source: &Path,
    kind: PortableKind,
    manifest_sha256: &str,
    entry: &str,
    mode: AssessmentMode,
) -> Result<(Project, AssessmentSettings)> {
    let (manifest, architectures) = inspect(source, kind, ArchitectureInspection::Selected(entry))?;
    if manifest.manifest_sha256 != manifest_sha256 {
        bail!("The application changed. Inspect it again before selecting an executable.");
    }
    if architectures.get(entry) == Some(&ApplicationArchitecture::X86) {
        bail!(
            "Use it myself is the supported assessment for a measured x86 portable executable; unattended/basic checks remain x64 only; package-first is available without an assessment."
        );
    }
    basic_check(kind, &manifest, entry, mode)
}
/// Return a native project with the existing ordinary operator-close vocabulary.
pub fn author_operator_session(
    source: &Path,
    kind: PortableKind,
    manifest_sha256: &str,
    entry: &str,
    seconds: u32,
    task: &str,
) -> Result<Project> {
    author_operator_session_for_mode(
        source,
        kind,
        manifest_sha256,
        entry,
        seconds,
        task,
        AssessmentMode::Ordinary,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn author_operator_session_for_mode(
    source: &Path,
    kind: PortableKind,
    manifest_sha256: &str,
    entry: &str,
    seconds: u32,
    task: &str,
    mode: AssessmentMode,
    artifact: Option<aiw_schema::OperatorArtifactContract>,
) -> Result<Project> {
    author_operator_session_with_state(
        source,
        kind,
        manifest_sha256,
        entry,
        seconds,
        task,
        mode,
        artifact,
        None,
    )
}

/// Opt-in bounded metadata-only observation is part of the authored scenario,
/// not a separately executed command or an automatic dependency claim.
#[allow(clippy::too_many_arguments)]
pub fn author_operator_session_with_state(
    source: &Path,
    kind: PortableKind,
    manifest_sha256: &str,
    entry: &str,
    seconds: u32,
    task: &str,
    mode: AssessmentMode,
    artifact: Option<aiw_schema::OperatorArtifactContract>,
    state_scope: Option<OperatorStateScope>,
) -> Result<Project> {
    let (manifest, architectures) = inspect(source, kind, ArchitectureInspection::Selected(entry))?;
    if manifest.manifest_sha256 != manifest_sha256 {
        bail!("The application changed. Inspect it again before selecting an executable.");
    }
    let architecture = architectures.get(entry).copied().ok_or_else(|| {
        anyhow!(
            "The selected executable is not a recognized measured x86 or x64 Windows executable."
        )
    })?;
    let mut project = project_for_entry(kind, &manifest, entry, mode, architecture)?;
    if task.len() > 1024 || task.chars().any(|c| c.is_control()) {
        bail!("Keep the operator task description to one short line.");
    }
    project.metadata.display_name = format!("Portable operator session: {entry}");
    let scenario = &mut project.scenarios[0];
    scenario.id = "operator-session".into();
    scenario.description = if task.trim().is_empty() {
        if artifact.is_some() {
            "Produce the reviewed output file and close the application normally.".into()
        } else {
            "Use the application and close it normally.".into()
        }
    } else {
        task.trim().into()
    };
    let leaf = entry.rsplit('/').next().unwrap_or(entry).to_owned();
    scenario.steps.pop();
    scenario.steps.extend([
        ScenarioStep::WaitForProcess {
            image: leaf,
            timeout_seconds: 30,
        },
        ScenarioStep::WaitForUserClose {
            timeout_seconds: seconds,
        },
    ]);
    if let Some(scope) = state_scope {
        scenario
            .steps
            .push(ScenarioStep::ObserveOperatorState { scope });
    }
    if let Some(contract) = artifact {
        scenario
            .steps
            .push(ScenarioStep::VerifyOperatorArtifact { contract });
    }
    scenario
        .steps
        .push(ScenarioStep::ExpectExitCode { value: 0 });
    aiw_provider_wsb::operator_session::compile_operator_session(
        &project,
        "operator-session",
        &manifest,
    )
    .map_err(|e| anyhow!("Cannot author operator session: {e:?}"))?;
    Ok(project)
}

pub struct PreparedPortableOperatorSession {
    pub review: ApprovalReview,
    pub project: Project,
    pub project_path: PathBuf,
    pub agent_sha256: String,
    pub seconds: u32,
    pub operator_artifact: Option<aiw_schema::OperatorArtifactContract>,
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_operator_session(
    project: Project,
    source: &Path,
    guest_agent: &Path,
    agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
    artifact_input: Option<&Path>,
) -> Result<PreparedPortableOperatorSession> {
    prepare_operator_session_for_scenario(
        project,
        "operator-session",
        source,
        guest_agent,
        agent_sha256,
        evidence_parent,
        operator,
        artifact_input,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_operator_session_for_scenario(
    project: Project,
    scenario_id: &str,
    source: &Path,
    guest_agent: &Path,
    agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
    artifact_input: Option<&Path>,
) -> Result<PreparedPortableOperatorSession> {
    if operator.trim().is_empty() || !valid_sha256(agent_sha256) {
        bail!("Enter the operator identity and independently enrolled guest agent SHA-256.");
    }
    // The outer desktop holds verified source and evidence-parent boundaries.
    // Keep the durable project adjacent to the existing WSB run workspace.
    let run_id = format!("operator-{}", nonce());
    let root = create_evidence_root(evidence_parent, &run_id)?;
    let project_path = root.join("project.json");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&project_path)?;
    file.write_all(&serde_json::to_vec_pretty(&project)?)?;
    file.sync_all()?;
    drop(file);
    let prepared = aiw_runner::prepare_windows_sandbox_portable_operator_session(
        &root,
        &run_id,
        &project,
        guest_agent,
        agent_sha256,
        &now_rfc3339(),
        aiw_runner::WsbPortableOperatorPreparationInput {
            source: aiw_runner::ApplicationAssessmentPreparationSource::Path(source),
            scenario_id,
            artifact_input,
        },
    )?;
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    aiw_runner::import_windows_sandbox_preparation(
        &workspace,
        &project,
        agent_sha256,
        &now_rfc3339(),
    )?;
    let session = prepared
        .receipt
        .portable_operator_session
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared operator session missing"))?;
    let seconds = session.compiled.operator_session_seconds;
    let task = &project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or_else(|| anyhow!("Prepared scenario missing"))?
        .description;
    let review = ApprovalReview {
        run_id,
        workspace,
        evidence_root: root,
        recipe: serde_json::json!({
            "schemaVersion":"aiw.dev/portable-operator-session-review/v0alpha1",
            "application":project.metadata.display_name,"session":session.compiled,
            "workerMode":if session.compiled.is_restricted() {"visible Classic AppContainer standard-user session"} else {"ordinary visible standard-user session"},"operatorTask":task,
            "scope":session.compiled.scope(),
            "artifactGuestRoot":session.compiled.operator_artifact.as_ref().map(|_| aiw_provider_wsb::operator_session::PORTABLE_OPERATOR_ARTIFACT_GUEST_ROOT),
            "mappings":prepared.wsb_plan.mappings
        }),
        proposed_approval: ApprovalRecord::for_plan(
            &prepared.run_plan,
            operator.trim(),
            now_rfc3339(),
        )?,
        plan: prepared.run_plan,
    };
    Ok(PreparedPortableOperatorSession {
        review,
        project,
        project_path,
        agent_sha256: agent_sha256.into(),
        seconds,
        operator_artifact: session.compiled.operator_artifact.clone(),
    })
}
