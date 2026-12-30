//! Author normal assessment documents from protected source observations. This module
//! does not prepare, approve, execute, or introduce another assessment format.
use super::*;
use aiw_probe::{PortableContentEntry, PortableContentEntryKind, PortableContentManifest};
pub use aiw_provider_wsb::assessment::AssessmentMode;
use aiw_provider_wsb::assessment::{
    self, AssessmentAssertion, AssessmentAssertionTarget, AssessmentSettings,
};
use aiw_schema::{
    ApplicationArchitecture, Assertions, Candidate, CandidateConfiguration, CandidateType,
    EntryPoint, FileApplicationSource, IsolationIntent, NetworkIntent,
    PortableDirectoryApplicationSource, ProjectMetadata, RuntimeBoundary, Scenario, ScenarioStep,
};
use aiw_windows_platform::HeldPortableDirectory;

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
}

fn inspect(source: &Path, kind: PortableKind) -> Result<PortableContentManifest> {
    if !application_assessment::is_local_disk_path(source) {
        bail!("Choose an application on a local drive.");
    }
    match kind {
        PortableKind::Exe => {
            let held = application_assessment::hold_standalone_exe(source)?;
            let observation = held.observation();
            let manifest =
                assessment::assessment_exe_manifest(&observation.sha256, observation.size_bytes);
            held.revalidate()?;
            Ok(manifest)
        }
        PortableKind::Folder => {
            let held = HeldPortableDirectory::open(source)?;
            let manifest = held.manifest().clone();
            held.revalidate()?;
            Ok(manifest)
        }
    }
}

fn eligible(entry: &PortableContentEntry) -> bool {
    entry.kind == PortableContentEntryKind::File
        && entry.size_bytes != 0
        && entry.relative_path.to_ascii_lowercase().ends_with(".exe")
        && assessment::safe_assessment_relative_path(&entry.relative_path)
}

pub fn inspect_executables(source: &Path, kind: PortableKind) -> Result<ExecutableChoices> {
    let manifest = inspect(source, kind)?;
    Ok(ExecutableChoices {
        manifest_sha256: manifest.manifest_sha256,
        executables: manifest
            .entries
            .into_iter()
            .filter(eligible)
            .map(|e| e.relative_path)
            .collect(),
    })
}

fn basic_check(
    kind: PortableKind,
    manifest: &PortableContentManifest,
    entry: &str,
    mode: assessment::AssessmentMode,
) -> Result<(Project, AssessmentSettings)> {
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
    let architecture = ApplicationArchitecture::X64;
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
    let settings = AssessmentSettings {
        schema_version: assessment::ASSESSMENT_SETTINGS_SCHEMA.into(),
        scenario_id: "basic".into(),
        candidate_id: candidate_id.into(),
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
    };
    assessment::compile_assessment(&project, &settings, manifest)
        .map_err(|e| anyhow!("Cannot author this check: {e:?}"))?;
    Ok((project, settings))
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
    let manifest = inspect(source, kind)?;
    if manifest.manifest_sha256 != manifest_sha256 {
        bail!("The application changed. Inspect it again before selecting an executable.");
    }
    basic_check(kind, &manifest, entry, mode)
}
