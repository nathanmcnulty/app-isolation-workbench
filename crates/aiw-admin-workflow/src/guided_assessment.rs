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
use aiw_windows_platform::{CreatedWorkspaceDirectory, HeldPortableDirectory};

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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedCheck {
    pub project: PathBuf,
    pub settings: PathBuf,
}

/// The desktop holds source and destination locations and checks overlap. Bind the choice
/// to the exact inspected tree, and save in an exclusively created, never-reused folder.
pub fn save_basic_check(
    source: &Path,
    kind: PortableKind,
    manifest_sha256: &str,
    entry: &str,
    mode: assessment::AssessmentMode,
    parent: &Path,
) -> Result<SavedCheck> {
    let manifest = inspect(source, kind)?;
    if manifest.manifest_sha256 != manifest_sha256 {
        bail!("The application changed. Inspect it again before selecting an executable.");
    }
    let (project, settings) = basic_check(kind, &manifest, entry, mode)?;
    let root = CreatedWorkspaceDirectory::create_protected(
        parent,
        &format!("portable-check-{}", nonce()),
    )?;
    for (name, bytes) in [
        ("project.json", serde_json::to_vec_pretty(&project)?),
        ("settings.json", serde_json::to_vec_pretty(&settings)?),
    ] {
        let mut file = root.create_file_new(name)?;
        file.as_file_mut().write_all(&bytes)?;
        file.as_file_mut().sync_all()?;
    }
    root.revalidate()?;
    Ok(SavedCheck {
        project: root.final_path().join("project.json"),
        settings: root.final_path().join("settings.json"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn guided_documents_reopen_via_existing_preview_and_refuse_stale_selection() {
        let scratch = std::env::temp_dir().join(format!("aiw-guided-check-{}", nonce()));
        fs::create_dir(&scratch).unwrap();
        let tmp = Scratch(scratch);
        let source = tmp.0.join("source");
        let output = tmp.0.join("output");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&output).unwrap();
        let exe = source.join("tool.exe");
        fs::write(&exe, b"test input not a program").unwrap();
        fs::write(source.join("note.txt"), b"not eligible").unwrap();
        fs::write(source.join("also.exe"), b"other executable").unwrap();
        let listing = inspect_executables(&source, PortableKind::Folder).unwrap();
        assert_eq!(listing.executables, ["also.exe", "tool.exe"]);
        assert!(
            save_basic_check(
                &source,
                PortableKind::Folder,
                &listing.manifest_sha256,
                "note.txt",
                AssessmentMode::Ordinary,
                &output
            )
            .is_err()
        );
        fs::write(source.join("note.txt"), b"changed").unwrap();
        assert!(
            save_basic_check(
                &source,
                PortableKind::Folder,
                &listing.manifest_sha256,
                "tool.exe",
                AssessmentMode::Ordinary,
                &output
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
        for (kind, app, entry) in [
            (PortableKind::Folder, source.as_path(), "tool.exe"),
            (
                PortableKind::Exe,
                exe.as_path(),
                assessment::ASSESSMENT_EXE_LEAF,
            ),
        ] {
            let observed = inspect_executables(app, kind).unwrap();
            for mode in [
                AssessmentMode::Ordinary,
                AssessmentMode::ClassicAppContainer,
            ] {
                let files =
                    save_basic_check(app, kind, &observed.manifest_sha256, entry, mode, &output)
                        .unwrap();
                let preview = application_assessment::preview_from_files(
                    &files.project,
                    &files.settings,
                    app,
                )
                .unwrap();
                assert!(preview.blockers.is_empty(), "{:?}", preview.blockers);
                assert_eq!(
                    (preview.application_executions, preview.provider_calls),
                    (0, 0)
                );
                let plan = preview.compiled.unwrap();
                assert_eq!(plan.mode, mode);
                assert_eq!(plan.settings.assertions[0].expected_size_bytes, Some(0));
                assert!(
                    matches!(&plan.steps[1],assessment::CompiledAssessmentStep::Launch{path,arguments,..} if path==entry && arguments.is_empty())
                );
            }
        }
        assert_eq!(fs::read_dir(&output).unwrap().count(), 4);
    }
}
