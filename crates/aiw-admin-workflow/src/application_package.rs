//! Data-only replay packages. No approvals, sessions, tools or execution credit.
use super::*;
#[cfg(windows)]
use aiw_provider_wsb::assessment::{
    AssessmentAssertion, AssessmentInput, AssessmentMode, AssessmentSettings,
    AssessmentUserContext, CompiledAssessmentStep,
};
use aiw_provider_wsb::assessment::{
    CompiledAssessment, compile_assessment, compile_portable_packaging_source,
};
#[cfg(windows)]
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplicationReplayPackage {
    pub schema_version: String,
    pub project: Project,
    pub compiled: CompiledAssessment,
}

#[derive(Debug)]
pub struct ReplayManifestParseError {
    description: &'static str,
    line: usize,
    column: usize,
}

impl std::fmt::Display for ReplayManifestParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "package.json: {} at line {}, column {}",
            self.description, self.line, self.column
        )
    }
}

impl std::error::Error for ReplayManifestParseError {}

#[cfg(any(windows, test))]
fn parse_replay_manifest(
    bytes: &[u8],
) -> Result<ApplicationReplayPackage, ReplayManifestParseError> {
    serde_json::from_slice(bytes).map_err(|error| ReplayManifestParseError {
        description: match error.classify() {
            serde_json::error::Category::Syntax => "invalid JSON syntax",
            serde_json::error::Category::Eof => "unexpected end of JSON",
            serde_json::error::Category::Data => "JSON does not match the replay manifest schema",
            serde_json::error::Category::Io => "JSON could not be read",
        },
        line: error.line(),
        column: error.column(),
    })
}

const REPLAY_PACKAGE_SCHEMA: &str = "aiw.dev/application-replay-package/v0alpha1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayValidationError {
    MissingManifest,
    UnsupportedSchema,
    InvalidPlan,
    InventoryMismatch {
        missing: usize,
        unexpected: usize,
        wrong_kind: usize,
    },
    ContentMismatch,
    InvalidExpectedManifestSha256,
    ManifestSha256Mismatch,
}

impl std::fmt::Display for ReplayValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingManifest => f.write_str("package.json is required as a file"),
            Self::UnsupportedSchema => {
                write!(
                    f,
                    "package.json schemaVersion must be {REPLAY_PACKAGE_SCHEMA}"
                )
            }
            Self::InvalidPlan => f.write_str(
                "package.json compiled plan fails validation or differs from the project",
            ),
            Self::InventoryMismatch {
                missing,
                unexpected,
                wrong_kind,
            } => write!(
                f,
                "replay inventory differs ({missing} missing, {unexpected} unexpected, {wrong_kind} wrong entry type)"
            ),
            Self::ContentMismatch => {
                f.write_str("replay file size or SHA-256 differs from the reviewed package")
            }
            Self::InvalidExpectedManifestSha256 => {
                f.write_str("expected package manifest hash must be lowercase SHA-256")
            }
            Self::ManifestSha256Mismatch => {
                f.write_str("package.json SHA-256 differs from the supplied review identity")
            }
        }
    }
}

impl std::error::Error for ReplayValidationError {}

impl ApplicationReplayPackage {
    /// A packaging-only source can be assembled into a separately reviewed MSIX. It is
    /// intentionally not an unattended assessment plan or execution authority.
    pub fn is_packaging_only(&self) -> bool {
        self.compiled.is_packaging_source()
    }

    #[cfg(windows)]
    fn packaging_architecture(&self) -> Option<aiw_schema::ApplicationArchitecture> {
        if self.is_packaging_only()
            && let aiw_schema::ApplicationSource::PortableDirectory(source) =
                &self.project.application
        {
            Some(source.architecture)
        } else {
            None
        }
    }

    pub fn validate(&self) -> Result<()> {
        use anyhow::Context;

        if self.schema_version != REPLAY_PACKAGE_SCHEMA {
            return Err(ReplayValidationError::UnsupportedSchema.into());
        }
        if !matches!(
            self.project.application,
            aiw_schema::ApplicationSource::PortableDirectory(_)
        ) {
            return Err(ReplayValidationError::InvalidPlan.into());
        }
        if !self.is_packaging_only() {
            self.compiled
                .validate()
                .map_err(|e| anyhow!("invalid package plan: {e:?}"))
                .context(ReplayValidationError::InvalidPlan)?;
        }
        let manifest = aiw_probe::PortableContentManifest {
            schema_version: aiw_probe::PORTABLE_MANIFEST_SCHEMA.into(),
            root_path: "external".into(),
            entries: self.compiled.portable_entries.clone(),
            total_size_bytes: self.compiled.portable_total_size_bytes,
            manifest_sha256: self.compiled.portable_manifest_sha256.clone(),
        };
        let actual = if self.is_packaging_only() {
            compile_portable_packaging_source(&self.project, &self.compiled.settings, &manifest)
        } else {
            compile_assessment(&self.project, &self.compiled.settings, &manifest)
        }
        .map_err(|e| anyhow!("package capabilities blocked: {e:?}"))
        .context(ReplayValidationError::InvalidPlan)?;
        if actual != self.compiled {
            return Err(ReplayValidationError::InvalidPlan.into());
        }
        Ok(())
    }
}

#[cfg(windows)]
pub struct VerifiedApplicationReplayPackage {
    pub package: ApplicationReplayPackage,
    pub source: PathBuf,
    pub inputs: BTreeMap<String, PathBuf>,
    manifest_sha256: String,
    held: aiw_windows_platform::HeldPortableDirectory,
}

#[cfg(windows)]
impl VerifiedApplicationReplayPackage {
    pub(super) fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    pub fn revalidate(&self) -> Result<()> {
        self.held.revalidate().map_err(Into::into)
    }
}

/// Strict closed inventory, exact hashes and compiler reuse. Never executes.
#[cfg(windows)]
pub fn verify_package(path: &Path) -> Result<VerifiedApplicationReplayPackage> {
    verify_package_with_manifest_sha256(path, None)
}

/// Verify the package and optionally require its exact reviewed manifest bytes.
#[cfg(windows)]
pub fn verify_package_with_manifest_sha256(
    path: &Path,
    expected_manifest_sha256: Option<&str>,
) -> Result<VerifiedApplicationReplayPackage> {
    use aiw_probe::PortableContentEntryKind as Kind;
    if expected_manifest_sha256.is_some_and(|expected| {
        expected.len() != 64
            || !expected
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }) {
        return Err(ReplayValidationError::InvalidExpectedManifestSha256.into());
    }
    let held = aiw_windows_platform::HeldPortableDirectory::open_replay_package(path)?;
    if !held
        .manifest()
        .entries
        .iter()
        .any(|entry| entry.relative_path == "package.json" && entry.kind == Kind::File)
    {
        return Err(ReplayValidationError::MissingManifest.into());
    }
    let root = PathBuf::from(&held.manifest().root_path);
    let manifest_file = aiw_windows_platform::HeldApplicationFile::open_bounded(
        &root.join("package.json"),
        2 * 1024 * 1024,
    )?;
    let package = parse_replay_manifest(&read_file_bounded(
        &root.join("package.json"),
        2 * 1024 * 1024,
    )?)?;
    package.validate()?;
    let mut expected: BTreeMap<String, (Kind, u64, Option<String>)> = BTreeMap::new();
    expected.insert("payload".into(), (Kind::Directory, 0, None));
    expected.insert("inputs".into(), (Kind::Directory, 0, None));
    expected.insert(
        "package.json".into(),
        (
            Kind::File,
            manifest_file.observation().size_bytes,
            Some(manifest_file.observation().sha256.clone()),
        ),
    );
    for entry in &package.compiled.portable_entries {
        expected.insert(
            format!("payload/{}", entry.relative_path),
            (entry.kind, entry.size_bytes, entry.sha256.clone()),
        );
    }
    let mut inputs = BTreeMap::new();
    for (index, input) in package.compiled.settings.inputs.iter().enumerate() {
        let leaf = format!("input-{index:04}.bin");
        expected.insert(
            format!("inputs/{leaf}"),
            (Kind::File, input.size_bytes, Some(input.sha256.clone())),
        );
        inputs.insert(input.id.clone(), root.join("inputs").join(leaf));
    }
    let actual: BTreeMap<_, _> = held
        .manifest()
        .entries
        .iter()
        .map(|entry| {
            (
                entry.relative_path.clone(),
                (entry.kind, entry.size_bytes, entry.sha256.clone()),
            )
        })
        .collect();
    if actual != expected {
        let mut missing = 0;
        let mut wrong_kind = 0;
        for (path, (kind, _, _)) in &expected {
            match actual.get(path) {
                None => missing += 1,
                Some(entry) if entry.0 != *kind => wrong_kind += 1,
                Some(_) => {}
            }
        }
        let unexpected = actual
            .keys()
            .filter(|path| !expected.contains_key(*path))
            .count();
        if missing != 0 || unexpected != 0 || wrong_kind != 0 {
            return Err(ReplayValidationError::InventoryMismatch {
                missing,
                unexpected,
                wrong_kind,
            }
            .into());
        }
        return Err(ReplayValidationError::ContentMismatch.into());
    }
    if let Some(expected_architecture) = package.packaging_architecture() {
        let entry = packaging_entry(&package.compiled)?;
        let actual = held
            .execution_architecture(&format!("payload/{entry}"))
            .map_err(anyhow::Error::msg)?;
        if actual != expected_architecture {
            bail!("The held packaging source does not contain the reviewed PE architecture.");
        }
    }
    manifest_file.revalidate()?;
    held.revalidate()?;
    let manifest_sha256 = &manifest_file.observation().sha256;
    if expected_manifest_sha256.is_some_and(|expected| expected != manifest_sha256) {
        return Err(ReplayValidationError::ManifestSha256Mismatch.into());
    }
    Ok(VerifiedApplicationReplayPackage {
        package,
        source: root.join("payload"),
        inputs,
        manifest_sha256: manifest_sha256.clone(),
        held,
    })
}

/// Reopen the exact source package from a *natively verified* signed candidate
/// plan. The caller also holds the original receipt-bound operator source.
/// Labels alone are not evidence: independently verify the package's closed
/// inventory, raw package.json pin, selected PE, and exact signed payload.
#[cfg(windows)]
pub(super) fn verify_saved_task_source(
    plan: &aiw_probe::PortableMsixV1Plan,
    prior: &aiw_runner::WsbPortableOperatorPackageSource,
) -> Result<VerifiedApplicationReplayPackage> {
    use aiw_probe::{PortableContentEntryKind, SignedMsixPayload};
    use aiw_schema::{ApplicationArchitecture, ApplicationSource};
    use anyhow::Context;

    let verified = verify_package_with_manifest_sha256(
        Path::new(&plan.source_package),
        Some(&plan.source_package_sha256),
    )
    .context("The reviewed MSIX application source is absent or changed. Reuse requires the original verified packaging source; otherwise prepare a manual saved-file check")?;
    let labels = &verified.package.project.metadata.labels;
    let compiled = &verified.package.compiled;
    let architecture = match prior.architecture {
        ApplicationArchitecture::X64 => "x64",
        ApplicationArchitecture::X86 => "x86",
        _ => bail!("Unsupported prior application architecture."),
    };
    let expected_receipt = prior
        .receipt_sha256
        .as_deref()
        .context("No retained receipt identity")?;
    let source = match &verified.package.project.application {
        ApplicationSource::PortableDirectory(source) => source,
        _ => bail!("The reviewed package source is not a portable payload."),
    };
    let same_lineage = [
        ("aiw.sourceRunId", prior.run_id.as_str()),
        (
            "aiw.sourceProjectRevisionSha256",
            prior.project_revision_sha256.as_str(),
        ),
        (
            "aiw.sourceManifestSha256",
            prior.manifest.manifest_sha256.as_str(),
        ),
        ("aiw.sourceReceiptSha256", expected_receipt),
    ]
    .into_iter()
    .all(|(key, value)| labels.get(key).map(String::as_str) == Some(value));
    if !same_lineage
        || compiled.portable_manifest_sha256 != prior.manifest.manifest_sha256
        || compiled.portable_entries != prior.manifest.entries
        || compiled.portable_total_size_bytes != prior.manifest.total_size_bytes
        || source.architecture != prior.architecture
        || plan.architecture != architecture
        || plan.executable != prior.executable
        || !compiled.steps.iter().any(|step| {
            matches!(step,
            CompiledAssessmentStep::Launch { path, arguments, .. }
                if path == &prior.executable && arguments.is_empty())
        })
        || !verified.inputs.is_empty()
    {
        bail!(
            "The signed candidate does not have the same verified application source and selected entry as this retained task. Choose its matching source or prepare a manual saved-file check."
        );
    }
    let actual_architecture = verified
        .held
        .execution_architecture(&format!("payload/{}", prior.executable))
        .map_err(anyhow::Error::msg)?;
    if actual_architecture != prior.architecture {
        bail!("The held selected executable no longer has the reviewed PE architecture.");
    }
    let expected_payload = prior
        .manifest
        .entries
        .iter()
        .filter(|entry| entry.kind == PortableContentEntryKind::File)
        .map(|entry| {
            Ok(SignedMsixPayload {
                source: entry.relative_path.clone(),
                destination: format!("App/{}", entry.relative_path),
                size: entry.size_bytes,
                sha256: entry
                    .sha256
                    .clone()
                    .context("Missing reviewed file digest")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if plan.payload != expected_payload {
        bail!(
            "The signed candidate's exact payload differs from the reviewed application inventory. Prepare a manual saved-file check instead."
        );
    }
    verified.revalidate()?;
    Ok(verified)
}

#[cfg(windows)]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayPackageReview {
    schema_version: &'static str,
    package_schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    packaging_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    architecture: Option<aiw_schema::ApplicationArchitecture>,
    package_manifest_sha256: String,
    portable_manifest_sha256: String,
    semantic_sha256: String,
    scenario_id: String,
    candidate_id: String,
    mode: AssessmentMode,
    user_context: AssessmentUserContext,
    network_blocking_requested: bool,
    working_directory: String,
    total_timeout_seconds: u32,
    process_timeout_seconds: u32,
    inputs: Vec<AssessmentInput>,
    steps: Vec<ReplayReviewStep>,
    expected_outputs: Vec<AssessmentAssertion>,
}

#[cfg(windows)]
#[derive(Debug, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ReplayReviewStep {
    StagePortable,
    StageExe,
    Launch {
        entrypoint: String,
        relative_path: String,
        argument_count: usize,
    },
    ExpectExitCode {
        launch_step: usize,
        value: i32,
    },
    ObserveFile {
        path: String,
    },
}

/// Review a verified package snapshot without creating a plan, approval or workspace.
#[cfg(windows)]
pub fn review_package(path: &Path) -> Result<ReplayPackageReview> {
    review_package_with_manifest_sha256(path, None)
}

#[cfg(windows)]
pub fn review_package_with_manifest_sha256(
    path: &Path,
    expected_manifest_sha256: Option<&str>,
) -> Result<ReplayPackageReview> {
    let verified = verify_package_with_manifest_sha256(path, expected_manifest_sha256)?;
    verified.revalidate()?;
    Ok(review_verified_package(&verified))
}

#[cfg(windows)]
fn review_verified_package(verified: &VerifiedApplicationReplayPackage) -> ReplayPackageReview {
    let compiled = &verified.package.compiled;
    let steps = compiled
        .steps
        .iter()
        .map(|step| match step {
            CompiledAssessmentStep::StagePortable => ReplayReviewStep::StagePortable,
            CompiledAssessmentStep::StageExe => ReplayReviewStep::StageExe,
            CompiledAssessmentStep::Launch {
                entrypoint,
                path,
                arguments,
                ..
            } => ReplayReviewStep::Launch {
                entrypoint: entrypoint.clone(),
                relative_path: path.clone(),
                argument_count: arguments.len(),
            },
            CompiledAssessmentStep::ExpectExitCode { launch_step, value } => {
                ReplayReviewStep::ExpectExitCode {
                    launch_step: *launch_step,
                    value: *value,
                }
            }
            CompiledAssessmentStep::ObserveFile { path } => {
                ReplayReviewStep::ObserveFile { path: path.clone() }
            }
        })
        .collect();
    ReplayPackageReview {
        schema_version: "aiw.dev/application-replay-package-review/v0alpha1",
        package_schema_version: verified.package.schema_version.clone(),
        packaging_only: verified.package.is_packaging_only().then_some(true),
        architecture: verified.package.packaging_architecture(),
        package_manifest_sha256: verified.manifest_sha256.clone(),
        portable_manifest_sha256: compiled.portable_manifest_sha256.clone(),
        semantic_sha256: compiled.semantic_sha256.clone(),
        scenario_id: compiled.settings.scenario_id.clone(),
        candidate_id: compiled.settings.candidate_id.clone(),
        mode: compiled.mode,
        user_context: compiled.user_context,
        network_blocking_requested: compiled.network_blocked,
        working_directory: compiled.settings.working_directory.clone(),
        total_timeout_seconds: compiled.settings.total_timeout_seconds,
        process_timeout_seconds: compiled.settings.process_timeout_seconds,
        inputs: compiled.settings.inputs.clone(),
        steps,
        expected_outputs: compiled.settings.assertions.clone(),
    }
}

#[cfg(windows)]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayPackageComparison {
    schema_version: &'static str,
    baseline: ReplayPackageIdentity,
    candidate: ReplayPackageIdentity,
    changes: ReplayPackageChanges,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_review: Option<ReplayPackageReview>,
}

#[cfg(windows)]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReplayPackageIdentity {
    package_manifest_sha256: String,
    semantic_sha256: String,
    portable_manifest_sha256: String,
}

#[cfg(windows)]
impl From<&VerifiedApplicationReplayPackage> for ReplayPackageIdentity {
    fn from(verified: &VerifiedApplicationReplayPackage) -> Self {
        Self {
            package_manifest_sha256: verified.manifest_sha256.clone(),
            semantic_sha256: verified.package.compiled.semantic_sha256.clone(),
            portable_manifest_sha256: verified.package.compiled.portable_manifest_sha256.clone(),
        }
    }
}

#[cfg(windows)]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReplayPackageChanges {
    manifest_bytes: bool,
    project: bool,
    compiled_plan: bool,
    portable_payload: bool,
    inputs: bool,
    steps: bool,
    expected_outputs: bool,
    requested_run_conditions: bool,
}

#[cfg(windows)]
fn same_requested_conditions(left: &CompiledAssessment, right: &CompiledAssessment) -> bool {
    let a = &left.settings;
    let b = &right.settings;
    left.mode == right.mode
        && left.user_context == right.user_context
        && left.network_blocked == right.network_blocked
        && a.scenario_id == b.scenario_id
        && a.candidate_id == b.candidate_id
        && a.working_directory == b.working_directory
        && a.total_timeout_seconds == b.total_timeout_seconds
        && a.process_timeout_seconds == b.process_timeout_seconds
        && a.stdout_max_bytes == b.stdout_max_bytes
        && a.stderr_max_bytes == b.stderr_max_bytes
        && a.file_max_bytes == b.file_max_bytes
}

/// Compare verified declarations while holding both package inventories.
#[cfg(windows)]
pub fn compare_packages(baseline: &Path, candidate: &Path) -> Result<ReplayPackageComparison> {
    compare_packages_inner(baseline, candidate, false)
}

/// Compare the held snapshots and review that same verified candidate.
#[cfg(windows)]
pub fn compare_packages_with_candidate_review(
    baseline: &Path,
    candidate: &Path,
) -> Result<ReplayPackageComparison> {
    compare_packages_inner(baseline, candidate, true)
}

#[cfg(windows)]
fn compare_packages_inner(
    baseline: &Path,
    candidate: &Path,
    include_candidate_review: bool,
) -> Result<ReplayPackageComparison> {
    let baseline = verify_package(baseline)?;
    let candidate = verify_package(candidate)?;
    baseline.revalidate()?;
    candidate.revalidate()?;
    let left = &baseline.package.compiled;
    let right = &candidate.package.compiled;
    Ok(ReplayPackageComparison {
        schema_version: "aiw.dev/application-replay-package-comparison/v0alpha1",
        baseline: (&baseline).into(),
        candidate: (&candidate).into(),
        changes: ReplayPackageChanges {
            manifest_bytes: baseline.manifest_sha256 != candidate.manifest_sha256,
            project: baseline.package.project != candidate.package.project,
            compiled_plan: left != right,
            portable_payload: left.portable_manifest_sha256 != right.portable_manifest_sha256,
            inputs: left.settings.inputs != right.settings.inputs,
            steps: left.steps != right.steps,
            expected_outputs: left.settings.assertions != right.settings.assertions,
            requested_run_conditions: !same_requested_conditions(left, right),
        },
        candidate_review: include_candidate_review.then(|| review_verified_package(&candidate)),
    })
}

/// Publish external run data to one fresh protected destination, manifest last.
#[cfg(windows)]
pub fn export_package(
    project: &Project,
    settings: &AssessmentSettings,
    source: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    parent: &Path,
    leaf: &str,
) -> Result<PathBuf> {
    export_package_with_pin(project, settings, source, inputs, parent, leaf, None)
        .map(|(path, _)| path)
}

#[cfg(windows)]
pub fn export_package_with_pin(
    project: &Project,
    settings: &AssessmentSettings,
    source: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    parent: &Path,
    leaf: &str,
    expected_semantic_sha256: Option<&str>,
) -> Result<(PathBuf, String)> {
    let source = aiw_windows_platform::HeldPortableDirectory::open(source)?;
    let held = ReplayPayload::Directory(&source);
    export_held_package(
        project,
        settings,
        &held,
        inputs,
        parent,
        leaf,
        ReplayCompilation::Assessment(expected_semantic_sha256),
    )
}

/// Turn a standalone assessment's pinned bytes into the existing portable
/// replay payload layout. This authors packaging input, not a standalone
/// replay protocol or a claim that the new portable check was executed.
#[cfg(windows)]
pub fn export_standalone_packaging_source(
    project: &Project,
    settings: &AssessmentSettings,
    source: &Path,
    expected_source_manifest_sha256: &str,
    parent: &Path,
    leaf: &str,
) -> Result<(PathBuf, String)> {
    export_operator_standalone_source(
        project,
        settings,
        source,
        expected_source_manifest_sha256,
        parent,
        leaf,
        ReplayCompilation::Assessment(None),
    )
}

/// A retained x86 assessment is strictly input for unsigned packaging. It
/// reuses the same protected payload writer and manifest verifier; no runner
/// or guest can consume its packaging-only compiled schema.
#[cfg(windows)]
pub(super) fn export_x86_packaging_source(
    project: &Project,
    settings: &AssessmentSettings,
    source: &Path,
    standalone_exe: bool,
    expected_manifest_sha256: &str,
    parent: &Path,
    leaf: &str,
) -> Result<(PathBuf, String)> {
    if !matches!(&project.application, aiw_schema::ApplicationSource::PortableDirectory(source)
        if source.architecture == aiw_schema::ApplicationArchitecture::X86)
    {
        bail!("A retained x86 packaging source must declare the reviewed x86 architecture.");
    }
    if standalone_exe {
        return export_operator_standalone_source(
            project,
            settings,
            source,
            expected_manifest_sha256,
            parent,
            leaf,
            ReplayCompilation::PackagingOnly,
        );
    }
    let source = aiw_windows_platform::HeldPortableDirectory::open(source)?;
    if source.manifest().manifest_sha256 != expected_manifest_sha256 {
        bail!("The retained application differs from its assessed source manifest.");
    }
    export_held_package(
        project,
        settings,
        &ReplayPayload::Directory(&source),
        &BTreeMap::new(),
        parent,
        leaf,
        ReplayCompilation::PackagingOnly,
    )
}

/// Prepare only the selected application bytes from a fresh held inspection.
/// No assessment or run receipt is invented, and the same protected writer
/// verifies the new package before returning the locator.
#[cfg(windows)]
pub(super) fn export_direct_packaging_source(
    source: &Path,
    kind: super::guided_assessment::PortableKind,
    expected_manifest_sha256: &str,
    entry: &str,
    mode: AssessmentMode,
    parent: &Path,
    leaf: &str,
) -> Result<(PathBuf, String)> {
    use super::guided_assessment::PortableKind;
    let directory;
    let file;
    let manifest;
    let held = match kind {
        PortableKind::Folder => {
            directory = aiw_windows_platform::HeldPortableDirectory::open(source)?;
            ReplayPayload::Directory(&directory)
        }
        PortableKind::Exe => {
            file = super::application_assessment::hold_standalone_exe(source)?;
            let observed = file.observation();
            manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
                &observed.sha256,
                observed.size_bytes,
            );
            ReplayPayload::Standalone {
                file: &file,
                manifest: &manifest,
            }
        }
    };
    if held.manifest().manifest_sha256 != expected_manifest_sha256 {
        bail!("The application changed. Inspect it again before preparing a package source.");
    }
    let architecture = held.execution_architecture(entry)?;
    let (project, settings) = super::guided_assessment::direct_packaging_projection(
        held.manifest(),
        entry,
        mode,
        architecture,
    )?;
    // The new source is never placed inside the selected input directory.
    // Hold the canonical fixed destination parent before comparing paths and
    // keep it through the existing create-new protected publication.
    if !super::application_assessment::is_local_disk_path(parent) {
        bail!("Choose a local package-source destination.");
    }
    // The desktop passes the already held canonical VerbatimDisk parent.
    // Normalize only its DOS prefix, then let the same strict root-to-leaf
    // output walker refuse aliases/reparse/remote/invalid components.
    let parent_spelling = parent
        .to_str()
        .ok_or_else(|| anyhow!("Package output must be valid Unicode."))?;
    let ordinary_parent = Path::new(
        parent_spelling
            .strip_prefix(r"\\?\")
            .unwrap_or(parent_spelling),
    );
    let output = aiw_windows_platform::hold_fixed_output_parent(&ordinary_parent.join(leaf))?;
    if let ReplayPayload::Directory(directory) = &held {
        let source_path = directory
            .manifest()
            .root_path
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_lowercase();
        let target_path = output
            .output()
            .to_str()
            .ok_or_else(|| anyhow!("Package output must be valid Unicode."))?
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_lowercase();
        if target_path == source_path || target_path.starts_with(&(source_path + "\\")) {
            bail!(
                "Choose a fresh package-source destination outside the inspected application folder."
            );
        }
    }
    output.revalidate()?;
    let exported = export_held_package(
        &project,
        &settings,
        &held,
        &BTreeMap::new(),
        output.parent(),
        leaf,
        ReplayCompilation::PackagingOnly,
    )?;
    output.revalidate()?;
    Ok(exported)
}

#[cfg(windows)]
fn export_operator_standalone_source(
    project: &Project,
    settings: &AssessmentSettings,
    source: &Path,
    expected_source_manifest_sha256: &str,
    parent: &Path,
    leaf: &str,
    compilation: ReplayCompilation<'_>,
) -> Result<(PathBuf, String)> {
    let held = super::application_assessment::hold_standalone_exe(source)?;
    let observed = held.observation();
    let manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
        &observed.sha256,
        observed.size_bytes,
    );
    if manifest.manifest_sha256 != expected_source_manifest_sha256 {
        bail!("The retained standalone application differs from its assessed source manifest.");
    }
    // A packaging source includes application bytes only. The old operator's
    // input/reference/output are not replay inputs for this new artifact.
    if !settings.inputs.is_empty() {
        bail!("A standalone packaging source cannot include operator test inputs.");
    }
    let source = ReplayPayload::Standalone {
        file: &held,
        manifest: &manifest,
    };
    export_held_package(
        project,
        settings,
        &source,
        &BTreeMap::new(),
        parent,
        leaf,
        compilation,
    )
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum ReplayCompilation<'a> {
    Assessment(Option<&'a str>),
    PackagingOnly,
}

#[cfg(windows)]
fn packaging_entry(compiled: &CompiledAssessment) -> Result<&str> {
    match compiled.steps.as_slice() {
        [
            CompiledAssessmentStep::StagePortable,
            CompiledAssessmentStep::Launch {
                path, arguments, ..
            },
        ] if arguments.is_empty() => Ok(path),
        _ => bail!("The packaging source must contain one reviewed no-argument entry."),
    }
}

#[cfg(windows)]
enum ReplayPayload<'a> {
    Directory(&'a aiw_windows_platform::HeldPortableDirectory),
    Standalone {
        file: &'a aiw_windows_platform::HeldApplicationFile,
        manifest: &'a aiw_probe::PortableContentManifest,
    },
}

#[cfg(windows)]
impl ReplayPayload<'_> {
    fn manifest(&self) -> &aiw_probe::PortableContentManifest {
        match self {
            Self::Directory(directory) => directory.manifest(),
            Self::Standalone { manifest, .. } => manifest,
        }
    }

    fn execution_architecture(&self, path: &str) -> Result<aiw_schema::ApplicationArchitecture> {
        match self {
            Self::Directory(directory) => directory.execution_architecture(path),
            Self::Standalone { file, .. }
                if path == aiw_provider_wsb::assessment::ASSESSMENT_EXE_LEAF =>
            {
                file.execution_architecture()
            }
            _ => return Err(anyhow!("Unexpected standalone packaging entry")),
        }
        .map_err(anyhow::Error::msg)
    }

    fn revalidate(&self) -> Result<()> {
        match self {
            Self::Directory(directory) => directory.revalidate()?,
            Self::Standalone { file, .. } => file.revalidate()?,
        }
        Ok(())
    }
}

#[cfg(windows)]
fn export_held_package(
    project: &Project,
    settings: &AssessmentSettings,
    held: &ReplayPayload<'_>,
    inputs: &BTreeMap<String, PathBuf>,
    parent: &Path,
    leaf: &str,
    compilation: ReplayCompilation<'_>,
) -> Result<(PathBuf, String)> {
    use aiw_probe::PortableContentEntryKind as Kind;
    use aiw_windows_platform::{CreatedWorkspaceDirectory, HeldApplicationFile};
    use sha2::{Digest, Sha256};
    let compiled = match compilation {
        ReplayCompilation::Assessment(_) => compile_assessment(project, settings, held.manifest()),
        ReplayCompilation::PackagingOnly => {
            compile_portable_packaging_source(project, settings, held.manifest())
        }
    }
    .map_err(|e| anyhow!("package capability blocked: {e:?}"))?;
    if matches!(compilation, ReplayCompilation::Assessment(Some(expected)) if expected != compiled.semantic_sha256)
    {
        bail!(
            "The assessment changed after preview. Preview the selected inputs again before exporting."
        );
    }

    let package = ApplicationReplayPackage {
        schema_version: REPLAY_PACKAGE_SCHEMA.into(),
        project: project.clone(),
        compiled,
    };
    package.validate()?;
    if let Some(expected_architecture) = package.packaging_architecture()
        && held.execution_architecture(packaging_entry(&package.compiled)?)?
            != expected_architecture
    {
        bail!("The held application differs from the reviewed PE architecture.");
    }
    let manifest_bytes = serde_json::to_vec_pretty(&package)?;
    if manifest_bytes.len() > 2 * 1024 * 1024 {
        bail!("package manifest exceeds the supported 2MiB bound");
    }
    if inputs.keys().collect::<BTreeSet<_>>() != settings.inputs.iter().map(|i| &i.id).collect() {
        bail!("package input IDs differ from reviewed workflow");
    }
    let mut sources = Vec::new();
    for input in &settings.inputs {
        let file = HeldApplicationFile::open_bounded(&inputs[&input.id], settings.file_max_bytes)?;
        if file.observation().sha256 != input.sha256
            || file.observation().size_bytes != input.size_bytes
        {
            bail!("package input content differs");
        }
        sources.push(file);
    }
    let root = CreatedWorkspaceDirectory::create_protected(parent, leaf)?;
    let destination = root.final_path().to_path_buf();
    let payload = root.create_directory_new("payload")?;
    let mut directories = BTreeMap::from([(String::new(), payload)]);
    for entry in &package.compiled.portable_entries {
        let (parent, name) = entry
            .relative_path
            .rsplit_once('/')
            .unwrap_or(("", &entry.relative_path));
        if entry.kind == Kind::Directory {
            let directory = directories[parent].create_portable_payload_directory(name)?;
            directories.insert(entry.relative_path.clone(), directory);
        } else {
            let directory_file;
            let file = match held {
                ReplayPayload::Directory(directory) => {
                    directory_file = HeldApplicationFile::open_bounded(
                        &Path::new(&directory.manifest().root_path)
                            .join(entry.relative_path.replace('/', "\\")),
                        entry.size_bytes,
                    )?;
                    &directory_file
                }
                ReplayPayload::Standalone { file, .. }
                    if entry.relative_path == aiw_provider_wsb::assessment::ASSESSMENT_EXE_LEAF =>
                {
                    file
                }
                ReplayPayload::Standalone { .. } => bail!("Unexpected standalone payload entry"),
            };
            if file.observation().sha256 != entry.sha256.as_deref().unwrap_or("")
                || file.observation().size_bytes != entry.size_bytes
            {
                bail!("portable content changed during packaging; partial destination preserved");
            }
            let mut copy = directories[parent].create_portable_payload_file(name)?;
            file.copy_to(copy.as_file_mut())?;
            copy.as_file_mut().sync_all()?;
            file.revalidate()?;
        }
    }
    let input_directory = root.create_directory_new("inputs")?;
    for (index, file) in sources.iter().enumerate() {
        let mut copy = input_directory.create_file_new(&format!("input-{index:04}.bin"))?;
        file.copy_to(copy.as_file_mut())?;
        copy.as_file_mut().sync_all()?;
        file.revalidate()?;
    }
    held.revalidate()?;
    let mut manifest = root.create_file_new("package.json")?;
    manifest.as_file_mut().write_all(&manifest_bytes)?;
    manifest.as_file_mut().sync_all()?;
    drop(manifest);
    drop(input_directory);
    drop(directories);
    root.revalidate()?;
    drop(root);
    let manifest_sha256 = hex::encode(Sha256::digest(&manifest_bytes));
    let verified = verify_package_with_manifest_sha256(&destination, Some(&manifest_sha256))?;
    verified.revalidate()?;
    Ok((destination, manifest_sha256))
}

#[cfg(test)]
#[test]
fn replay_manifest_parse_errors_distinguish_schema_and_truncation() {
    let duplicate = b"{\n  \"schemaVersion\": \"v1\",\n  \"schemaVersion\": \"duplicate\"\n}";
    let error = parse_replay_manifest(duplicate).unwrap_err();
    assert_eq!(error.line, 3);
    assert!(error.column > 0);
    assert_eq!(
        error.description,
        "JSON does not match the replay manifest schema"
    );
    assert!(!error.to_string().contains("duplicate"));

    let partial = b"{\n  \"schemaVersion\": ";
    let error = parse_replay_manifest(partial).unwrap_err();
    assert_eq!(error.line, 2);
    assert_eq!(error.description, "unexpected end of JSON");

    let syntax = b"{\n  \"schemaVersion\" = \"v1\"\n}";
    let error = parse_replay_manifest(syntax).unwrap_err();
    assert_eq!(error.line, 2);
    assert_eq!(error.description, "invalid JSON syntax");
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    fn fixture() -> (
        PathBuf,
        PathBuf,
        Project,
        AssessmentSettings,
        BTreeMap<String, PathBuf>,
    ) {
        let root = std::env::temp_dir().join(format!(
            "aiw-generic-package-test-{}-{}",
            std::process::id(),
            nonce()
        ));
        std::fs::create_dir(&root).unwrap();
        let source = root.join("source");
        std::fs::create_dir(&source).unwrap();
        // Inert synthetic metadata test bytes; never a runnable fixture.
        std::fs::write(source.join("tool.exe"), b"inert synthetic payload").unwrap();
        let input = root.join("input.bin");
        std::fs::write(&input, b"test data").unwrap();
        let held = aiw_windows_platform::HeldPortableDirectory::open(&source).unwrap();
        let project: Project = serde_json::from_value(serde_json::json!({
            "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
            "metadata":{"name":"unlisted-package","displayName":"Unlisted input","owner":"local"},
            "application":{"type":"portableDirectory","path":"external","contentManifestSha256":held.manifest().manifest_sha256,"architecture":"x64","entryPoints":[{"id":"main","path":"tool.exe"}]},
            "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","allowClipboard":false,"allowHostFileAccess":false,"allowHostRegistryAccess":false,"requireDescendantCoverage":false},
            "candidates":[{"id":"ordinary","type":"unpackagedBaseline","config":{"type":"baseline"}}],
            "scenarios":[{"id":"workflow","description":"Inert packaging contract only","steps":[{"type":"install"},{"type":"launch","entrypoint":"main","arguments":["input.bin"]},{"type":"expectExitCode","value":0}]}],
            "assertions":{"requireEffectiveBackendMatch":true,"requireTargetTokenEvidence":true,"requireExpectedChildCoverage":false,"requireOfflineCanaryDenied":false,"failOnEvidenceTruncation":true}
        })).unwrap();
        let settings: AssessmentSettings = serde_json::from_value(serde_json::json!({
            "schemaVersion":aiw_provider_wsb::assessment::ASSESSMENT_SETTINGS_SCHEMA,"scenarioId":"workflow","candidateId":"ordinary","workingDirectory":".",
            "inputs":[{"id":"input","path":"input.bin","sha256":hex::encode(Sha256::digest(b"test data")),"sizeBytes":9}],
            "assertions":[{"id":"stdout","target":{"type":"stdout","launchStep":1},"expectedSizeBytes":0}],"totalTimeoutSeconds":60,"processTimeoutSeconds":20,"stdoutMaxBytes":4096,"stderrMaxBytes":4096,"fileMaxBytes":8192
        })).unwrap();
        (
            root,
            source,
            project,
            settings,
            BTreeMap::from([("input".into(), input)]),
        )
    }
    #[test]
    fn replay_package_rejects_compiled_standalone_exe_assessment() {
        let (root, _, project, settings, _) = fixture();
        std::fs::remove_dir_all(root).unwrap();
        let mut project = serde_json::to_value(project).unwrap();
        let hash = hex::encode(Sha256::digest(b"inert"));
        project["application"] = serde_json::json!({
            "type":"exe","path":"control.exe","sha256":hash,"architecture":"x64",
            "entryPoints":[{"id":"main","path":"payload.exe","arguments":["input.bin"]}]
        });
        project["scenarios"][0]["steps"] = serde_json::json!([
            {"type":"launch","entrypoint":"main"},{"type":"expectExitCode","value":0}
        ]);
        let project = serde_json::from_value(project).unwrap();
        let manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(&hash, 5);
        let compiled = compile_assessment(&project, &settings, &manifest).unwrap();
        assert!(compiled.is_standalone_exe());
        let package = ApplicationReplayPackage {
            schema_version: REPLAY_PACKAGE_SCHEMA.into(),
            project,
            compiled,
        };
        assert_eq!(
            package
                .validate()
                .unwrap_err()
                .downcast_ref::<ReplayValidationError>(),
            Some(&ReplayValidationError::InvalidPlan)
        );
    }

    #[test]
    fn standalone_packaging_source_uses_exact_single_file_and_no_test_inputs() {
        let (root, _, project, mut settings, _) = fixture();
        let source = root.join("retained.exe");
        let bytes = b"inert standalone packaging bytes";
        std::fs::write(&source, bytes).unwrap();
        let manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
            &hex::encode(Sha256::digest(bytes)),
            bytes.len() as u64,
        );
        let mut project = serde_json::to_value(project).unwrap();
        project["application"]["contentManifestSha256"] =
            serde_json::json!(manifest.manifest_sha256);
        project["application"]["entryPoints"][0]["path"] = serde_json::json!("payload.exe");
        project["scenarios"][0]["steps"][1]["arguments"] = serde_json::json!([]);
        let project: Project = serde_json::from_value(project).unwrap();
        assert!(
            export_standalone_packaging_source(
                &project,
                &settings,
                &source,
                &manifest.manifest_sha256,
                &root,
                "with-input"
            )
            .is_err()
        );
        assert!(!root.join("with-input").exists());
        settings.inputs.clear();
        assert!(
            export_standalone_packaging_source(
                &project,
                &settings,
                &source,
                &"0".repeat(64),
                &root,
                "wrong-pin"
            )
            .is_err()
        );
        assert!(!root.join("wrong-pin").exists());
        let (output, pin) = export_standalone_packaging_source(
            &project,
            &settings,
            &source,
            &manifest.manifest_sha256,
            &root,
            "package",
        )
        .unwrap();
        let verified = verify_package_with_manifest_sha256(&output, Some(&pin)).unwrap();
        assert_eq!(
            verified.package.compiled.portable_manifest_sha256,
            manifest.manifest_sha256
        );
        assert_eq!(verified.package.compiled.portable_entries, manifest.entries);
        assert!(verified.inputs.is_empty());
        assert_eq!(
            std::fs::read(verified.source.join("payload.exe")).unwrap(),
            bytes
        );
        assert_eq!(std::fs::read(&source).unwrap(), bytes);
        drop(verified);
        assert!(
            export_standalone_packaging_source(
                &project,
                &settings,
                &source,
                &manifest.manifest_sha256,
                &root,
                "package"
            )
            .is_err()
        );
        std::fs::write(&source, b"changed standalone bytes").unwrap();
        assert!(
            export_standalone_packaging_source(
                &project,
                &settings,
                &source,
                &manifest.manifest_sha256,
                &root,
                "changed"
            )
            .is_err()
        );
        assert!(!root.join("changed").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retained_operator_source_authoring_preserves_mode_and_only_application_payload() {
        use aiw_runner::WsbPortableOperatorPackageSource;
        let (root, folder, _, _, _) = fixture();
        let held = aiw_windows_platform::HeldPortableDirectory::open(&folder).unwrap();
        let folder_manifest = held.manifest().clone();
        drop(held);
        let exe = root.join("single.exe");
        let bytes = b"inert standalone bytes";
        std::fs::write(&exe, bytes).unwrap();
        let single_manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
            &hex::encode(Sha256::digest(bytes)),
            bytes.len() as u64,
        );
        for (index, (source, manifest, standalone, entry)) in [
            (folder, folder_manifest, false, "tool.exe"),
            (exe, single_manifest, true, "payload.exe"),
        ]
        .into_iter()
        .enumerate()
        {
            let original = manifest.clone();
            let (output, pin) = super::super::guided_assessment::export_operator_packaging_source(
                WsbPortableOperatorPackageSource {
                    source,
                    manifest,
                    standalone_exe: standalone,
                    executable: entry.into(),
                    architecture: aiw_schema::ApplicationArchitecture::X64,
                    mode: AssessmentMode::ClassicAppContainer,
                    run_id: "retained-run".into(),
                    project_revision_sha256: "a".repeat(64),
                    receipt_sha256: Some("b".repeat(64)),
                },
                &root,
                &format!("candidate-{index}"),
            )
            .unwrap();
            let verified = verify_package_with_manifest_sha256(&output, Some(&pin)).unwrap();
            assert_eq!(verified.package.compiled.portable_entries, original.entries);
            assert_eq!(
                verified.package.compiled.portable_manifest_sha256,
                original.manifest_sha256
            );
            assert_eq!(
                verified.package.compiled.mode,
                AssessmentMode::ClassicAppContainer
            );
            assert!(verified.inputs.is_empty());
            assert!(verified.package.compiled.settings.inputs.is_empty());
            assert_eq!(
                verified.package.project.metadata.labels["aiw.sourceRunId"],
                "retained-run"
            );
            assert_eq!(
                verified.package.project.metadata.labels["aiw.sourceReceiptSha256"],
                "b".repeat(64)
            );
            assert!(
                verified.package.project.scenarios[0]
                    .description
                    .contains("not executed")
            );
            assert!(verified.package.compiled.steps.iter().any(|step| matches!(step,
                CompiledAssessmentStep::Launch { path, arguments, .. } if path == entry && arguments.is_empty())));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_task_source_requires_held_exact_lineage_payload_and_selected_pe() {
        use aiw_probe::{PortableContentEntryKind, PortableMsixV1Plan, SignedMsixPayload};
        use aiw_runner::WsbPortableOperatorPackageSource;
        use aiw_schema::ApplicationArchitecture;

        let (root, folder, _, _, _) = fixture();
        for (index, (architecture, machine, magic, name)) in [
            (ApplicationArchitecture::X64, 0x8664u16, 0x20bu16, "x64"),
            (ApplicationArchitecture::X86, 0x014cu16, 0x10bu16, "x86"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut bytes = vec![0u8; 256];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[60] = 64;
            bytes[64..68].copy_from_slice(b"PE\0\0");
            bytes[68..70].copy_from_slice(&machine.to_le_bytes());
            bytes[84..86].copy_from_slice(&112u16.to_le_bytes());
            bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
            bytes[88..90].copy_from_slice(&magic.to_le_bytes());
            std::fs::write(folder.join("tool.exe"), &bytes).unwrap();
            let held = aiw_windows_platform::HeldPortableDirectory::open(&folder).unwrap();
            let manifest = held.manifest().clone();
            drop(held);
            let prior = |receipt: char| WsbPortableOperatorPackageSource {
                source: folder.clone(),
                manifest: manifest.clone(),
                standalone_exe: false,
                executable: "tool.exe".into(),
                architecture,
                mode: AssessmentMode::Ordinary,
                run_id: "retained-saved-task".into(),
                project_revision_sha256: "a".repeat(64),
                receipt_sha256: Some(receipt.to_string().repeat(64)),
            };
            let (package, pin) = super::super::guided_assessment::export_operator_packaging_source(
                prior('b'),
                &root,
                &format!("saved-task-{index}"),
            )
            .unwrap();
            let payload = manifest
                .entries
                .iter()
                .filter(|e| e.kind == PortableContentEntryKind::File)
                .map(|e| SignedMsixPayload {
                    source: e.relative_path.clone(),
                    destination: format!("App/{}", e.relative_path),
                    size: e.size_bytes,
                    sha256: e.sha256.clone().unwrap(),
                })
                .collect();
            // Inert typed post-verifier projection: the source check itself
            // needs no signature, worker, installation or application launch.
            let plan = PortableMsixV1Plan {
                schema: "aiw.dev/portable-msix-candidate/v1".into(),
                source_package: package.to_string_lossy().trim_start_matches(r"\\?\").into(),
                source_package_sha256: pin,
                name: "AIW.SavedTaskControl".into(),
                publisher: "CN=Test".into(),
                version: "1.0.0.0".into(),
                architecture: name.into(),
                full_trust: false,
                internet_client: false,
                executable: "tool.exe".into(),
                payload,
                manifest_sha256: "c".repeat(64),
                logo_sha256: "d".repeat(64),
                verification_engine: "test-only".into(),
                verification_engine_sha256: "e".repeat(64),
                make_appx_sha256: "f".repeat(64),
                output: "unused.msix".into(),
            };
            let verified = verify_saved_task_source(&plan, &prior('b')).unwrap();
            assert_eq!(verified.package.compiled.portable_entries, manifest.entries);
            verified.revalidate().unwrap();
            drop(verified);

            assert!(verify_saved_task_source(&plan, &prior('9')).is_err());
            let mut wrong = plan.clone();
            wrong.executable = "different.exe".into();
            assert!(verify_saved_task_source(&wrong, &prior('b')).is_err());
            let mut wrong = plan.clone();
            wrong.architecture = if name == "x64" { "x86" } else { "x64" }.into();
            assert!(verify_saved_task_source(&wrong, &prior('b')).is_err());
            let mut wrong = plan.clone();
            wrong.payload[0].sha256 = "0".repeat(64);
            assert!(verify_saved_task_source(&wrong, &prior('b')).is_err());

            // A changed label with a matching revised package.json pin and
            // unchanged actual payload still cannot claim this prior lineage.
            let path = package.join("package.json");
            let mut manifest_json: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            manifest_json["project"]["metadata"]["labels"]["aiw.sourceRunId"] =
                serde_json::json!("unrelated-run");
            let raw = serde_json::to_vec(&manifest_json).unwrap();
            std::fs::write(&path, &raw).unwrap();
            let mut changed = plan.clone();
            changed.source_package_sha256 = hex::encode(Sha256::digest(&raw));
            assert!(
                verify_package_with_manifest_sha256(&package, Some(&changed.source_package_sha256))
                    .is_ok()
            );
            assert!(verify_saved_task_source(&changed, &prior('b')).is_err());
            assert!(verify_saved_task_source(&plan, &prior('b')).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retained_x86_packaging_source_is_held_data_only_and_rejects_wrong_pe() {
        use aiw_runner::WsbPortableOperatorPackageSource;
        use aiw_schema::ApplicationArchitecture;
        use sha2::{Digest, Sha256};
        let (root, folder, _, _, _) = fixture();
        let mut bytes = vec![0u8; 200];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x014cu16.to_le_bytes());
        bytes[84..86].copy_from_slice(&96u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        std::fs::write(folder.join("tool.exe"), &bytes).unwrap();
        let held = aiw_windows_platform::HeldPortableDirectory::open(&folder).unwrap();
        let folder_manifest = held.manifest().clone();
        drop(held);
        let exe = root.join("single.exe");
        std::fs::write(&exe, &bytes).unwrap();
        let single_manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
            &hex::encode(Sha256::digest(&bytes)),
            bytes.len() as u64,
        );
        let retained =
            |source, manifest, standalone_exe, executable: &str| WsbPortableOperatorPackageSource {
                source,
                manifest,
                standalone_exe,
                executable: executable.into(),
                architecture: ApplicationArchitecture::X86,
                mode: AssessmentMode::ClassicAppContainer,
                run_id: "retained-x86".into(),
                project_revision_sha256: "a".repeat(64),
                receipt_sha256: Some("b".repeat(64)),
            };
        for (index, (source, manifest, standalone, entry)) in [
            (folder, folder_manifest, false, "tool.exe"),
            (exe, single_manifest, true, "payload.exe"),
        ]
        .into_iter()
        .enumerate()
        {
            let original = manifest.clone();
            let (output, pin) = super::super::guided_assessment::export_operator_packaging_source(
                retained(source, manifest, standalone, entry),
                &root,
                &format!("x86-{index}"),
            )
            .unwrap();
            let verified = verify_package_with_manifest_sha256(&output, Some(&pin)).unwrap();
            assert!(verified.package.is_packaging_only());
            assert_eq!(verified.package.compiled.portable_entries, original.entries);
            assert_eq!(
                verified.package.compiled.portable_manifest_sha256,
                original.manifest_sha256
            );
            assert!(verified.package.compiled.validate().is_err());
            assert!(verified.inputs.is_empty());
            assert!(verified.package.compiled.settings.assertions.is_empty());
            assert_eq!(packaging_entry(&verified.package.compiled).unwrap(), entry);
            assert_eq!(
                verified.package.project.metadata.labels["aiw.sourceRunId"],
                "retained-x86"
            );
            assert_eq!(std::fs::read(verified.source.join(entry)).unwrap(), bytes);
            let review = serde_json::to_value(review_verified_package(&verified)).unwrap();
            assert_eq!(review["architecture"], "x86");
            assert_eq!(review["packagingOnly"], true);
            drop(verified);
            let error = super::super::application_assessment::prepare_package_for_review_with_manifest_sha256(
                &output, Some(&pin), &root.join("absent-agent.exe"), &"c".repeat(64), &root, "test",
            ).err().unwrap();
            assert!(error.to_string().contains("packaging only"));
        }
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&112u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        let wrong = root.join("wrong.exe");
        std::fs::write(&wrong, &bytes).unwrap();
        let wrong_manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
            &hex::encode(Sha256::digest(&bytes)),
            bytes.len() as u64,
        );
        assert!(
            super::super::guided_assessment::export_operator_packaging_source(
                retained(wrong, wrong_manifest, true, "payload.exe"),
                &root,
                "wrong-architecture",
            )
            .is_err()
        );
        assert!(!root.join("wrong-architecture").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn direct_packaging_sources_measure_both_architectures_without_any_run() {
        use super::super::guided_assessment::{
            PortableKind, export_direct_packaging_source, inspect_executables,
        };
        use aiw_schema::ApplicationArchitecture;
        let (root, folder, _, _, _) = fixture();
        let exe = root.join("single.exe");
        let companion = b"application companion";
        std::fs::write(folder.join("companion.txt"), companion).unwrap();
        for (architecture, machine, magic, optional_size, mode) in [
            (
                ApplicationArchitecture::X86,
                0x014cu16,
                0x10bu16,
                96u16,
                AssessmentMode::ClassicAppContainer,
            ),
            (
                ApplicationArchitecture::X64,
                0x8664u16,
                0x20bu16,
                112u16,
                AssessmentMode::Ordinary,
            ),
        ] {
            // Inert bounded PE headers exercise the real held-file classifier,
            // not an architecture supplied by the caller or a live application.
            let mut bytes = vec![0u8; 200];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[60] = 64;
            bytes[64..68].copy_from_slice(b"PE\0\0");
            bytes[68..70].copy_from_slice(&machine.to_le_bytes());
            bytes[84..86].copy_from_slice(&optional_size.to_le_bytes());
            bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
            bytes[88..90].copy_from_slice(&magic.to_le_bytes());
            std::fs::write(folder.join("tool.exe"), &bytes).unwrap();
            std::fs::write(&exe, &bytes).unwrap();
            for (source, kind, entry, suffix) in [
                (&folder, PortableKind::Folder, "tool.exe", "folder"),
                (&exe, PortableKind::Exe, "payload.exe", "exe"),
            ] {
                let inspected = inspect_executables(source, kind).unwrap();
                assert_eq!(inspected.architectures[entry], architecture);
                assert!(
                    export_direct_packaging_source(
                        source,
                        kind,
                        &"0".repeat(64),
                        entry,
                        mode,
                        &root,
                        "drifted"
                    )
                    .is_err()
                );
                assert!(!root.join("drifted").exists());
                assert!(
                    export_direct_packaging_source(
                        source,
                        kind,
                        &inspected.manifest_sha256,
                        "unknown.exe",
                        mode,
                        &root,
                        "wrong-entry"
                    )
                    .is_err()
                );
                assert!(!root.join("wrong-entry").exists());
                if kind == PortableKind::Folder {
                    assert!(
                        export_direct_packaging_source(
                            source,
                            kind,
                            &inspected.manifest_sha256,
                            entry,
                            mode,
                            &folder,
                            "inside"
                        )
                        .is_err()
                    );
                    assert!(!folder.join("inside").exists());
                }
                let leaf = format!("direct-{architecture:?}-{suffix}");
                let (output, pin) = export_direct_packaging_source(
                    source,
                    kind,
                    &inspected.manifest_sha256,
                    entry,
                    mode,
                    &root,
                    &leaf,
                )
                .unwrap();
                let verified = verify_package_with_manifest_sha256(&output, Some(&pin)).unwrap();
                assert!(verified.package.is_packaging_only());
                assert_eq!(
                    verified.package.packaging_architecture(),
                    Some(architecture)
                );
                assert_eq!(
                    verified.package.compiled.portable_manifest_sha256,
                    inspected.manifest_sha256
                );
                assert_eq!(verified.package.compiled.mode, mode);
                assert!(verified.package.project.metadata.labels.is_empty());
                assert!(verified.package.compiled.validate().is_err());
                assert!(verified.inputs.is_empty());
                assert!(verified.package.compiled.settings.assertions.is_empty());
                assert!(verified.package.compiled.settings.inputs.is_empty());
                assert_eq!(packaging_entry(&verified.package.compiled).unwrap(), entry);
                assert_eq!(std::fs::read(verified.source.join(entry)).unwrap(), bytes);
                if kind == PortableKind::Folder {
                    assert_eq!(
                        std::fs::read(verified.source.join("companion.txt")).unwrap(),
                        companion
                    );
                }
                let review = serde_json::to_value(review_verified_package(&verified)).unwrap();
                assert_eq!(
                    review["architecture"],
                    serde_json::to_value(architecture).unwrap()
                );
                assert_eq!(review["packagingOnly"], true);
                // A self-consistent opposite architecture declaration is
                // rejected by actual PE measurement, not merely stale hashes.
                let mut forged = verified.package.clone();
                drop(verified);
                let aiw_schema::ApplicationSource::PortableDirectory(spec) =
                    &mut forged.project.application
                else {
                    unreachable!()
                };
                spec.architecture = if architecture == ApplicationArchitecture::X86 {
                    ApplicationArchitecture::X64
                } else {
                    ApplicationArchitecture::X86
                };
                let payload =
                    aiw_windows_platform::HeldPortableDirectory::open(&output.join("payload"))
                        .unwrap();
                forged.compiled = compile_portable_packaging_source(
                    &forged.project,
                    &forged.compiled.settings,
                    payload.manifest(),
                )
                .unwrap();
                drop(payload);
                let refused = super::super::application_assessment::prepare_package_for_review_with_manifest_sha256(
                    &output, Some(&pin), &root.join("absent-agent.exe"), &"c".repeat(64), &root, "test",
                ).err().unwrap();
                assert!(refused.to_string().contains("packaging only"));
                assert!(
                    export_direct_packaging_source(
                        source,
                        kind,
                        &inspected.manifest_sha256,
                        entry,
                        mode,
                        &root,
                        &leaf
                    )
                    .is_err()
                );
                std::fs::write(
                    output.join("package.json"),
                    serde_json::to_vec_pretty(&forged).unwrap(),
                )
                .unwrap();
                let refusal = verify_package(&output).err().unwrap();
                assert!(refusal.to_string().contains("reviewed PE architecture"));
                assert_eq!(
                    inspect_executables(source, kind).unwrap().manifest_sha256,
                    inspected.manifest_sha256
                );
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_package_roundtrip_recompiles_same_data_and_refuses_drift() {
        let (root, source, mut project, settings, inputs) = fixture();
        let catalog_bytes = b"opaque message catalog bytes";
        {
            let locale = aiw_windows_platform::CreatedWorkspaceDirectory::create_protected(
                &source, "locale",
            )
            .unwrap();
            let valencia = locale
                .create_portable_payload_directory("ca@valencia")
                .unwrap();
            let messages = valencia.create_directory_new("LC_MESSAGES").unwrap();
            let mut catalog = messages.create_file_new("vlc.mo").unwrap();
            catalog.as_file_mut().write_all(catalog_bytes).unwrap();
        }
        let held = aiw_windows_platform::HeldPortableDirectory::open(&source).unwrap();
        let aiw_schema::ApplicationSource::PortableDirectory(source_spec) =
            &mut project.application
        else {
            unreachable!("test fixture must declare a portable source");
        };
        source_spec.content_manifest_sha256 = held.manifest().manifest_sha256.clone();
        drop(held);

        let reviewed = super::super::application_assessment::preview(&project, &settings, &source)
            .unwrap()
            .compiled
            .unwrap()
            .semantic_sha256;
        let mut changed = settings.clone();
        changed.process_timeout_seconds -= 1;
        let mismatch = export_package_with_pin(
            &project,
            &changed,
            &source,
            &inputs,
            &root,
            "unreviewed",
            Some(&reviewed),
        )
        .unwrap_err();
        assert!(mismatch.to_string().contains("changed after preview"));
        assert!(!root.join("unreviewed").exists());
        let (destination, manifest_pin) = export_package_with_pin(
            &project,
            &settings,
            &source,
            &inputs,
            &root,
            "package",
            Some(&reviewed),
        )
        .unwrap();
        let verified =
            verify_package_with_manifest_sha256(&destination, Some(&manifest_pin)).unwrap();
        assert_eq!(
            std::fs::read(
                verified
                    .source
                    .join(r"locale\ca@valencia\LC_MESSAGES\vlc.mo")
            )
            .unwrap(),
            catalog_bytes
        );
        let preview = super::super::application_assessment::preview(
            &verified.package.project,
            &verified.package.compiled.settings,
            &verified.source,
        )
        .unwrap();
        assert_eq!(preview.compiled.as_ref(), Some(&verified.package.compiled));
        assert_eq!(preview.application_executions, 0);
        assert_eq!(
            std::fs::read(&verified.inputs["input"]).unwrap(),
            b"test data"
        );
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(verified.source.join("tool.exe"))
                .is_err()
        );
        verified.revalidate().unwrap();
        drop(verified);
        assert!(export_package(&project, &settings, &source, &inputs, &root, "package").is_err());
        std::fs::write(destination.join("approval.json"), b"{}").unwrap();
        assert!(verify_package(&destination).is_err());
        let second =
            export_package(&project, &settings, &source, &inputs, &root, "second").unwrap();
        let extra =
            aiw_windows_platform::CreatedWorkspaceDirectory::create_protected(&root, "extra")
                .unwrap();
        let extra_file = extra.final_path().join("extra.bin");
        let mut file = extra.create_file_new("extra.bin").unwrap();
        file.as_file_mut().write_all(b"inert").unwrap();
        file.as_file_mut().sync_all().unwrap();
        drop(file);
        drop(extra);
        let moved = second.join("extra.bin");
        std::fs::rename(extra_file, &moved).unwrap();
        let rejected = verify_package(&second).err().unwrap();
        assert_eq!(
            rejected.downcast_ref(),
            Some(&ReplayValidationError::InventoryMismatch {
                missing: 0,
                unexpected: 1,
                wrong_kind: 0,
            }),
            "{rejected:#}"
        );
        std::fs::remove_file(moved).unwrap();
        std::fs::write(second.join("payload").join("tool.exe"), b"changed payload").unwrap();
        let rejected = verify_package(&second).err().unwrap();
        assert_eq!(
            rejected.downcast_ref(),
            Some(&ReplayValidationError::ContentMismatch),
            "{rejected:#}"
        );
    }
    #[test]
    fn replay_accepts_a_payload_at_the_portable_depth_limit() {
        struct TestRoot(PathBuf);
        impl Drop for TestRoot {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }

        let (root, source, mut project, settings, inputs) = fixture();
        let root = TestRoot(root);
        let mut deepest = source.clone();
        for _ in 0..63 {
            deepest.push("d");
            std::fs::create_dir(&deepest).unwrap();
        }
        std::fs::write(deepest.join("extra.bin"), b"additional input").unwrap();
        let held = aiw_windows_platform::HeldPortableDirectory::open(&source).unwrap();
        let aiw_schema::ApplicationSource::PortableDirectory(source_spec) =
            &mut project.application
        else {
            unreachable!("test fixture must declare a portable source");
        };
        source_spec.content_manifest_sha256 = held.manifest().manifest_sha256.clone();
        drop(held);

        let destination =
            export_package(&project, &settings, &source, &inputs, &root.0, "package").unwrap();
        let verified = verify_package(&destination).unwrap();
        assert_eq!(verified.package.compiled.portable_entries.len(), 65);
        assert!(aiw_windows_platform::HeldPortableDirectory::open(&destination).is_err());
        verified.revalidate().unwrap();
    }

    #[test]
    fn package_rejects_input_and_plan_drift_without_creating_destination() {
        let (root, source, project, settings, inputs) = fixture();
        std::fs::write(&inputs["input"], b"drift").unwrap();
        assert!(export_package(&project, &settings, &source, &inputs, &root, "rejected").is_err());
        assert!(!root.join("rejected").exists());
        std::fs::write(&inputs["input"], b"test data").unwrap();
        let destination =
            export_package(&project, &settings, &source, &inputs, &root, "valid").unwrap();
        let mut package = verify_package(&destination).unwrap().package;
        package.project.metadata.display_name = "Another unlisted input".into();
        package.validate().unwrap();
        package.schema_version = "aiw.dev/application-replay-package/v999".into();
        assert_eq!(
            package.validate().unwrap_err().downcast_ref(),
            Some(&ReplayValidationError::UnsupportedSchema)
        );
        package.schema_version = REPLAY_PACKAGE_SCHEMA.into();
        package.compiled.settings.process_timeout_seconds += 1;
        assert_eq!(
            package.validate().unwrap_err().downcast_ref(),
            Some(&ReplayValidationError::InvalidPlan)
        );
    }
}
