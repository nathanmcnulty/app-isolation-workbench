#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use aiw_admin_workflow as admin_workflow;
use aiw_admin_workflow::approval_review;

use aiw_core::{
    AnalystReport, AnalystReportValidation, CanaryObservationSet, CanaryPlan, CanaryReport,
    RunSummary, compare_runs, evaluate_canaries, validate_analyst_report,
};
use aiw_evidence::{
    AssessmentBundleManifest, AssessmentBundleSpec, BundleVerification, EvidenceRecord,
    build_assessment_bundle, verify_assessment_bundle, verify_records,
};
use aiw_orchestrator::{
    AiwError, ApprovalRecord, CancellationRequest, LegacyRunPlanV0Alpha1, LegacyRunPlanV0Alpha2,
    RecoveryStatus, RunEvent, RunLayout, RunPlan, RunResult, WsbRevocationRecord,
    project_revision_hash,
};
use aiw_probe::{
    APPLICATION_FILE_AUTHORITY_SCHEMA, ApplicationFileAuthority, ApplicationFileImportReceipt,
    ApplicationFileImportVerification, ApplicationInspection, ApplicationInspectionError,
    ApplicationInspectionKind, PortableContentManifest, PortableDirectoryAuthority,
    PortableDirectoryImportReceipt, PortableDirectoryImportVerification, ReadinessState,
    WindowsSandboxReadiness, WorkspaceBindingEvidence, inspect_application_source, probe_host,
};
use aiw_provider_mxc::{MxcGoldenProbePlan, plan_capability_probe, plan_golden_probe};
use aiw_provider_wsb::{
    BambuScenarioCompileError, CompiledBambuScenario, CompiledMsiScenario, ScenarioCompileError,
    WindowsSandboxCliLifecyclePlan, WindowsSandboxCompletionExpectation,
    WindowsSandboxCompletionReceipt, WindowsSandboxCompletionVerification, WindowsSandboxPlan,
    compile_bambu_studio_info_scenario, plan_cli_lifecycle, render_config, validate_host_mappings,
    verify_completion_receipt,
};
use aiw_runner::{
    RunnerError, SessionTransaction, WsbGoldenProbeExecution, WsbGoldenProbeStart,
    WsbMsiReportSetInput, WsbPlanningImportReceipt, WsbPlanningImportResult, WsbPreparationError,
    WsbPreparationReceipt, WsbRecoveryResult, WsbSessionDisposition, WsbSessionStatus,
    observe_wsb_session_status,
};
#[cfg(windows)]
use aiw_runner::{
    WsbMsiPreparationInput, import_windows_sandbox_preparation, prepare_windows_sandbox_bundle,
    prepare_windows_sandbox_msi_bundle, recover_windows_sandbox, report_windows_sandbox_msi_set,
    start_approved_windows_sandbox, verify_windows_sandbox_preparation,
};
use aiw_schema::{
    LEGACY_PROJECT_SCHEMA_VERSION, LegacyProjectV0Alpha1, ModelPack, PROJECT_SCHEMA_VERSION,
    Project, ValidationIssue, migrate_v0alpha1, project_requires_migration_review,
    validate_model_pack, validate_project_for_planning,
};
use aiw_token::{TokenEvidence, collect_current_process_token};
use aiw_windows_platform::assess_windows_sandbox;
#[cfg(windows)]
use aiw_windows_platform::{HeldApplicationFile, HeldPortableDirectory, SourceInspectionError};
#[cfg(windows)]
use aiw_windows_platform::{
    PortableImportError, SourceImportError, import_application_file_with_metadata,
    import_portable_directory, verify_application_file_import, verify_portable_directory_import,
};
use anyhow::{Context, Result, anyhow, bail};
use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand, ValueEnum};
use schemars::{JsonSchema, schema_for};
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EVIDENCE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EVIDENCE_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_STAGING_ATTEMPTS: u64 = 32;
static NEXT_STAGING_FILE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Parser)]
#[command(name = "aiw", version, about = "App Isolation Workbench bootstrap CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Admin(AdminArgs),
    Project(ProjectArgs),
    Application(ApplicationArgs),
    Package(PackageArgs),
    ModelPack(ModelPackArgs),
    Analyst(AnalystArgs),
    Evidence(EvidenceArgs),
    Bundle(BundleArgs),
    Canary(CanaryArgs),
    Host(HostArgs),
    Probe(ProbeArgs),
    Run(RunArgs),
    Provider(ProviderArgs),
    Schema(SchemaArgs),
    Compare(CompareArgs),
}

#[derive(Debug, Args)]
struct AdminArgs {
    #[command(subcommand)]
    command: AdminCommand,
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Revoke and discard an imported, never-approved Windows Sandbox golden probe.
    /// To resume an interrupted discard, repeat the same command with all original values.
    DiscardPreparedWsb(DiscardPreparedWsbArgs),
    /// Prepare the pinned 7-Zip archive comparison for review; never approve or Start.
    PrepareSevenzip {
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        identity: String,
        #[arg(long, value_parser = aiw_probe::paired_controls::parse_guest_windows)]
        guest_windows: aiw_probe::WindowsVersionObservation,
    },
    /// Prepare the packaged fixed paired controls for review only. Never approves or starts.
    PreparePaired {
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        identity: String,
        /// Exact previously observed guest version (major.minor.build.revision).
        /// Omission requires the guest to match the separately recorded host version.
        #[arg(long, value_parser = aiw_probe::paired_controls::parse_guest_windows)]
        guest_windows: Option<aiw_probe::WindowsVersionObservation>,
    },
    /// Assess supported application bytes through a packaged fixed workflow.
    Assess {
        /// Select one packaged fixed application workflow.
        #[arg(long, value_enum, default_value_t = AdminProduct::NotepadPlusPlus)]
        product: AdminProduct,
        #[arg(long)]
        installer: PathBuf,
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        identity: String,
        /// Completion output. Detailed evidence is always retained on disk.
        #[arg(long, value_enum, default_value_t = AdminOutputFormat::Summary)]
        format: AdminOutputFormat,
    },
    /// Open the fixed Notepad++ document-transfer workflow in a disposable Sandbox.
    LaunchDocument {
        #[arg(long)]
        installer: PathBuf,
        /// One existing bounded UTF-8 text file to copy into the worker.
        #[arg(long)]
        document_input: PathBuf,
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        identity: String,
        #[arg(long, value_enum, default_value_t = AdminOutputFormat::Summary)]
        format: AdminOutputFormat,
    },
    /// Export a verified document using this package's fixed interactive assets.
    ExportDocument {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long, value_enum, default_value_t = AdminOutputFormat::Summary)]
        format: AdminOutputFormat,
    },
}

#[derive(Debug, Args)]
struct DiscardPreparedWsbArgs {
    /// Exact original workspace root, even if depublished.
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    run_id: String,
    /// Independently supplied project revision used to prepare the run.
    #[arg(long)]
    project: PathBuf,
    /// Independently supplied lowercase SHA-256 for the staged guest agent.
    #[arg(long)]
    guest_agent_sha256: String,
    /// Operator label recorded in the revocation.
    #[arg(long)]
    requested_by: String,
    /// Request timestamp in UTC (YYYY-MM-DDTHH:MM:SSZ).
    #[arg(long)]
    requested_at: String,
    /// Operator-supplied terminal receipt timestamp in the same UTC format.
    #[arg(long)]
    completed_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AdminOutputFormat {
    Summary,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AdminProduct {
    NotepadPlusPlus,
    BambuStudioExport,
}

#[derive(Debug, Args)]
struct ApplicationArgs {
    #[command(subcommand)]
    command: ApplicationCommand,
}

#[derive(Debug, Args)]
struct PackageArgs {
    #[command(subcommand)]
    command: PackageCommand,
}

#[derive(Debug, Subcommand)]
enum PackageCommand {
    /// Reverify a signed portable candidate and prepare a standalone disposable MSIX test handoff.
    PrepareSignedMsixTest {
        #[arg(long)]
        receipts: PathBuf,
        #[arg(long)]
        unsigned: PathBuf,
        #[arg(long)]
        signed_copy: PathBuf,
        /// ID printed by aiw-msix-worker worker-id on the chosen test PC.
        #[arg(long)]
        worker_id: Option<String>,
        /// Optional manual operator use after observing a visible package-owned window.
        #[arg(long, requires_all = ["operator_task", "worker_id"])]
        operator_seconds: Option<u32>,
        /// Intended manual task (descriptive only), used with --operator-seconds.
        #[arg(long, requires_all = ["operator_seconds", "worker_id"])]
        operator_task: Option<String>,
    },

    /// Create a replay profile from three reverified local-settings trials.
    CreateWsbLaunchProfile {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Verify a replay profile's canonical identity without reopening its source trials.
    VerifyWsbLaunchProfileIdentity {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        profile_sha256: String,
    },
    /// Check a fresh preparation against a hash-bound replay profile; does not launch or approve.
    CheckWsbLaunchProfile {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        profile_sha256: String,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Inspect a verified MSI preparation before planning import, approval, or launch.
    InspectWsbMsiRecipe {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Match a bundle and its import record to a reverified terminal MSI run, without execution.
    ReportWsbMsi {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        import_record: PathBuf,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Export a reusable fixed Notepad++ MSI Sandbox recipe and payload, without approval.
    ExportWsbMsi {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        import_receipt: PathBuf,
        #[arg(long)]
        scenario: String,
        #[arg(long)]
        output_parent: PathBuf,
        #[arg(long)]
        bundle_id: String,
    },
    /// Verify exact bundle inventory, payload, and recipe against an independently retained manifest hash.
    Verify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
    },
    /// Create a fresh protected intake from a verified bundle; preparation and approval remain separate.
    Import {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        intake_parent: PathBuf,
        #[arg(long)]
        intake_id: String,
    },
    /// Match a Bambu bundle and exact import to reverified terminal export evidence.
    ReportWsbBambu {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        import_record: PathBuf,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Export only the reviewed fixed Bambu Studio EXE recipe.
    ExportWsbBambu {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        import_receipt: PathBuf,
        #[arg(long)]
        scenario: String,
        #[arg(long)]
        output_parent: PathBuf,
        #[arg(long)]
        bundle_id: String,
    },
    /// Verify the closed Bambu EXE layout and fixed recipe.
    VerifyBambu {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
    },
    /// Create fresh protected EXE intake from the verified Bambu bundle.
    ImportBambu {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        intake_parent: PathBuf,
        #[arg(long)]
        intake_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum ApplicationCommand {
    /// Read a private Windows Installer log and emit bounded diagnostic observations.
    SummarizeMsiLog {
        #[arg(long)]
        log: PathBuf,
    },
    /// Preview one bounded, offline MSI install from existing protected intake.
    PlanMsiInstall {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        scenario: String,
        #[arg(long)]
        import_receipt: PathBuf,
        /// Optional preview duration. An explicit discovery step must match its declared duration.
        #[arg(long)]
        timeout_seconds: Option<u32>,
        /// Keep verbose MSI logging and use the Windows Installer default buffer.
        #[arg(long)]
        buffer_install_log: bool,
    },
    /// Compile administrator-supplied workflow data without provider calls or application execution.
    PlanAssessment {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        settings: PathBuf,
        /// Portable source directory or reviewed standalone .exe file.
        #[arg(long)]
        source: PathBuf,
    },
    /// Create a fresh protected assessment and review data. Never approves or starts it.
    PrepareAssessment {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        settings: PathBuf,
        /// Portable source directory or reviewed standalone .exe file.
        #[arg(long)]
        source: PathBuf,
        /// JSON object mapping reviewed input IDs to administrator-supplied files.
        #[arg(long)]
        inputs: PathBuf,
        #[arg(long)]
        guest_agent: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long)]
        evidence_parent: PathBuf,
        #[arg(long)]
        operator: String,
    },
    /// Reopen a retained generic report without a provider or application execution.
    ReportAssessment {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        run_id: String,
        /// Include the retained replay receipt and its run/plan match status.
        #[arg(long)]
        include_replay_provenance: bool,
    },
    /// Compare independently verified retained baseline/candidate workflows without running either.
    CompareAssessments {
        #[arg(long)]
        baseline_workspace: PathBuf,
        #[arg(long)]
        baseline_run_id: String,
        #[arg(long)]
        candidate_workspace: PathBuf,
        #[arg(long)]
        candidate_run_id: String,
    },
    /// Export the exact installer and two generic MSI scenarios. No approval or execution.
    ExportMsiReplayPackage {
        #[arg(long)]
        installer: PathBuf,
        #[arg(long)]
        install_project: PathBuf,
        #[arg(long)]
        install_scenario: String,
        #[arg(long)]
        launch_project: PathBuf,
        #[arg(long)]
        launch_scenario: String,
        #[arg(long)]
        source_root: PathBuf,
        #[arg(long)]
        source_run_id: String,
        #[arg(long)]
        source_guest_agent_sha256: String,
        #[arg(long)]
        entry_point: String,
        #[arg(long)]
        output_parent: PathBuf,
        #[arg(long)]
        package_id: String,
    },
    /// Verify an exact data-only MSI package, or compare fresh install evidence with it.
    VerifyMsiReplayPackage {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        expected_manifest_sha256: String,
        #[arg(long, requires_all = ["replay_run_id", "replay_guest_agent_sha256"])]
        replay_root: Option<PathBuf>,
        #[arg(long, requires = "replay_root")]
        replay_run_id: Option<String>,
        #[arg(long, requires = "replay_root")]
        replay_guest_agent_sha256: Option<String>,
    },
    /// Reverify a pinned MSI package and prepare discovery or a launch from matching fresh evidence.
    PrepareMsiReplayPackage {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        expected_manifest_sha256: String,
        #[arg(long)]
        guest_agent: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long)]
        evidence_parent: PathBuf,
        #[arg(long, requires = "replay_run_id")]
        replay_root: Option<PathBuf>,
        #[arg(long, requires = "replay_root")]
        replay_run_id: Option<String>,
    },
    /// Copy the reviewed external workflow and bytes into a fresh data-only replay package.
    ExportAssessmentPackage {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        settings: PathBuf,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        inputs: PathBuf,
        #[arg(long)]
        output_parent: PathBuf,
        #[arg(long)]
        package_id: String,
    },
    /// Verify a data-only replay package. Does not import, approve or run it.
    VerifyAssessmentPackage {
        #[arg(long)]
        package: PathBuf,
        /// Require the exact package.json SHA-256 from a prior review or comparison.
        #[arg(long)]
        expected_manifest_sha256: Option<String>,
        /// Return the full manifest or a compact verified review.
        #[arg(long, value_enum, default_value_t = ReplayPackageFormat::Json)]
        format: ReplayPackageFormat,
    },
    /// Compare declared differences between two verified replay packages in place.
    CompareAssessmentPackages {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        /// Include the compact review of the verified candidate.
        #[arg(long)]
        include_candidate_review: bool,
    },
    /// Revalidate a replay package and create fresh review data; never reuse approval or session authority.
    PrepareAssessmentPackage {
        #[arg(long)]
        package: PathBuf,
        /// Require the exact package.json SHA-256 before preparing the workspace.
        #[arg(long)]
        expected_manifest_sha256: Option<String>,
        #[arg(long)]
        guest_agent: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long)]
        evidence_parent: PathBuf,
        #[arg(long)]
        operator: String,
    },
    /// Inspect source identity without executing, copying, or trusting it.
    Inspect {
        #[arg(long)]
        source: PathBuf,
        #[arg(long, value_enum)]
        kind: ApplicationKindArg,
    },
    /// Copy one held MSI or EXE into a new protected receipt-last intake.
    Import {
        #[arg(long)]
        source: PathBuf,
        #[arg(long, value_enum)]
        kind: FileApplicationKindArg,
        #[arg(long)]
        intake_parent: PathBuf,
        #[arg(long)]
        intake_id: String,
        /// Preserve supported download streams as protected sidecars and normalize the payload for approved Sandbox execution.
        #[arg(long)]
        archive_download_metadata: bool,
    },
    /// Verify a protected file intake without modifying or repairing it.
    VerifyImport {
        #[arg(long)]
        receipt: PathBuf,
    },
    /// Copy one held portable directory into a new protected receipt-last intake.
    ImportPortable {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        intake_parent: PathBuf,
        #[arg(long)]
        intake_id: String,
    },
    /// Verify a protected portable intake without modifying or repairing it.
    VerifyPortableImport {
        #[arg(long)]
        receipt: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ApplicationKindArg {
    Msi,
    Exe,
    PortableDirectory,
}

impl From<ApplicationKindArg> for ApplicationInspectionKind {
    fn from(value: ApplicationKindArg) -> Self {
        match value {
            ApplicationKindArg::Msi => Self::Msi,
            ApplicationKindArg::Exe => Self::Exe,
            ApplicationKindArg::PortableDirectory => Self::PortableDirectory,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FileApplicationKindArg {
    Msi,
    Exe,
}

impl From<FileApplicationKindArg> for ApplicationInspectionKind {
    fn from(value: FileApplicationKindArg) -> Self {
        match value {
            FileApplicationKindArg::Msi => Self::Msi,
            FileApplicationKindArg::Exe => Self::Exe,
        }
    }
}

#[derive(Debug, Args)]
struct ProjectArgs {
    #[command(subcommand)]
    command: ProjectCommand,
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    /// Validate planning readiness. Findings are returned in one JSON result with valid=false.
    Validate {
        #[arg(long)]
        path: PathBuf,
    },
    /// Convert a v0alpha1 project to v0alpha2 without overwriting either file.
    Migrate {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Debug, Args)]
struct ModelPackArgs {
    #[command(subcommand)]
    command: ModelPackCommand,
}

#[derive(Debug, Subcommand)]
enum ModelPackCommand {
    /// Validate a model pack. Findings are returned in one JSON result with valid=false.
    Validate {
        #[arg(long)]
        path: PathBuf,
    },
}

#[derive(Debug, Args)]
struct AnalystArgs {
    #[command(subcommand)]
    command: AnalystCommand,
}

#[derive(Debug, Subcommand)]
enum AnalystCommand {
    /// Validate an advisory report against an evidence chain and model pack.
    Validate {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        evidence_log: PathBuf,
        #[arg(long)]
        model_pack: PathBuf,
    },
}

#[derive(Debug, Args)]
struct EvidenceArgs {
    #[command(subcommand)]
    command: EvidenceCommand,
}

#[derive(Debug, Subcommand)]
enum EvidenceCommand {
    Verify {
        #[arg(long)]
        log: PathBuf,
    },
}

#[derive(Debug, Args)]
struct BundleArgs {
    #[command(subcommand)]
    command: BundleCommand,
}

#[derive(Debug, Subcommand)]
enum BundleCommand {
    /// Hash an explicit artifact set and emit a deterministic manifest without copying files.
    Build {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        spec: PathBuf,
    },
    /// Re-hash an explicit artifact set and verify it exactly matches its manifest.
    Verify {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
    },
}

#[derive(Debug, Args)]
struct CanaryArgs {
    #[command(subcommand)]
    command: CanaryCommand,
}

#[derive(Debug, Subcommand)]
enum CanaryCommand {
    /// Evaluate baseline and isolated observations without executing any canary.
    Evaluate {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        observations: PathBuf,
        #[arg(long)]
        evidence_log: PathBuf,
    },
}

#[derive(Debug, Args)]
struct ProbeArgs {
    #[command(subcommand)]
    command: ProbeCommand,
}

#[derive(Debug, Subcommand)]
enum ProbeCommand {
    Host,
    Token,
}

#[derive(Debug, Args)]
struct HostArgs {
    #[command(subcommand)]
    command: HostCommand,
}

#[derive(Debug, Subcommand)]
enum HostCommand {
    /// Collect a non-mutating host readiness report.
    Assess,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[command(subcommand)]
    command: RunCommand,
}

#[derive(Debug, Subcommand)]
enum RunCommand {
    /// Stage a verified MSI and fixed typed scenario for separate approval.
    /// Stage the fixed Bambu export profile for separate approval.
    PrepareWsbBambu {
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        guest_agent: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long)]
        workspace_parent: PathBuf,
        #[arg(long)]
        created_at: String,
        #[arg(long)]
        import_receipt: PathBuf,
        #[arg(long)]
        scenario: String,
    },
    /// Prepare an exact MSI scenario for a separate approval.
    PrepareWsbMsi(Box<PrepareWsbMsiArgs>),
    /// Create and verify a fresh Windows Sandbox workspace and approvable plan bundle.
    /// This does not approve, acquire, start, connect, stop, or recover a provider.
    PrepareWsb {
        #[arg(long)]
        run_id: String,
        /// Exact project revision from which the immutable plan is derived.
        #[arg(long)]
        project: PathBuf,
        /// Absolute canonical path to the fixed-function guest agent to stage.
        #[arg(long)]
        guest_agent: PathBuf,
        /// Independently obtained lowercase SHA-256 expected for the guest agent.
        #[arg(long)]
        guest_agent_sha256: String,
        /// Existing absolute canonical local directory that will hold the protected workspace.
        #[arg(long)]
        workspace_parent: PathBuf,
        #[arg(long)]
        created_at: String,
    },
    /// Reopen and verify a preparation after its creating process exited.
    /// This observes readiness but never acquires or mutates the provider.
    VerifyPreparedWsb {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        project: PathBuf,
        /// Independently obtained lowercase SHA-256 expected for the guest agent.
        #[arg(long)]
        guest_agent_sha256: String,
    },
    /// Atomically publish a verified preparation as an authoritative pending-approval run.
    /// This does not approve, acquire, start, connect, stop, or recover a provider.
    ImportPreparedWsb {
        /// Exact protected workspace returned by `run prepare-wsb`.
        #[arg(long)]
        workspace: PathBuf,
        /// Project revision used to create the preparation.
        #[arg(long)]
        project: PathBuf,
        /// Independently obtained lowercase SHA-256 expected for the guest agent.
        #[arg(long)]
        guest_agent_sha256: String,
        /// Operator-supplied import timestamp; reuse the exact value for an idempotent retry.
        #[arg(long)]
        imported_at: String,
    },
    /// Persist a supplied immutable plan and create its run journal. This does not execute it.
    Plan {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        /// Exact project revision the supplied plan is derived from.
        #[arg(long)]
        project: PathBuf,
    },
    /// Persist a supplied approval for an existing plan. This does not execute it.
    Approve {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        approval: PathBuf,
    },
    /// Review the exact persisted plan and record approval after terminal confirmation.
    /// Does not start the run. Automation should use the existing approval-record path.
    ReviewApproval {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        approved_by: String,
        #[arg(long)]
        approved_at: String,
    },
    /// Read the verified persisted state of a run without executing it.
    Status {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
    },
    /// Reconcile and report persisted run state without starting a provider.
    Recover {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
    },
    /// Persist a write-once cancellation request. This does not terminate a provider.
    Cancel {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        requested_by: String,
        #[arg(long)]
        requested_at: String,
    },
    /// Reverify a completed MSI workspace and report observed evidence and gaps without mutation.
    ReportWsbMsi {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        /// Return one exact recorded executable path and its evidence provenance (JSON).
        #[arg(long, conflicts_with = "format")]
        select_entry_point: Option<String>,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Reverify a retained Bambu export or unsuccessful attempt.
    ReportWsbBambuRun {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    ReportWsbMsiRun {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Export a verified interactive document artifact to one new host file.
    /// Existing destinations and paths inside the retained workspace are rejected.
    ExportWsbMsiDocument {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        guest_agent_sha256: String,
        #[arg(long)]
        destination: PathBuf,
        /// JSON preserves the structured export record; summary gives concise operator guidance.
        #[arg(long, value_enum, default_value_t = AdminOutputFormat::Json)]
        format: AdminOutputFormat,
    },
    /// Project retained Sandbox and reviewed MSIX research into shared assessment observations.
    ReportAssessment {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Combine retained Notepad++ and Bambu results without executing or comparing applications.
    ReportWsbSet {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Reverify a bounded set of retained MSI workspaces without executing or comparing them.
    ReportWsbMsiSet {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value_t = AssessmentReportFormat::Json)]
        format: AssessmentReportFormat,
    },
    /// Reverify baseline, candidate, and replay for the fixed settings adaptation.
    ReportWsbSettingsComparison {
        #[arg(long)]
        input: PathBuf,
    },
    /// Start only the already-approved, hash-bound Windows Sandbox preparation profile.
    /// No arbitrary command, script, policy fragment, or provider verb is accepted.
    Start {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        run_id: String,
        /// Exact validated project revision. It is rehashed immediately before start.
        #[arg(long)]
        project: PathBuf,
        /// Independently supplied lowercase SHA-256 of the fixed-function guest agent.
        #[arg(long)]
        guest_agent_sha256: String,
        /// Total provider-operation timeout in seconds.
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u32).range(1..=3600))]
        timeout_seconds: u32,
    },
}

#[derive(Debug, Args)]
struct ProviderArgs {
    #[command(subcommand)]
    command: ProviderCommand,
}

#[derive(Debug, Subcommand)]
enum ProviderCommand {
    /// Print the compiled closed 7-Zip source identity. No host probe or execution.
    SevenzipIdentity,
    /// Print only the compiled fixed-control revision/policy identity. No host probe or execution.
    PairedControlIdentity,
    /// Compile the fixed Bambu STL-to-3MF scenario for separate preparation and approval.
    CompileBambuExportScenario {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        scenario: String,
    },
    /// Compile the experimental Bambu STL information profile; execution is not yet supported.
    CompileBambuScenario {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        scenario: String,
    },
    /// Compile the fixed Notepad++ MSI scenario for review without executing it.
    CompileMsiScenario {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        scenario: String,
    },
    /// Render a hardened Windows Sandbox configuration after checking mapped folders.
    Wsb {
        #[arg(long)]
        plan: PathBuf,
    },
    /// Plan Windows Sandbox CLI start/list/stop calls without executing them.
    WsbCli {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        binary: String,
        #[arg(long)]
        sandbox_id: String,
    },
    /// Verify a run-bound Windows Sandbox receipt and its allowlisted output.
    WsbReceipt {
        #[arg(long)]
        output_root: PathBuf,
        #[arg(long)]
        expectation: PathBuf,
    },
    /// Render inspectable MXC dry-run and execution invocations without launching them.
    Mxc {
        #[arg(long)]
        plan: PathBuf,
    },
    /// Describe MXC's capability-probe invocation and its host-mutation caveat.
    MxcProbe {
        #[arg(long)]
        binary: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AssessmentReportFormat {
    Json,
    Markdown,
}

#[derive(Debug, Args)]
struct SchemaArgs {
    #[arg(value_enum)]
    kind: SchemaKind,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SchemaKind {
    AssessmentSettings,
    CompiledAssessment,
    ApplicationAssessmentGuestRequest,
    ApplicationAssessmentResult,
    VerifiedAssessmentEvidence,
    GenericApplicationRunReport,
    ImportedMsiGuestRequest,
    ImportedMsiScenarioResult,
    WsbApprovedExecution,
    MsiApplicationToken,
    MsiRuntimeContext,
    #[value(name = "msi-registry")]
    MsiRegistry,
    ImportedMsiBehaviorEvidence,
    WsbMsiAssessmentReport,
    WsbMsiRunReport,
    #[value(name = "wsb-msi-document-export")]
    WsbMsiDocumentExport,
    WsbMsiRecipeInspection,
    WsbLaunchProfile,
    WsbLaunchPreflight,
    #[value(name = "wsb-report-set-input")]
    WsbReportSetInput,
    #[value(name = "wsb-report-set")]
    WsbReportSet,
    ApplicationAssessmentInput,
    ApplicationAssessmentReport,
    #[value(name = "wsb-msi-report-set-input")]
    WsbMsiReportSetInput,
    #[value(name = "wsb-msi-report-set")]
    WsbMsiReportSet,
    WsbSettingsComparison,
    ImportedMsiStageProgress,
    ImportedMsiFailedAttempt,
    #[value(name = "msi-failed-snapshots")]
    MsiFailedSnapshots,
    #[value(name = "msi-product-registration")]
    MsiProductRegistration,
    CompiledMsiScenario,
    CompiledBambuScenario,
    CompiledBambuExportScenario,
    ImportedBambuGuestRequest,
    BambuRunReport,
    BambuScenarioCompilation,
    MsiScenarioCompilation,
    ApplicationFileAuthority,
    ApplicationFileImportReceipt,
    ApplicationFileImportVerification,
    PortableDirectoryImportReceipt,
    PortableDirectoryImportVerification,
    ApplicationInspection,
    PortableDirectoryAuthority,
    PortableContentManifest,
    /// Current project schema. Retained as the stable alias for project-v0alpha2.
    Project,
    #[value(name = "project-v0alpha1")]
    ProjectV0Alpha1,
    #[value(name = "project-v0alpha2")]
    ProjectV0Alpha2,
    RunPlan,
    #[value(name = "run-plan-v0alpha1")]
    RunPlanV0Alpha1,
    #[value(name = "run-plan-v0alpha2")]
    RunPlanV0Alpha2,
    #[value(name = "run-plan-v0alpha3")]
    RunPlanV0Alpha3,
    #[value(name = "run-plan-v0alpha4")]
    RunPlanV0Alpha4,
    ApprovalRecord,
    RunEvent,
    RunResult,
    CancellationRequest,
    RecoveryStatus,
    RunStatus,
    ErrorEnvelope,
    ModelPack,
    EvidenceRecord,
    AssessmentBundleSpec,
    AssessmentBundleManifest,
    AssessmentBundleVerification,
    CanaryPlan,
    CanaryObservationSet,
    CanaryReport,
    AnalystReport,
    AnalystReportValidation,
    TokenEvidence,
    WindowsSandboxReadiness,
    WorkspaceBindingEvidence,
    WsbGoldenProbeStart,
    WsbGoldenProbeExecution,
    WsbSessionTransaction,
    WsbSessionStatus,
    WsbPreparationReceipt,
    WsbPreparationResult,
    WsbPlanningImportReceipt,
    WsbPlanningImportResult,
    WsbRevocationRecord,
    WindowsSandboxPlan,
    WindowsSandboxCliLifecyclePlan,
    WindowsSandboxCompletionExpectation,
    WindowsSandboxCompletionReceipt,
    WindowsSandboxCompletionVerification,
    MxcGoldenProbePlan,
}

/// Review output only; this object is not an imported preparation or approval.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct MsiScenarioCompilation {
    schema_version: &'static str,
    project_revision_sha256: String,
    scenario_sha256: String,
    scenario: CompiledMsiScenario,
}

/// Review output only. No Bambu preparation, execution, or report path consumes it yet.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct BambuScenarioCompilation {
    schema_version: &'static str,
    execution_supported: bool,
    project_revision_sha256: String,
    scenario_sha256: String,
    scenario: CompiledBambuScenario,
}

#[derive(Debug, Args)]
struct CompareArgs {
    #[arg(long)]
    left: PathBuf,
    #[arg(long)]
    right: PathBuf,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidationResult {
    valid: bool,
    issues: Vec<ValidationIssue>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProjectValidationResult {
    valid: bool,
    source_schema_version: String,
    effective_schema_version: &'static str,
    migration_review: MigrationReviewStatus,
    project_revision_hash: String,
    issues: Vec<ValidationIssue>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
enum MigrationReviewStatus {
    NotRequired,
    Pending,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProjectMigrationResult {
    output: PathBuf,
    source_schema_version: &'static str,
    target_schema_version: &'static str,
    migration_review: MigrationReviewStatus,
    project_revision_hash: String,
    planning_valid: bool,
    planning_issues: Vec<ValidationIssue>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorEnvelope {
    code: String,
    summary: String,
    stage: String,
    run_id: Option<String>,
    retryable: bool,
    remediation: String,
    detail: String,
}

const RUN_STATUS_SCHEMA_VERSION: &str = "aiw.dev/run-status/v0alpha1";
const RUN_RECOVERY_SCHEMA_VERSION: &str = "aiw.dev/run-recovery/v0alpha1";
const WSB_PREPARATION_RESULT_SCHEMA_VERSION: &str = "aiw.dev/wsb-preparation-result/v0alpha1";

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WsbPreparationResult {
    schema_version: String,
    run_id: String,
    status: aiw_runner::WsbPreparationStatus,
    workspace_root: String,
    run_plan_path: String,
    windows_sandbox_plan_path: String,
    preparation_receipt_path: String,
    receipt: WsbPreparationReceipt,
}

fn preparation_result(prepared: aiw_runner::PreparedWsbArtifacts) -> WsbPreparationResult {
    let workspace_root = prepared.receipt.workspace.root.final_path.clone();
    WsbPreparationResult {
        schema_version: WSB_PREPARATION_RESULT_SCHEMA_VERSION.to_owned(),
        run_id: prepared.receipt.run_id.clone(),
        status: prepared.receipt.status,
        run_plan_path: format!(r"{}\plan.json", workspace_root),
        windows_sandbox_plan_path: format!(r"{}\wsb-plan.json", workspace_root),
        preparation_receipt_path: format!(r"{}\preparation.json", workspace_root),
        workspace_root,
        receipt: prepared.receipt,
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunStatusEnvelope {
    schema_version: String,
    run_id: String,
    core: RecoveryStatus,
    windows_sandbox: WsbSessionStatus,
}

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunRecoveryEnvelope {
    schema_version: String,
    run_id: String,
    core: RecoveryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    windows_sandbox: Option<WsbRecoveryResult>,
}

#[derive(Debug)]
struct RunOperationUnavailable {
    code: &'static str,
    summary: &'static str,
    stage: &'static str,
    remediation: &'static str,
    detail: &'static str,
    run_id: String,
}

impl std::fmt::Display for RunOperationUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.summary)
    }
}

impl std::error::Error for RunOperationUnavailable {}

#[derive(Debug)]
struct RunRecoveryFailed {
    run_id: String,
    source: RunnerError,
}

impl std::fmt::Display for RunRecoveryFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for RunRecoveryFailed {}

#[derive(Debug)]
struct RunReportFailed {
    run_id: String,
    source: RunnerError,
}
impl std::fmt::Display for RunReportFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}
impl std::error::Error for RunReportFailed {}

#[derive(Debug)]
struct RunStartFailed {
    run_id: String,
    source: RunnerError,
}

impl std::fmt::Display for RunStartFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for RunStartFailed {}

fn start_error_is_retryable(error: &RunnerError) -> bool {
    matches!(
        error,
        RunnerError::LeaseUnavailable | RunnerError::RecoveryRequired(_)
    )
}

#[derive(Debug)]
struct RunPreparationFailed {
    run_id: String,
    source: WsbPreparationError,
}

impl std::fmt::Display for RunPreparationFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for RunPreparationFailed {}

#[derive(Debug)]
struct RecipeInspectionFailed(WsbPreparationError);

impl std::fmt::Display for RecipeInspectionFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for RecipeInspectionFailed {}

#[derive(Debug)]
struct LaunchProfileFailed(String);

impl std::fmt::Display for LaunchProfileFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for LaunchProfileFailed {}

#[derive(Debug)]
struct RunPreparationImportFailed {
    run_id: String,
    source: WsbPreparationError,
}

impl std::fmt::Display for RunPreparationImportFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for RunPreparationImportFailed {}

#[derive(Debug)]
struct ApplicationInspectionFailed {
    source: ApplicationInspectionError,
}

impl std::fmt::Display for ApplicationInspectionFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for ApplicationInspectionFailed {}

#[cfg(windows)]
#[derive(Debug)]
struct ApplicationAuthorityFailed {
    source: SourceInspectionError,
}

#[cfg(windows)]
impl std::fmt::Display for ApplicationAuthorityFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

#[cfg(windows)]
impl std::error::Error for ApplicationAuthorityFailed {}

#[cfg(windows)]
#[derive(Debug)]
struct SourceImportFailed {
    source: SourceImportError,
    verification: bool,
}

#[cfg(windows)]
impl std::fmt::Display for SourceImportFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

#[cfg(windows)]
impl std::error::Error for SourceImportFailed {}

#[cfg(windows)]
#[derive(Debug)]
struct PortableImportFailed {
    source: PortableImportError,
    verification: bool,
}

#[cfg(windows)]
impl std::fmt::Display for PortableImportFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

#[cfg(windows)]
impl std::error::Error for PortableImportFailed {}

#[derive(Debug)]
struct WsbSessionStatusInvalid {
    run_id: String,
    detail: String,
}

impl std::fmt::Display for WsbSessionStatusInvalid {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("persisted Windows Sandbox session status is invalid")
    }
}

impl std::error::Error for WsbSessionStatusInvalid {}

#[derive(Debug)]
struct LoadedProject {
    source_schema_version: String,
    project: Project,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReplayPackageFormat {
    Json,
    Review,
}

fn main() -> ExitCode {
    let command = match Cli::try_parse() {
        Ok(cli) => cli.command,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            emit_error(&clap_error_envelope());
            return ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(1));
        }
    };

    let admin_summary = matches!(
        &command,
        Command::Admin(AdminArgs {
            command: AdminCommand::Assess {
                format: AdminOutputFormat::Summary,
                ..
            } | AdminCommand::LaunchDocument {
                format: AdminOutputFormat::Summary,
                ..
            } | AdminCommand::ExportDocument {
                format: AdminOutputFormat::Summary,
                ..
            }
        }) | Command::Run(RunArgs {
            command: RunCommand::ExportWsbMsiDocument {
                format: AdminOutputFormat::Summary,
                ..
            }
        })
    );
    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if admin_summary {
                admin_workflow::emit_summary_error(&error);
            } else {
                emit_anyhow_error(&error);
            }
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        // Preparation validation has its own deep stack. Keep it out of the
        // general dispatcher's frame on Windows debug builds.
        Command::Run(RunArgs {
            command:
                RunCommand::ImportPreparedWsb {
                    workspace,
                    project,
                    guest_agent_sha256,
                    imported_at,
                },
        }) => import_prepared_wsb(&workspace, &project, &guest_agent_sha256, &imported_at),
        // Native MSI preparation uses substantial stack independently of general dispatch.
        Command::Run(RunArgs {
            command: RunCommand::PrepareWsbMsi(args),
        }) => prepare_wsb_msi(*args),
        Command::Admin(AdminArgs {
            command: AdminCommand::DiscardPreparedWsb(args),
        }) => discard_prepared_wsb(args),
        other => run_general(other),
    }
}

#[derive(clap::Args, Debug)]
struct PrepareWsbMsiArgs {
    #[arg(long)]
    run_id: String,
    #[arg(long)]
    project: PathBuf,
    #[arg(long)]
    guest_agent: PathBuf,
    #[arg(long)]
    guest_agent_sha256: String,
    #[arg(long)]
    workspace_parent: PathBuf,
    #[arg(long)]
    created_at: String,
    #[arg(long)]
    import_receipt: PathBuf,
    #[arg(long)]
    scenario: String,
    /// Optional absolute canonical UTF-8 text file for the interactive transfer profile.
    #[arg(long)]
    document_input: Option<PathBuf>,
    /// Bind an independently verified replay profile into this run's approval.
    #[arg(long, requires = "launch_profile_sha256")]
    launch_profile: Option<PathBuf>,
    #[arg(long, requires = "launch_profile")]
    launch_profile_sha256: Option<String>,
    /// Exact Program Files relative path from a completed, verified install run.
    #[arg(long, requires_all = ["selection_source_root", "selection_source_run", "selection_source_project", "selection_source_agent_sha256"], conflicts_with_all = ["document_input", "launch_profile"])]
    reviewed_entry_point: Option<String>,
    #[arg(long, requires = "reviewed_entry_point")]
    selection_source_root: Option<PathBuf>,
    #[arg(long, requires = "reviewed_entry_point")]
    selection_source_run: Option<String>,
    #[arg(long, requires = "reviewed_entry_point")]
    selection_source_project: Option<PathBuf>,
    #[arg(long, requires = "reviewed_entry_point")]
    selection_source_agent_sha256: Option<String>,
}

fn prepare_wsb_msi(args: PrepareWsbMsiArgs) -> Result<()> {
    let PrepareWsbMsiArgs {
        run_id,
        project,
        guest_agent,
        guest_agent_sha256,
        workspace_parent,
        created_at,
        import_receipt,
        scenario,
        document_input,
        launch_profile,
        launch_profile_sha256,
        reviewed_entry_point,
        selection_source_root,
        selection_source_run,
        selection_source_project,
        selection_source_agent_sha256,
    } = args;
    let loaded = read_project(&project)?;
    let receipt: ApplicationFileImportReceipt = read_document(&import_receipt, MAX_CONFIG_BYTES)?;
    #[cfg(windows)]
    {
        let verified = match (
            reviewed_entry_point,
            selection_source_root,
            selection_source_run,
            selection_source_project,
            selection_source_agent_sha256,
        ) {
            (None, None, None, None, None) => None,
            (
                Some(path),
                Some(root),
                Some(source_run),
                Some(source_project),
                Some(source_agent),
            ) => {
                let loaded_source = read_project(&source_project)?;
                Some(
                    aiw_runner::verify_windows_sandbox_msi_entry_point(
                        &root,
                        &source_run,
                        &loaded_source.project,
                        &source_agent,
                        &path,
                    )
                    .map_err(|source| {
                        anyhow!(RunReportFailed {
                            run_id: source_run,
                            source
                        })
                    })?,
                )
            }
            _ => bail!("reviewed MSI launch requires all source selection inputs"),
        };
        let profile: Option<aiw_runner::WsbLaunchProfileExport> = launch_profile
            .as_ref()
            .map(|path| read_document(path, 1024 * 1024))
            .transpose()?;
        let prepared = prepare_windows_sandbox_msi_bundle(
            &run_id,
            &loaded.project,
            &guest_agent,
            &guest_agent_sha256,
            &workspace_parent,
            &created_at,
            WsbMsiPreparationInput {
                import_receipt: &receipt,
                scenario_id: &scenario,
                reviewed_entry_point: verified.as_ref(),
                document_input: document_input.as_deref(),
                launch_profile: profile.as_ref().zip(launch_profile_sha256.as_deref()),
            },
        )
        .map_err(|source| anyhow!(RunPreparationFailed { run_id, source }))?;
        write_json(&preparation_result(prepared))
    }
    #[cfg(not(windows))]
    {
        let _ = (
            run_id,
            loaded,
            guest_agent,
            guest_agent_sha256,
            workspace_parent,
            created_at,
            receipt,
            scenario,
            document_input,
            launch_profile,
            launch_profile_sha256,
            reviewed_entry_point,
            selection_source_root,
            selection_source_run,
            selection_source_project,
            selection_source_agent_sha256,
        );
        bail!("MSI preparation requires Windows")
    }
}

fn import_prepared_wsb(
    workspace: &Path,
    project: &Path,
    guest_agent_sha256: &str,
    imported_at: &str,
) -> Result<()> {
    let loaded = read_project(project)?;
    let fallback_run_id = workspace
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("unknown")
        .to_owned();
    #[cfg(windows)]
    {
        let result = import_windows_sandbox_preparation(
            workspace,
            &loaded.project,
            guest_agent_sha256,
            imported_at,
        )
        .map_err(|source| {
            anyhow!(RunPreparationImportFailed {
                run_id: fallback_run_id,
                source,
            })
        })?;
        write_json(&result)
    }
    #[cfg(not(windows))]
    {
        let _ = (loaded, guest_agent_sha256, imported_at);
        Err(anyhow!(RunOperationUnavailable {
            code: "AIW_WINDOWS_REQUIRED",
            summary: "Windows Sandbox preparation import requires Windows",
            stage: "wsbPreparationImport",
            remediation: "Import this verified workspace on its original supported Windows host.",
            detail: "No run state was created and no provider was acquired.",
            run_id: fallback_run_id,
        }))
    }
}

fn discard_prepared_wsb(args: DiscardPreparedWsbArgs) -> Result<()> {
    #[cfg(windows)]
    {
        let project = read_project(&args.project)?;
        let result = aiw_runner::discard_prepared_windows_sandbox(
            aiw_runner::WsbPreparedDiscardRequest {
                original_root: &args.root,
                run_id: &args.run_id,
                project: &project.project,
                expected_guest_agent_sha256: &args.guest_agent_sha256,
                requested_by: &args.requested_by,
                requested_at: &args.requested_at,
                completed_at: &args.completed_at,
            },
        )
        .map_err(|error| AiwError {
            code: "AIW_WSB_PREPARED_DISCARD_REFUSED".into(),
            summary: "Windows Sandbox prepared discard did not return a terminal receipt".into(),
            stage: "wsbPreparedDiscard".into(),
            remediation: "For an interrupted discard, retry with the same original inputs. Preserve conflicting state for review.".into(),
            detail: error.to_string().into(),
            run_id: Some(args.run_id.into()),
            retryable: false,
        })?;
        write_json(&result)
    }
    #[cfg(not(windows))]
    {
        let _ = (
            args.root,
            args.project,
            args.guest_agent_sha256,
            args.requested_by,
            args.requested_at,
            args.completed_at,
        );
        Err(anyhow!(RunOperationUnavailable {
            code: "AIW_WINDOWS_REQUIRED",
            summary: "Windows Sandbox prepared discard requires Windows",
            stage: "wsbPreparedDiscard",
            remediation: "Use the original supported Windows host and workspace owner account.",
            detail: "No workspace or provider state was changed.",
            run_id: args.run_id,
        }))
    }
}

fn run_general(command: Command) -> Result<()> {
    match command {
        Command::Admin(args) => match args.command {
            AdminCommand::DiscardPreparedWsb(args) => discard_prepared_wsb(args),
            AdminCommand::PrepareSevenzip {
                evidence,
                identity,
                guest_windows,
            } => {
                let review = admin_workflow::sevenzip::prepare_for_review(
                    &evidence,
                    &identity,
                    Some(&guest_windows),
                )
                .map_err(admin_workflow::public_error)?;
                write_json(&review)
            }
            AdminCommand::PreparePaired {
                evidence,
                identity,
                guest_windows,
            } => {
                let review = admin_workflow::paired::prepare_for_review(
                    &evidence,
                    &identity,
                    guest_windows.as_ref(),
                )
                .map_err(admin_workflow::public_error)?;
                write_json(&review).map_err(|error| anyhow::anyhow!(
                    "Paired preparation exists at {}; no approval or Start was requested. Preserve paired-review.json; output failed: {error}",
                    review["run"]["evidenceRoot"].as_str().unwrap_or("the selected evidence parent")
                ))
            }
            AdminCommand::ExportDocument {
                workspace,
                run_id,
                destination,
                format,
            } => {
                let export = admin_workflow::export_document(&workspace, &run_id, &destination)?;
                let output = match format {
                    AdminOutputFormat::Json => write_json(&export),
                    AdminOutputFormat::Summary => {
                        write_document_export_summary(&mut io::stdout(), &export)
                    }
                };
                output.map_err(|error| document_export_output_error(&run_id, error))
            }
            AdminCommand::Assess {
                product,
                installer,
                evidence,
                identity,
                format,
            } => {
                let result = match product {
                    AdminProduct::NotepadPlusPlus => admin_workflow::assess(
                        &installer,
                        &evidence,
                        &identity,
                        matches!(format, AdminOutputFormat::Summary),
                    ),
                    AdminProduct::BambuStudioExport => admin_workflow::assess_bambu(
                        &installer,
                        &evidence,
                        &identity,
                        matches!(format, AdminOutputFormat::Summary),
                    ),
                }
                .map_err(admin_workflow::public_error)?;
                match format {
                    AdminOutputFormat::Summary => result
                        .write_summary(&mut std::io::stdout())
                        .map_err(|error| {
                            admin_workflow::AdminOutputFailed::from_result(&result, error)
                        }),
                    AdminOutputFormat::Json => write_json(&result).map_err(|error| {
                        admin_workflow::AdminOutputFailed::from_result(&result, error)
                    }),
                }
            }
            AdminCommand::LaunchDocument {
                installer,
                document_input,
                evidence,
                identity,
                format,
            } => {
                let result = admin_workflow::launch_document(
                    &installer,
                    &document_input,
                    &evidence,
                    &identity,
                    matches!(format, AdminOutputFormat::Summary),
                )
                .map_err(admin_workflow::public_error)?;
                match format {
                    AdminOutputFormat::Summary => result
                        .write_summary(&mut std::io::stdout())
                        .map_err(|error| {
                            admin_workflow::AdminOutputFailed::from_result(&result, error)
                        }),
                    AdminOutputFormat::Json => write_json(&result).map_err(|error| {
                        admin_workflow::AdminOutputFailed::from_result(&result, error)
                    }),
                }
            }
        },
        Command::Package(args) => match args.command {
            PackageCommand::PrepareSignedMsixTest {
                receipts,
                unsigned,
                signed_copy,
                worker_id,
                operator_seconds,
                operator_task,
            } => {
                #[cfg(windows)]
                {
                    use admin_workflow::portable_msix_receipts::{
                        SignedCopyRequest, load, prepare_lifecycle_for_worker,
                    };
                    let prepared = prepare_lifecycle_for_worker(
                        SignedCopyRequest {
                            receipts: load(&receipts)?,
                            unsigned,
                            signed_copy,
                        },
                        worker_id.as_deref().unwrap_or(aiw_probe::MSIX_WORKER_UUID),
                    )?;
                    let prepared = match (operator_seconds, operator_task) {
                        (Some(timeout_seconds), Some(task)) => prepared
                            .with_operator_use(aiw_probe::SignedMsixOperatorUse {
                                timeout_seconds,
                                task: task.trim().to_owned(),
                            })
                            .map_err(anyhow::Error::msg)?,
                        (None, None) => prepared,
                        _ => bail!("Specify both --operator-seconds and --operator-task."),
                    };
                    write_json(&prepared)
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        receipts,
                        unsigned,
                        signed_copy,
                        worker_id,
                        operator_seconds,
                        operator_task,
                    );
                    bail!("Signed MSIX lifecycle preparation requires Windows")
                }
            }

            PackageCommand::CreateWsbLaunchProfile { input, format } => {
                #[cfg(windows)]
                {
                    let input: aiw_runner::WsbMsiReportSetInput =
                        read_document(&input, 1024 * 1024)?;
                    let profile = aiw_runner::create_windows_sandbox_launch_profile(&input)
                        .map_err(|source| anyhow!(LaunchProfileFailed(source)))?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&profile),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", profile.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (input, format);
                    bail!("Sandbox launch profiles require Windows")
                }
            }
            PackageCommand::VerifyWsbLaunchProfileIdentity {
                profile,
                profile_sha256,
            } => {
                let profile: aiw_runner::WsbLaunchProfileExport =
                    read_document(&profile, 1024 * 1024)?;
                aiw_runner::verify_windows_sandbox_launch_profile_identity(
                    &profile,
                    &profile_sha256,
                )
                .map_err(|source| anyhow!(LaunchProfileFailed(source)))?;
                write_json(&profile)
            }
            PackageCommand::CheckWsbLaunchProfile {
                profile,
                profile_sha256,
                root,
                project,
                guest_agent_sha256,
                format,
            } => {
                #[cfg(windows)]
                {
                    let profile: aiw_runner::WsbLaunchProfileExport =
                        read_document(&profile, 1024 * 1024)?;
                    let loaded = read_project(&project)?;
                    let result = aiw_runner::check_windows_sandbox_launch_profile(
                        &profile,
                        &profile_sha256,
                        &root,
                        &loaded.project,
                        &guest_agent_sha256,
                    )
                    .map_err(|source| anyhow!(LaunchProfileFailed(source)))?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&result),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", result.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        profile,
                        profile_sha256,
                        root,
                        project,
                        guest_agent_sha256,
                        format,
                    );
                    bail!("Sandbox launch profiles require Windows")
                }
            }
            PackageCommand::InspectWsbMsiRecipe {
                root,
                project,
                guest_agent_sha256,
                format,
            } => {
                #[cfg(windows)]
                {
                    let loaded = read_project(&project)?;
                    let inspection = aiw_runner::inspect_windows_sandbox_msi_recipe(
                        &root,
                        &loaded.project,
                        &guest_agent_sha256,
                    )
                    .map_err(|source| anyhow!(RecipeInspectionFailed(source)))?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&inspection),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", inspection.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (root, project, guest_agent_sha256, format);
                    bail!("Sandbox recipe inspection requires Windows")
                }
            }
            PackageCommand::ReportWsbMsi {
                bundle,
                manifest_sha256,
                import_record,
                root,
                run_id,
                guest_agent_sha256,
                format,
            } => {
                #[cfg(windows)]
                {
                    let imported: aiw_runner::SandboxBundleImport =
                        read_document(&import_record, 1024 * 1024)?;
                    let report = aiw_runner::report_notepad_plus_plus_msi_bundle(
                        &bundle,
                        &manifest_sha256,
                        &imported,
                        &root,
                        &run_id,
                        &guest_agent_sha256,
                    )?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&report),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", report.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        bundle,
                        manifest_sha256,
                        import_record,
                        root,
                        run_id,
                        guest_agent_sha256,
                        format,
                    );
                    bail!("Sandbox bundle reporting requires Windows")
                }
            }
            PackageCommand::ExportWsbMsi {
                project,
                import_receipt,
                scenario,
                output_parent,
                bundle_id,
            } => {
                #[cfg(windows)]
                {
                    let loaded = read_project(&project)?;
                    let receipt: ApplicationFileImportReceipt =
                        read_document(&import_receipt, MAX_CONFIG_BYTES)?;
                    write_json(&aiw_runner::export_notepad_plus_plus_msi_bundle(
                        &output_parent,
                        &bundle_id,
                        &loaded.project,
                        &scenario,
                        &receipt,
                    )?)
                }
                #[cfg(not(windows))]
                {
                    let _ = (project, import_receipt, scenario, output_parent, bundle_id);
                    bail!("Sandbox packaging requires Windows")
                }
            }
            PackageCommand::Verify {
                bundle,
                manifest_sha256,
            } => {
                #[cfg(windows)]
                {
                    write_json(&aiw_runner::verify_notepad_plus_plus_msi_bundle(
                        &bundle,
                        &manifest_sha256,
                    )?)
                }
                #[cfg(not(windows))]
                {
                    let _ = (bundle, manifest_sha256);
                    bail!("Sandbox packaging requires Windows")
                }
            }
            PackageCommand::Import {
                bundle,
                manifest_sha256,
                intake_parent,
                intake_id,
            } => {
                #[cfg(windows)]
                {
                    write_json(&aiw_runner::import_notepad_plus_plus_msi_bundle(
                        &bundle,
                        &intake_parent,
                        &intake_id,
                        &manifest_sha256,
                    )?)
                }
                #[cfg(not(windows))]
                {
                    let _ = (bundle, manifest_sha256, intake_parent, intake_id);
                    bail!("Sandbox packaging requires Windows")
                }
            }
            PackageCommand::ReportWsbBambu {
                bundle,
                manifest_sha256,
                import_record,
                root,
                run_id,
                guest_agent_sha256,
                format,
            } => {
                #[cfg(windows)]
                {
                    let imported: aiw_runner::BambuSandboxBundleImport =
                        read_document(&import_record, 1024 * 1024)?;
                    let report = aiw_runner::report_bambu_studio_bundle(
                        &bundle,
                        &manifest_sha256,
                        &imported,
                        &root,
                        &run_id,
                        &guest_agent_sha256,
                    )?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&report),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", report.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        bundle,
                        manifest_sha256,
                        import_record,
                        root,
                        run_id,
                        guest_agent_sha256,
                        format,
                    );
                    bail!("Sandbox bundle reporting requires Windows")
                }
            }
            PackageCommand::ExportWsbBambu {
                project,
                import_receipt,
                scenario,
                output_parent,
                bundle_id,
            } => {
                #[cfg(windows)]
                {
                    let loaded = read_project(&project)?;
                    let receipt: ApplicationFileImportReceipt =
                        read_document(&import_receipt, MAX_CONFIG_BYTES)?;
                    write_json(&aiw_runner::export_bambu_studio_bundle(
                        &output_parent,
                        &bundle_id,
                        &loaded.project,
                        &scenario,
                        &receipt,
                    )?)
                }
                #[cfg(not(windows))]
                {
                    let _ = (project, import_receipt, scenario, output_parent, bundle_id);
                    bail!("Sandbox packaging requires Windows")
                }
            }
            PackageCommand::VerifyBambu {
                bundle,
                manifest_sha256,
            } => {
                #[cfg(windows)]
                {
                    write_json(&aiw_runner::verify_bambu_studio_bundle(
                        &bundle,
                        &manifest_sha256,
                    )?)
                }
                #[cfg(not(windows))]
                {
                    let _ = (bundle, manifest_sha256);
                    bail!("Sandbox packaging requires Windows")
                }
            }
            PackageCommand::ImportBambu {
                bundle,
                manifest_sha256,
                intake_parent,
                intake_id,
            } => {
                #[cfg(windows)]
                {
                    write_json(&aiw_runner::import_bambu_studio_bundle(
                        &bundle,
                        &intake_parent,
                        &intake_id,
                        &manifest_sha256,
                    )?)
                }
                #[cfg(not(windows))]
                {
                    let _ = (bundle, manifest_sha256, intake_parent, intake_id);
                    bail!("Sandbox packaging requires Windows")
                }
            }
        },
        Command::Application(args) => match args.command {
            ApplicationCommand::SummarizeMsiLog { log } => {
                use aiw_provider_wsb::msi_diagnostics::{
                    MAX_MSI_INSTALL_LOG_BYTES, MsiInstallLogSummary,
                };
                let bytes = read_file_bounded(&log, MAX_MSI_INSTALL_LOG_BYTES as u64)?;
                write_json(&MsiInstallLogSummary::from_bytes(&bytes).map_err(anyhow::Error::msg)?)
            }
            ApplicationCommand::PlanMsiInstall {
                project,
                scenario,
                import_receipt,
                timeout_seconds,
                buffer_install_log,
            } => {
                #[cfg(windows)]
                {
                    use aiw_admin_workflow::application_installer::MsiInstallLogMode;

                    let project = read_project(&project)?;
                    let receipt = read_document(&import_receipt, MAX_CONFIG_BYTES)?;
                    let log_mode = if buffer_install_log {
                        MsiInstallLogMode::BufferedVerbose
                    } else {
                        MsiInstallLogMode::FlushedVerbose
                    };
                    write_json(
                        &aiw_admin_workflow::application_installer::plan_msi_install(
                            &project.project,
                            &scenario,
                            &receipt,
                            timeout_seconds,
                            log_mode,
                        )?,
                    )
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        project,
                        scenario,
                        import_receipt,
                        timeout_seconds,
                        buffer_install_log,
                    );
                    bail!("MSI install planning requires Windows protected intake")
                }
            }
            ApplicationCommand::PlanAssessment {
                project,
                settings,
                source,
            } => {
                let project = read_project(&project)?;
                let settings = read_document(&settings, MAX_CONFIG_BYTES)?;
                write_json(&aiw_admin_workflow::application_assessment::preview(
                    &project.project,
                    &settings,
                    &source,
                )?)
            }
            ApplicationCommand::PrepareAssessment {
                project,
                settings,
                source,
                inputs,
                guest_agent,
                guest_agent_sha256,
                evidence_parent,
                operator,
            } => {
                let project = read_project(&project)?;
                let settings: aiw_provider_wsb::assessment::AssessmentSettings =
                    read_document(&settings, MAX_CONFIG_BYTES)?;
                let inputs: std::collections::BTreeMap<String, PathBuf> =
                    read_document(&inputs, MAX_CONFIG_BYTES)?;
                #[cfg(windows)]
                {
                    let prepared = aiw_admin_workflow::application_assessment::prepare_for_review(
                        &project.project,
                        &settings,
                        &source,
                        &inputs,
                        &guest_agent,
                        &guest_agent_sha256,
                        &evidence_parent,
                        &operator,
                    )?;
                    write_json(
                        &serde_json::json!({"run":prepared.run,"recipe":prepared.review.recipe,"plan":prepared.review.plan,"proposedApproval":prepared.review.proposed_approval,"approvalRecorded":false,"executionStarted":false}),
                    )
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        project,
                        settings,
                        source,
                        inputs,
                        guest_agent,
                        guest_agent_sha256,
                        evidence_parent,
                        operator,
                    );
                    bail!(
                        "protected assessment preparation requires Windows; no application was executed"
                    )
                }
            }
            ApplicationCommand::ReportAssessment {
                workspace,
                run_id,
                include_replay_provenance,
            } => {
                #[cfg(windows)]
                {
                    use aiw_admin_workflow::application_assessment::{
                        open_retained, report, report_with_replay_provenance,
                    };
                    let run = open_retained(&workspace, &run_id)?;
                    if include_replay_provenance {
                        write_json(&report_with_replay_provenance(&run)?)
                    } else {
                        write_json(&report(&run)?)
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (workspace, run_id, include_replay_provenance);
                    bail!("protected retained assessment read requires Windows")
                }
            }
            ApplicationCommand::CompareAssessments {
                baseline_workspace,
                baseline_run_id,
                candidate_workspace,
                candidate_run_id,
            } => {
                #[cfg(windows)]
                {
                    let baseline = aiw_admin_workflow::application_assessment::open_retained(
                        &baseline_workspace,
                        &baseline_run_id,
                    )?;
                    let candidate = aiw_admin_workflow::application_assessment::open_retained(
                        &candidate_workspace,
                        &candidate_run_id,
                    )?;
                    write_json(
                        &aiw_admin_workflow::application_assessment::compare_retained(
                            &baseline, &candidate,
                        )?,
                    )
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        baseline_workspace,
                        baseline_run_id,
                        candidate_workspace,
                        candidate_run_id,
                    );
                    bail!("protected retained comparison requires Windows")
                }
            }
            ApplicationCommand::ExportMsiReplayPackage {
                installer,
                install_project,
                install_scenario,
                launch_project,
                launch_scenario,
                source_root,
                source_run_id,
                source_guest_agent_sha256,
                entry_point,
                output_parent,
                package_id,
            } => {
                #[cfg(windows)]
                {
                    use aiw_admin_workflow::msi_replay_package::{MsiReplayExport, export_package};
                    let install = read_project(&install_project)?;
                    let launch = read_project(&launch_project)?;
                    let selection = aiw_runner::verify_windows_sandbox_msi_entry_point(
                        &source_root,
                        &source_run_id,
                        &install.project,
                        &source_guest_agent_sha256,
                        &entry_point,
                    )?;
                    write_json(&export_package(MsiReplayExport {
                        installer: &installer,
                        install_project: &install.project,
                        install_scenario: &install_scenario,
                        launch_project: &launch.project,
                        launch_scenario: &launch_scenario,
                        verified_selection: &selection,
                        output_parent: &output_parent,
                        package_id: &package_id,
                    })?)
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        installer,
                        install_project,
                        install_scenario,
                        launch_project,
                        launch_scenario,
                        source_root,
                        source_run_id,
                        source_guest_agent_sha256,
                        entry_point,
                        output_parent,
                        package_id,
                    );
                    bail!("protected MSI replay package export requires Windows")
                }
            }
            ApplicationCommand::VerifyMsiReplayPackage {
                package,
                expected_manifest_sha256,
                replay_root,
                replay_run_id,
                replay_guest_agent_sha256,
            } => {
                #[cfg(windows)]
                {
                    let verified = aiw_admin_workflow::msi_replay_package::verify_package(
                        &package,
                        &expected_manifest_sha256,
                    )?;
                    match (replay_root, replay_run_id, replay_guest_agent_sha256) {
                        (Some(root), Some(run), Some(agent)) => {
                            write_json(&verified.verify_fresh_selection(&root, &run, &agent)?)
                        }
                        (None, None, None) => write_json(&verified.into_review()),
                        _ => bail!("all three replay evidence arguments are required together"),
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        package,
                        expected_manifest_sha256,
                        replay_root,
                        replay_run_id,
                        replay_guest_agent_sha256,
                    );
                    bail!("protected MSI replay package verification requires Windows")
                }
            }
            ApplicationCommand::PrepareMsiReplayPackage {
                package,
                expected_manifest_sha256,
                guest_agent,
                guest_agent_sha256,
                evidence_parent,
                replay_root,
                replay_run_id,
            } => {
                #[cfg(windows)]
                {
                    let verified = aiw_admin_workflow::msi_replay_package::verify_package(
                        &package,
                        &expected_manifest_sha256,
                    )?;
                    let prepared = verified.prepare(
                        &guest_agent,
                        &guest_agent_sha256,
                        &evidence_parent,
                        replay_root.as_deref().zip(replay_run_id.as_deref()),
                    )?;
                    let result = preparation_result(prepared);
                    write_json(&result).map_err(|error| {
                        let intake = result
                            .receipt
                            .msi
                            .as_ref()
                            .map(|msi| msi.import_receipt.intake_root.final_path.as_str())
                            .unwrap_or("see the preparation receipt");
                        AiwError {
                            code: "AIW_MSI_REPLAY_RESULT_OUTPUT_FAILED".into(),
                            summary: "MSI replay preparation completed but its result could not be written".into(),
                            stage: "msiReplayPreparation".into(),
                            run_id: Some(result.run_id.into()),
                            retryable: false,
                            remediation: "Use the retained workspace and run ID to review the pending approval.".into(),
                            detail: format!(
                                "Preparation workspace: {}. Installer intake location: {intake}. Planning import completed and is pending approval. {error}",
                                result.workspace_root,
                            ).into(),
                        }.into()
                    })
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        package,
                        expected_manifest_sha256,
                        guest_agent,
                        guest_agent_sha256,
                        evidence_parent,
                        replay_root,
                        replay_run_id,
                    );
                    bail!("protected MSI replay package preparation requires Windows")
                }
            }
            ApplicationCommand::ExportAssessmentPackage {
                project,
                settings,
                source,
                inputs,
                output_parent,
                package_id,
            } => {
                let project = read_project(&project)?;
                let settings: aiw_provider_wsb::assessment::AssessmentSettings =
                    read_document(&settings, MAX_CONFIG_BYTES)?;
                let inputs: std::collections::BTreeMap<String, PathBuf> =
                    read_document(&inputs, MAX_CONFIG_BYTES)?;
                #[cfg(windows)]
                {
                    let destination = aiw_admin_workflow::application_package::export_package(
                        &project.project,
                        &settings,
                        &source,
                        &inputs,
                        &output_parent,
                        &package_id,
                    )?;
                    write_json(
                        &serde_json::json!({"package":destination,"approvalIncluded":false,"applicationExecutions":0}),
                    )
                }
                #[cfg(not(windows))]
                {
                    let _ = (project, settings, source, inputs, output_parent, package_id);
                    bail!("protected package export requires Windows")
                }
            }
            ApplicationCommand::VerifyAssessmentPackage {
                package,
                expected_manifest_sha256,
                format,
            } => {
                #[cfg(windows)]
                {
                    use aiw_admin_workflow::application_package::{
                        review_package_with_manifest_sha256, verify_package_with_manifest_sha256,
                    };
                    let expected = expected_manifest_sha256.as_deref();
                    match format {
                        ReplayPackageFormat::Json => {
                            let verified = verify_package_with_manifest_sha256(&package, expected)?;
                            verified.revalidate()?;
                            write_json(&verified.package)
                        }
                        ReplayPackageFormat::Review => {
                            write_json(&review_package_with_manifest_sha256(&package, expected)?)
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (package, expected_manifest_sha256, format);
                    bail!("protected package verification requires Windows")
                }
            }
            ApplicationCommand::CompareAssessmentPackages {
                baseline,
                candidate,
                include_candidate_review,
            } => {
                #[cfg(windows)]
                {
                    use aiw_admin_workflow::application_package::{
                        compare_packages, compare_packages_with_candidate_review,
                    };
                    let comparison = if include_candidate_review {
                        compare_packages_with_candidate_review(&baseline, &candidate)?
                    } else {
                        compare_packages(&baseline, &candidate)?
                    };
                    write_json(&comparison)
                }
                #[cfg(not(windows))]
                {
                    let _ = (baseline, candidate, include_candidate_review);
                    bail!("protected package comparison requires Windows")
                }
            }
            ApplicationCommand::PrepareAssessmentPackage {
                package,
                expected_manifest_sha256,
                guest_agent,
                guest_agent_sha256,
                evidence_parent,
                operator,
            } => {
                #[cfg(windows)]
                {
                    let prepared =
                        aiw_admin_workflow::application_assessment::prepare_package_for_review_with_manifest_sha256(
                            &package,
                            expected_manifest_sha256.as_deref(),
                            &guest_agent,
                            &guest_agent_sha256,
                            &evidence_parent,
                            &operator,
                        )?;
                    write_json(&prepared.replay_package_output())
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        package,
                        expected_manifest_sha256,
                        guest_agent,
                        guest_agent_sha256,
                        evidence_parent,
                        operator,
                    );
                    bail!("protected package preparation requires Windows")
                }
            }
            ApplicationCommand::Inspect { source, kind } => {
                #[cfg(windows)]
                let held_file = matches!(kind, ApplicationKindArg::Msi | ApplicationKindArg::Exe)
                    .then(|| {
                        HeldApplicationFile::open_with_download_metadata(&source)
                            .map_err(|source| anyhow!(ApplicationAuthorityFailed { source }))
                    })
                    .transpose()?;
                #[cfg(windows)]
                let held_portable = matches!(kind, ApplicationKindArg::PortableDirectory)
                    .then(|| {
                        HeldPortableDirectory::open(&source)
                            .map_err(|source| anyhow!(ApplicationAuthorityFailed { source }))
                    })
                    .transpose()?;
                let mut inspection = inspect_application_source(&source, kind.into())
                    .map_err(|source| anyhow!(ApplicationInspectionFailed { source }))?;
                #[cfg(windows)]
                if let Some(held) = held_file.as_ref() {
                    let observed = held.observation();
                    if inspection.sha256.as_deref() != Some(&observed.sha256)
                        || inspection.size_bytes != Some(observed.size_bytes)
                    {
                        return Err(anyhow!(ApplicationAuthorityFailed {
                            source: SourceInspectionError::Drift,
                        }));
                    }
                    held.revalidate()
                        .map_err(|source| anyhow!(ApplicationAuthorityFailed { source }))?;
                    inspection.signature_status = held
                        .embedded_signature_status()
                        .map_err(|source| anyhow!(ApplicationAuthorityFailed { source }))?;
                    inspection.canonical_path = observed.canonical_path.clone();
                    inspection.file_authority = Some(ApplicationFileAuthority {
                        schema_version: if observed.download_metadata.is_empty() {
                            APPLICATION_FILE_AUTHORITY_SCHEMA
                        } else {
                            aiw_probe::APPLICATION_DOWNLOAD_AUTHORITY_SCHEMA
                        }
                        .to_owned(),
                        identity: observed.identity.clone(),
                        size_bytes: observed.size_bytes,
                        sha256: observed.sha256.clone(),
                        link_count: observed.link_count,
                        only_unnamed_data_stream: observed.only_unnamed_data_stream,
                        download_metadata: observed.download_metadata.clone(),
                    });
                    inspection.limitations.retain(|value| {
                        !value.starts_with("Authenticode signer and trust")
                            && !value.starts_with("Windows hard-link and alternate-stream")
                            && !value.starts_with("Path checks are observational")
                    });
                    inspection.limitations.push(
                        match inspection.signature_status {
                            ReadinessState::Available => "The embedded Authenticode signature validated under cache-only whole-chain policy; signer identity and timestamp are not yet recorded.",
                            ReadinessState::Missing => "No embedded Authenticode signature was found; catalog membership and signer identity are not yet assessed.",
                            ReadinessState::Unknown => "The embedded Authenticode signature did not validate under cache-only whole-chain policy; unknown never means trusted.",
                            ReadinessState::NeedsElevation => unreachable!("signature inspection never requests elevation"),
                        }
                        .to_owned(),
                    );
                }
                #[cfg(windows)]
                if let Some(held) = held_portable.as_ref() {
                    let path_manifest = inspection.portable_manifest.as_ref().ok_or_else(|| {
                        anyhow!(ApplicationAuthorityFailed {
                            source: SourceInspectionError::Drift,
                        })
                    })?;
                    if path_manifest.schema_version != held.manifest().schema_version
                        || path_manifest.entries != held.manifest().entries
                        || path_manifest.total_size_bytes != held.manifest().total_size_bytes
                        || path_manifest.manifest_sha256 != held.manifest().manifest_sha256
                    {
                        return Err(anyhow!(ApplicationAuthorityFailed {
                            source: SourceInspectionError::Drift,
                        }));
                    }
                    held.revalidate()
                        .map_err(|source| anyhow!(ApplicationAuthorityFailed { source }))?;
                    inspection.canonical_path = held.manifest().root_path.clone();
                    inspection.size_bytes = Some(held.manifest().total_size_bytes);
                    inspection.portable_manifest = Some(held.manifest().clone());
                    inspection.portable_directory_authority = Some(held.authority().clone());
                    inspection.limitations.retain(|value| {
                        !value.starts_with("Windows hard-link and alternate-stream")
                            && !value.starts_with("Portable traversal is path-based")
                    });
                    inspection.limitations.push(
                        "Held handle-relative traversal binds every observed object, but a directory namespace addition after final enumeration cannot be excluded until protected import."
                            .to_owned(),
                    );
                }
                write_json(&inspection)
            }
            ApplicationCommand::Import {
                source,
                kind,
                intake_parent,
                intake_id,
                archive_download_metadata,
            } => {
                #[cfg(windows)]
                {
                    let inspection_kind: ApplicationInspectionKind = kind.into();
                    let held = if archive_download_metadata {
                        HeldApplicationFile::open_with_download_metadata(&source)
                    } else {
                        HeldApplicationFile::open(&source)
                    }
                    .map_err(|source| anyhow!(ApplicationAuthorityFailed { source }))?;
                    let inspection = inspect_application_source(&source, inspection_kind)
                        .map_err(|source| anyhow!(ApplicationInspectionFailed { source }))?;
                    if inspection.sha256.as_deref() != Some(&held.observation().sha256)
                        || inspection.size_bytes != Some(held.observation().size_bytes)
                    {
                        return Err(anyhow!(ApplicationAuthorityFailed {
                            source: SourceInspectionError::Drift,
                        }));
                    }
                    let receipt = import_application_file_with_metadata(
                        &intake_parent,
                        &intake_id,
                        inspection_kind,
                        &held,
                        archive_download_metadata,
                    )
                    .map_err(|source| {
                        anyhow!(SourceImportFailed {
                            source,
                            verification: false,
                        })
                    })?;
                    write_json(&receipt)
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        source,
                        kind,
                        intake_parent,
                        intake_id,
                        archive_download_metadata,
                    );
                    bail!("protected application import requires Windows")
                }
            }
            ApplicationCommand::VerifyImport { receipt } => {
                #[cfg(windows)]
                {
                    let receipt: ApplicationFileImportReceipt =
                        read_document(&receipt, MAX_CONFIG_BYTES)?;
                    let verified = verify_application_file_import(&receipt).map_err(|source| {
                        anyhow!(SourceImportFailed {
                            source,
                            verification: true,
                        })
                    })?;
                    write_json(&verified)
                }
                #[cfg(not(windows))]
                {
                    let _ = receipt;
                    bail!("protected application import verification requires Windows")
                }
            }
            ApplicationCommand::ImportPortable {
                source,
                intake_parent,
                intake_id,
            } => {
                #[cfg(windows)]
                {
                    let held = HeldPortableDirectory::open(&source)
                        .map_err(|source| anyhow!(ApplicationAuthorityFailed { source }))?;
                    let receipt = import_portable_directory(&intake_parent, &intake_id, &held)
                        .map_err(|source| {
                            anyhow!(PortableImportFailed {
                                source,
                                verification: false,
                            })
                        })?;
                    write_json(&receipt)
                }
                #[cfg(not(windows))]
                {
                    let _ = (source, intake_parent, intake_id);
                    bail!("protected portable import requires Windows")
                }
            }
            ApplicationCommand::VerifyPortableImport { receipt } => {
                #[cfg(windows)]
                {
                    let receipt: PortableDirectoryImportReceipt =
                        read_document(&receipt, MAX_CONFIG_BYTES)?;
                    let verified =
                        verify_portable_directory_import(&receipt).map_err(|source| {
                            anyhow!(PortableImportFailed {
                                source,
                                verification: true,
                            })
                        })?;
                    write_json(&verified)
                }
                #[cfg(not(windows))]
                {
                    let _ = receipt;
                    bail!("protected portable import verification requires Windows")
                }
            }
        },
        Command::Project(args) => match args.command {
            ProjectCommand::Validate { path } => {
                let loaded = read_project(&path)?;
                let issues = validate_project_for_planning(&loaded.project);
                write_json(&ProjectValidationResult {
                    valid: issues.is_empty(),
                    source_schema_version: loaded.source_schema_version,
                    effective_schema_version: PROJECT_SCHEMA_VERSION,
                    migration_review: migration_review_status(&loaded.project),
                    project_revision_hash: project_revision_hash(&loaded.project)?,
                    issues,
                })
            }
            ProjectCommand::Migrate { path, output } => {
                let legacy = read_legacy_project(&path)?;
                let project = migrate_v0alpha1(&legacy);
                write_document_new(&output, &project)?;
                let planning_issues = validate_project_for_planning(&project);
                write_json(&ProjectMigrationResult {
                    output,
                    source_schema_version: LEGACY_PROJECT_SCHEMA_VERSION,
                    target_schema_version: PROJECT_SCHEMA_VERSION,
                    migration_review: migration_review_status(&project),
                    project_revision_hash: project_revision_hash(&project)?,
                    planning_valid: planning_issues.is_empty(),
                    planning_issues,
                })
            }
        },
        Command::ModelPack(args) => match args.command {
            ModelPackCommand::Validate { path } => {
                let pack: ModelPack = read_document(&path, MAX_CONFIG_BYTES)?;
                emit_validation(validate_model_pack(&pack))
            }
        },
        Command::Analyst(args) => match args.command {
            AnalystCommand::Validate {
                report,
                evidence_log,
                model_pack,
            } => {
                let report: AnalystReport = read_document(&report, MAX_CONFIG_BYTES)?;
                let records = read_evidence_log(&evidence_log)?;
                let model_pack: ModelPack = read_document(&model_pack, MAX_CONFIG_BYTES)?;
                write_json(&validate_analyst_report(&report, &records, &model_pack)?)
            }
        },
        Command::Evidence(args) => match args.command {
            EvidenceCommand::Verify { log } => {
                let records = read_evidence_log(&log)?;
                write_json(&verify_records(&records)?)
            }
        },
        Command::Bundle(args) => match args.command {
            BundleCommand::Build { root, spec } => {
                let spec: AssessmentBundleSpec = read_document(&spec, MAX_CONFIG_BYTES)?;
                write_json(&build_assessment_bundle(&root, &spec)?)
            }
            BundleCommand::Verify { root, manifest } => {
                let manifest: AssessmentBundleManifest =
                    read_document(&manifest, MAX_CONFIG_BYTES)?;
                write_json(&verify_assessment_bundle(&root, &manifest)?)
            }
        },
        Command::Canary(args) => match args.command {
            CanaryCommand::Evaluate {
                plan,
                observations,
                evidence_log,
            } => {
                let plan: CanaryPlan = read_document(&plan, MAX_CONFIG_BYTES)?;
                let observations: CanaryObservationSet =
                    read_document(&observations, MAX_CONFIG_BYTES)?;
                let evidence_records = read_evidence_log(&evidence_log)?;
                write_json(&evaluate_canaries(&plan, &observations, &evidence_records)?)
            }
        },
        Command::Probe(args) => match args.command {
            ProbeCommand::Host => write_json(&probe_host()),
            ProbeCommand::Token => write_json(&collect_current_process_token()?),
        },
        Command::Host(args) => match args.command {
            HostCommand::Assess => write_json(&assess_windows_sandbox()),
        },
        Command::Run(args) => match args.command {
            RunCommand::PrepareWsbBambu {
                run_id,
                project,
                guest_agent,
                guest_agent_sha256,
                workspace_parent,
                created_at,
                import_receipt,
                scenario,
            } => {
                let loaded = read_project(&project)?;
                let receipt: ApplicationFileImportReceipt =
                    read_document(&import_receipt, MAX_CONFIG_BYTES)?;
                #[cfg(windows)]
                {
                    let prepared = aiw_runner::prepare_windows_sandbox_bambu_bundle(
                        &run_id,
                        &loaded.project,
                        &guest_agent,
                        &guest_agent_sha256,
                        &workspace_parent,
                        &created_at,
                        aiw_runner::WsbBambuPreparationInput {
                            import_receipt: &receipt,
                            scenario_id: &scenario,
                        },
                    )
                    .map_err(|source| anyhow!(RunPreparationFailed { run_id, source }))?;
                    write_json(&preparation_result(prepared))
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        run_id,
                        loaded,
                        guest_agent,
                        guest_agent_sha256,
                        workspace_parent,
                        created_at,
                        receipt,
                        scenario,
                    );
                    bail!("Bambu preparation requires Windows")
                }
            }
            RunCommand::PrepareWsbMsi(args) => prepare_wsb_msi(*args),
            RunCommand::PrepareWsb {
                run_id,
                project,
                guest_agent,
                guest_agent_sha256,
                workspace_parent,
                created_at,
            } => {
                let loaded = read_project(&project)?;
                #[cfg(windows)]
                {
                    let prepared = prepare_windows_sandbox_bundle(
                        &run_id,
                        &loaded.project,
                        &guest_agent,
                        &guest_agent_sha256,
                        &workspace_parent,
                        &run_id,
                        &created_at,
                    )
                    .map_err(|source| {
                        anyhow!(RunPreparationFailed {
                            run_id: run_id.clone(),
                            source,
                        })
                    })?;
                    write_json(&preparation_result(prepared))
                }
                #[cfg(not(windows))]
                {
                    let _ = (
                        loaded,
                        guest_agent,
                        guest_agent_sha256,
                        workspace_parent,
                        created_at,
                    );
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "Windows Sandbox preparation requires Windows",
                        stage: "wsbPreparation",
                        remediation: "Run preparation on a supported Windows host after completing the non-mutating readiness assessment.",
                        detail: "No workspace was created and no provider was acquired.",
                        run_id,
                    }))
                }
            }
            RunCommand::VerifyPreparedWsb {
                workspace,
                project,
                guest_agent_sha256,
            } => {
                let loaded = read_project(&project)?;
                let fallback_run_id = workspace
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or("unknown")
                    .to_owned();
                #[cfg(windows)]
                {
                    let prepared = verify_windows_sandbox_preparation(
                        &workspace,
                        &loaded.project,
                        &guest_agent_sha256,
                    )
                    .map_err(|source| {
                        anyhow!(RunPreparationFailed {
                            run_id: fallback_run_id,
                            source,
                        })
                    })?;
                    write_json(&preparation_result(prepared))
                }
                #[cfg(not(windows))]
                {
                    let _ = (loaded, guest_agent_sha256);
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "Windows Sandbox preparation verification requires Windows",
                        stage: "wsbPreparation",
                        remediation: "Verify this workspace on its original supported Windows host.",
                        detail: "No provider was acquired and no workspace state was changed.",
                        run_id: fallback_run_id,
                    }))
                }
            }
            RunCommand::ImportPreparedWsb { .. } => {
                unreachable!("preparation import is dispatched before general commands")
            }
            RunCommand::Plan {
                root,
                plan,
                project,
            } => {
                let plan = RunPlan::from_value(read_document(&plan, MAX_CONFIG_BYTES)?)?;
                let loaded = read_project(&project)?;
                let issues = validate_project_for_planning(&loaded.project);
                if !issues.is_empty() {
                    bail!("project is not ready for planning");
                }
                let expected_id = &loaded.project.metadata.name;
                let expected_hash = project_revision_hash(&loaded.project)?;
                if plan.project_id != *expected_id || plan.project_revision_hash != expected_hash {
                    bail!("run plan does not match the validated project revision");
                }
                let layout = RunLayout::new(&root, &plan.run_id)?;
                layout.create(&plan)?;
                write_json(&plan)
            }
            RunCommand::Approve {
                root,
                run_id,
                approval,
            } => {
                let approval: ApprovalRecord = read_document(&approval, MAX_CONFIG_BYTES)?;
                let layout = RunLayout::new(&root, run_id)?;
                layout.write_approval(&approval)?;
                write_json(&approval)
            }
            RunCommand::ReviewApproval {
                root,
                run_id,
                approved_by,
                approved_at,
            } => {
                use std::io::IsTerminal;
                if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
                    return Err(AiwError {
                        code: "AIW_APPROVAL_TERMINAL_REQUIRED".into(),
                        summary: "review-approval requires terminal input and visible review".into(),
                        stage: "approvalReview".into(), run_id: Some(run_id.into()), retryable: false,
                        remediation: "Run in an interactive terminal, or use run approve --approval for explicit automation.".into(),
                        detail: "Standard input and standard error must both be terminals. No approval was recorded.".into(),
                    }.into());
                }
                let layout = RunLayout::new(&root, run_id)?;
                let plan = layout.read_plan()?;
                let approval = ApprovalRecord::for_plan(&plan, approved_by, approved_at)?;
                if !approval_review::confirm(
                    &approval,
                    &plan,
                    io::stdin().lock(),
                    io::stderr().lock(),
                )? {
                    return write_json(&serde_json::json!({
                        "runId": layout.run_id(), "approvalRecorded": false,
                        "reason": "Approval cancelled; no approval was recorded."
                    }));
                }
                // The service re-reads and validates the exact plan under its mutation lock.
                // A plan change during review cannot acquire approval for different content.
                layout.write_approval(&approval)?;
                write_json(&approval)
            }
            RunCommand::Status { root, run_id } => {
                let layout = RunLayout::new(&root, run_id)?;
                let core = layout.status()?;
                let windows_sandbox = observe_wsb_status(&layout)?;
                write_json(&RunStatusEnvelope {
                    schema_version: RUN_STATUS_SCHEMA_VERSION.to_owned(),
                    run_id: layout.run_id().to_owned(),
                    core,
                    windows_sandbox,
                })
            }
            RunCommand::Recover { root, run_id } => {
                let layout = RunLayout::new(&root, run_id)?;
                let core = layout.recovery_status()?;
                let provider_status = observe_wsb_status(&layout)?;
                if matches!(
                    provider_status.status,
                    WsbSessionDisposition::RecoveryRequired | WsbSessionDisposition::Clean
                ) {
                    #[cfg(windows)]
                    {
                        let windows_sandbox =
                            recover_windows_sandbox(&layout).map_err(|source| {
                                anyhow!(RunRecoveryFailed {
                                    run_id: layout.run_id().to_owned(),
                                    source,
                                })
                            })?;
                        return write_json(&RunRecoveryEnvelope {
                            schema_version: RUN_RECOVERY_SCHEMA_VERSION.to_owned(),
                            run_id: layout.run_id().to_owned(),
                            core: layout.status()?,
                            windows_sandbox: Some(windows_sandbox),
                        });
                    }
                    #[cfg(not(windows))]
                    {
                        return Err(anyhow!(RunOperationUnavailable {
                            code: "AIW_WINDOWS_REQUIRED",
                            summary: "Windows Sandbox recovery requires Windows",
                            stage: "wsbRecovery",
                            remediation: "Recover this exact run on its original supported Windows host; do not modify provider or transaction state manually.",
                            detail: "The persisted run was not changed.",
                            run_id: layout.run_id().to_owned(),
                        }));
                    }
                }
                write_json(&RunRecoveryEnvelope {
                    schema_version: RUN_RECOVERY_SCHEMA_VERSION.to_owned(),
                    run_id: layout.run_id().to_owned(),
                    core,
                    windows_sandbox: None,
                })
            }
            RunCommand::Cancel {
                root,
                run_id,
                requested_by,
                requested_at,
            } => {
                let layout = RunLayout::new(&root, run_id)?;
                let cancellation = layout.request_cancellation(requested_by, requested_at)?;
                write_json(&cancellation)
            }
            RunCommand::ReportWsbMsi {
                root,
                run_id,
                project,
                guest_agent_sha256,
                select_entry_point,
                format,
            } => {
                let loaded = read_project(&project)?;
                #[cfg(windows)]
                {
                    let report_error = |source| {
                        anyhow!(RunReportFailed {
                            run_id: run_id.clone(),
                            source,
                        })
                    };
                    if let Some(path) = select_entry_point {
                        let verified = aiw_runner::verify_windows_sandbox_msi_entry_point(
                            &root,
                            &run_id,
                            &loaded.project,
                            &guest_agent_sha256,
                            &path,
                        )
                        .map_err(report_error)?;
                        return write_json(verified.selection());
                    }
                    let report = aiw_runner::report_windows_sandbox_msi(
                        &root,
                        &run_id,
                        &loaded.project,
                        &guest_agent_sha256,
                    )
                    .map_err(report_error)?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&report),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", report.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (root, loaded, guest_agent_sha256, select_entry_point, format);
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "retained Windows workspace verification requires Windows",
                        stage: "wsbReport",
                        remediation: "Read the retained workspace on its original Windows host.",
                        detail: "No files or provider state were changed.",
                        run_id,
                    }))
                }
            }
            RunCommand::ReportWsbBambuRun {
                root,
                run_id,
                project,
                guest_agent_sha256,
                format,
            } => {
                let loaded = read_project(&project)?;
                #[cfg(windows)]
                {
                    let report = aiw_runner::report_windows_sandbox_bambu_run(
                        &root,
                        &run_id,
                        &loaded.project,
                        &guest_agent_sha256,
                    )
                    .map_err(|source| {
                        anyhow!(RunReportFailed {
                            run_id: run_id.clone(),
                            source
                        })
                    })?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&report),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", aiw_runner::render_bambu_run_report_markdown(&report));
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (root, loaded, guest_agent_sha256, format);
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "retained Windows workspace verification requires Windows",
                        stage: "wsbReport",
                        remediation: "Read the retained workspace on its original Windows host.",
                        detail: "No files or provider state were changed.",
                        run_id,
                    }))
                }
            }
            RunCommand::ReportWsbMsiRun {
                root,
                run_id,
                project,
                guest_agent_sha256,
                format,
            } => {
                let loaded = read_project(&project)?;
                #[cfg(windows)]
                {
                    let report = aiw_runner::report_windows_sandbox_msi_run(
                        &root,
                        &run_id,
                        &loaded.project,
                        &guest_agent_sha256,
                    )
                    .map_err(|source| {
                        anyhow!(RunReportFailed {
                            run_id: run_id.clone(),
                            source
                        })
                    })?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&report),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", report.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (root, loaded, guest_agent_sha256, format);
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "retained Windows workspace verification requires Windows",
                        stage: "wsbReport",
                        remediation: "Read the retained workspace on its original Windows host.",
                        detail: "No files or provider state were changed.",
                        run_id,
                    }))
                }
            }
            RunCommand::ExportWsbMsiDocument {
                root,
                run_id,
                project,
                guest_agent_sha256,
                destination,
                format,
            } => {
                let loaded = read_project(&project).map_err(|error| {
                    document_export_error(
                        &run_id,
                        RunnerError::Receipt(format!("cannot read export project: {error}")),
                    )
                })?;
                #[cfg(windows)]
                {
                    let export = aiw_runner::export_windows_sandbox_msi_document(
                        &root,
                        &run_id,
                        &loaded.project,
                        &guest_agent_sha256,
                        &destination,
                    )
                    .map_err(|source| document_export_error(&run_id, source))?;
                    let output = match format {
                        AdminOutputFormat::Json => write_json(&export),
                        AdminOutputFormat::Summary => {
                            write_document_export_summary(&mut io::stdout(), &export)
                        }
                    };
                    output.map_err(|error| document_export_output_error(&run_id, error))
                }
                #[cfg(not(windows))]
                {
                    let _ = (root, loaded, guest_agent_sha256, destination, format);
                    Err(anyhow!(AiwError {
                        code: "AIW_WINDOWS_REQUIRED".into(),
                        summary: "interactive document export requires Windows".into(),
                        stage: "wsbDocumentExport".into(),
                        remediation: "Export this exact retained interactive run on its original supported Windows host.".into(),
                        detail: "No files or provider state were changed.".into(),
                        run_id: Some(run_id.into()),
                        retryable: false,
                    }))
                }
            }
            RunCommand::ReportAssessment { input, format } => {
                let manifest: aiw_runner::ApplicationAssessmentInput =
                    read_document(&input, 1024 * 1024)?;
                let report = aiw_runner::report_application_assessment(&manifest)
                    .map_err(|error| anyhow!(error))?;
                match format {
                    AssessmentReportFormat::Json => write_json(&report),
                    AssessmentReportFormat::Markdown => {
                        print!("{}", report.to_markdown());
                        Ok(())
                    }
                }
            }
            RunCommand::ReportWsbSet { input, format } => {
                let manifest: aiw_runner::WsbReportSetInput = read_document(&input, 1024 * 1024)?;
                manifest.validate().map_err(|error| anyhow!(error))?;
                #[cfg(windows)]
                {
                    let report =
                        aiw_runner::report_windows_sandbox_set(&manifest).map_err(|source| {
                            anyhow!(RunReportFailed {
                                run_id: "report-set".to_owned(),
                                source: RunnerError::Receipt(source),
                            })
                        })?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&report),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", report.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (manifest, format);
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "retained Windows workspace verification requires Windows",
                        stage: "wsbReportSet",
                        remediation: "Read the retained workspaces on their original Windows host.",
                        detail: "No files or provider state were changed.",
                        run_id: input.display().to_string(),
                    }))
                }
            }
            RunCommand::ReportWsbSettingsComparison { input } => {
                let manifest: WsbMsiReportSetInput = read_document(&input, 1024 * 1024)?;
                #[cfg(windows)]
                {
                    let report = aiw_runner::report_windows_sandbox_settings_comparison(&manifest)
                        .map_err(|source| {
                            anyhow!(RunReportFailed {
                                run_id: "settings-comparison".to_owned(),
                                source: RunnerError::Receipt(source),
                            })
                        })?;
                    write_json(&report)
                }
                #[cfg(not(windows))]
                {
                    let _ = manifest;
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "retained Windows workspace verification requires Windows",
                        stage: "wsbSettingsComparison",
                        remediation: "Read the retained workspaces on their original Windows host.",
                        detail: "No files or provider state were changed.",
                        run_id: input.display().to_string(),
                    }))
                }
            }
            RunCommand::ReportWsbMsiSet { input, format } => {
                let manifest: WsbMsiReportSetInput = read_document(&input, 1024 * 1024)?;
                manifest.validate().map_err(|error| anyhow!(error))?;
                #[cfg(windows)]
                {
                    let report = report_windows_sandbox_msi_set(&manifest).map_err(|source| {
                        anyhow!(RunReportFailed {
                            run_id: "report-set".to_owned(),
                            source: RunnerError::Receipt(source),
                        })
                    })?;
                    match format {
                        AssessmentReportFormat::Json => write_json(&report),
                        AssessmentReportFormat::Markdown => {
                            print!("{}", report.to_markdown());
                            Ok(())
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (manifest, format);
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "retained Windows workspace verification requires Windows",
                        stage: "wsbReportSet",
                        remediation: "Read the retained workspaces on their original Windows host.",
                        detail: "No files or provider state were changed.",
                        run_id: input.display().to_string(),
                    }))
                }
            }
            RunCommand::Start {
                root,
                run_id,
                project,
                guest_agent_sha256,
                timeout_seconds,
            } => {
                let loaded = read_project(&project)?;
                #[cfg(windows)]
                {
                    if root.file_name().and_then(|value| value.to_str()) != Some(run_id.as_str()) {
                        return Err(anyhow!(RunStartFailed {
                            run_id,
                            source: RunnerError::ApprovalBinding,
                        }));
                    }
                    let execution = start_approved_windows_sandbox(
                        &root,
                        &project,
                        &loaded.project,
                        &guest_agent_sha256,
                        timeout_seconds,
                    )
                    .map_err(|source| {
                        anyhow!(RunStartFailed {
                            run_id: run_id.clone(),
                            source,
                        })
                    })?;
                    write_json(&execution)
                }
                #[cfg(not(windows))]
                {
                    let _ = (root, loaded, guest_agent_sha256, timeout_seconds);
                    Err(anyhow!(RunOperationUnavailable {
                        code: "AIW_WINDOWS_REQUIRED",
                        summary: "approved Windows Sandbox execution requires Windows",
                        stage: "wsbRunner",
                        remediation: "Start this exact approved run on its original supported Windows host.",
                        detail: "No provider was acquired and no run state was changed.",
                        run_id,
                    }))
                }
            }
        },
        Command::Provider(args) => match args.command {
            ProviderCommand::SevenzipIdentity => write_json(&serde_json::json!({
                "schemaVersion":"aiw.dev/sevenzip-source-identity/v0alpha1",
                "sourceSha256":aiw_probe::seven_zip_source_sha256(),
                "installerSha256":aiw_probe::sevenzip::SEVENZIP_INSTALLER_SHA256,
                "installerSizeBytes":aiw_probe::sevenzip::SEVENZIP_INSTALLER_SIZE_BYTES,
            })),
            ProviderCommand::PairedControlIdentity => write_json(
                &serde_json::json!({"schemaVersion":"aiw.dev/paired-control-source-identity/v0alpha1","revision":aiw_probe::PAIRED_CONTROL_REVISION,"sourceSha256":aiw_probe::paired_controls::paired_control_source_sha256(),"policy":"classicAppContainerNoCapabilitiesFixedChildOutputGrant"}),
            ),
            ProviderCommand::CompileBambuExportScenario { project, scenario } => {
                let loaded = read_project(&project)?;
                let scenario = aiw_provider_wsb::compile_bambu_studio_export_scenario(
                    &loaded.project,
                    &scenario,
                )?;
                write_json(&serde_json::json!({
                    "schemaVersion": "aiw.dev/bambu-export-scenario-compilation/v0alpha1",
                    "projectRevisionSha256": project_revision_hash(&loaded.project)?,
                    "scenarioSha256": scenario.canonical_sha256()?,
                    "scenario": scenario,
                }))
            }
            ProviderCommand::CompileBambuScenario { project, scenario } => {
                let loaded = read_project(&project)?;
                let scenario = compile_bambu_studio_info_scenario(&loaded.project, &scenario)?;
                write_json(&BambuScenarioCompilation {
                    schema_version: "aiw.dev/bambu-scenario-compilation/v0alpha1",
                    execution_supported: false,
                    project_revision_sha256: project_revision_hash(&loaded.project)?,
                    scenario_sha256: scenario.canonical_sha256()?,
                    scenario,
                })
            }
            ProviderCommand::CompileMsiScenario { project, scenario } => {
                let loaded = read_project(&project)?;
                let scenario =
                    aiw_provider_wsb::compile_imported_msi_scenario(&loaded.project, &scenario)?;
                write_json(&MsiScenarioCompilation {
                    schema_version: "aiw.dev/msi-scenario-compilation/v0alpha1",
                    project_revision_sha256: project_revision_hash(&loaded.project)?,
                    scenario_sha256: scenario.canonical_sha256()?,
                    scenario,
                })
            }
            ProviderCommand::Wsb { plan } => {
                let plan: WindowsSandboxPlan = read_document(&plan, MAX_CONFIG_BYTES)?;
                validate_host_mappings(&plan)?;
                write_json(&render_config(&plan)?)
            }
            ProviderCommand::WsbCli {
                plan,
                binary,
                sandbox_id,
            } => {
                let plan: WindowsSandboxPlan = read_document(&plan, MAX_CONFIG_BYTES)?;
                validate_host_mappings(&plan)?;
                write_json(&plan_cli_lifecycle(&binary, &sandbox_id, &plan)?)
            }
            ProviderCommand::WsbReceipt {
                output_root,
                expectation,
            } => {
                let expectation: WindowsSandboxCompletionExpectation =
                    read_document(&expectation, MAX_CONFIG_BYTES)?;
                write_json(&verify_completion_receipt(&output_root, &expectation)?)
            }
            ProviderCommand::Mxc { plan } => {
                let plan: MxcGoldenProbePlan = read_document(&plan, MAX_CONFIG_BYTES)?;
                write_json(&plan_golden_probe(&plan)?)
            }
            ProviderCommand::MxcProbe { binary } => write_json(&plan_capability_probe(&binary)?),
        },
        Command::Schema(args) => match args.kind {
            SchemaKind::AssessmentSettings => write_json(&schema_for!(
                aiw_provider_wsb::assessment::AssessmentSettings
            )),
            SchemaKind::CompiledAssessment => write_json(&schema_for!(
                aiw_provider_wsb::assessment::CompiledAssessment
            )),
            SchemaKind::ApplicationAssessmentGuestRequest => write_json(&schema_for!(
                aiw_provider_wsb::assessment_request::ApplicationAssessmentGuestRequest
            )),
            SchemaKind::ApplicationAssessmentResult => write_json(&schema_for!(
                aiw_provider_wsb::assessment_observation::ApplicationAssessmentResult
            )),
            SchemaKind::VerifiedAssessmentEvidence => write_json(&schema_for!(
                aiw_provider_wsb::assessment_evidence::VerifiedAssessmentEvidence
            )),
            SchemaKind::GenericApplicationRunReport => {
                write_json(&schema_for!(aiw_runner::GenericApplicationRunReport))
            }
            SchemaKind::ImportedMsiGuestRequest => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiGuestRequest))
            }
            SchemaKind::ImportedMsiScenarioResult => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiScenarioResult))
            }
            SchemaKind::WsbMsiAssessmentReport => {
                write_json(&schema_for!(aiw_runner::WsbMsiAssessmentReport))
            }
            SchemaKind::WsbMsiDocumentExport => {
                write_json(&schema_for!(aiw_runner::WsbMsiDocumentExport))
            }
            SchemaKind::WsbMsiRecipeInspection => {
                write_json(&schema_for!(aiw_runner::WsbMsiRecipeInspection))
            }
            SchemaKind::WsbLaunchProfile => {
                write_json(&schema_for!(aiw_runner::WsbLaunchProfileExport))
            }
            SchemaKind::WsbLaunchPreflight => {
                write_json(&schema_for!(aiw_runner::WsbLaunchPreflight))
            }
            SchemaKind::ImportedMsiStageProgress => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiStageProgress))
            }
            SchemaKind::ImportedMsiFailedAttempt => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiFailedAttempt))
            }
            SchemaKind::MsiFailedSnapshots => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiFailedSnapshots))
            }
            SchemaKind::MsiProductRegistration => write_json(&schema_for!(
                aiw_provider_wsb::ImportedMsiProductRegistrationEvidence
            )),
            SchemaKind::WsbMsiRunReport => write_json(&schema_for!(aiw_runner::WsbMsiRunReport)),
            SchemaKind::WsbReportSetInput => {
                write_json(&schema_for!(aiw_runner::WsbReportSetInput))
            }
            SchemaKind::WsbReportSet => write_json(&schema_for!(aiw_runner::WsbReportSet)),
            SchemaKind::ApplicationAssessmentInput => {
                write_json(&schema_for!(aiw_runner::ApplicationAssessmentInput))
            }
            SchemaKind::ApplicationAssessmentReport => {
                write_json(&schema_for!(aiw_runner::ApplicationAssessmentReport))
            }
            SchemaKind::WsbMsiReportSetInput => {
                write_json(&schema_for!(aiw_runner::WsbMsiReportSetInput))
            }
            SchemaKind::WsbMsiReportSet => write_json(&schema_for!(aiw_runner::WsbMsiReportSet)),
            SchemaKind::WsbSettingsComparison => {
                write_json(&schema_for!(aiw_runner::WsbSettingsComparison))
            }
            SchemaKind::ImportedMsiBehaviorEvidence => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiBehaviorEvidence))
            }
            SchemaKind::MsiRuntimeContext => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiRuntimeContext))
            }
            SchemaKind::MsiRegistry => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiRegistryEvidence))
            }
            SchemaKind::MsiApplicationToken => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedMsiApplicationToken))
            }
            SchemaKind::WsbApprovedExecution => {
                write_json(&schema_for!(aiw_runner::WsbApprovedExecution))
            }
            SchemaKind::CompiledMsiScenario => write_json(&schema_for!(CompiledMsiScenario)),
            SchemaKind::CompiledBambuScenario => write_json(&schema_for!(CompiledBambuScenario)),
            SchemaKind::CompiledBambuExportScenario => {
                write_json(&schema_for!(aiw_provider_wsb::CompiledBambuExportScenario))
            }
            SchemaKind::ImportedBambuGuestRequest => {
                write_json(&schema_for!(aiw_provider_wsb::ImportedBambuGuestRequest))
            }
            SchemaKind::BambuRunReport => write_json(&schema_for!(aiw_runner::WsbBambuRunReport)),
            SchemaKind::BambuScenarioCompilation => {
                write_json(&schema_for!(BambuScenarioCompilation))
            }
            SchemaKind::MsiScenarioCompilation => write_json(&schema_for!(MsiScenarioCompilation)),
            SchemaKind::ApplicationFileAuthority => {
                write_json(&schema_for!(ApplicationFileAuthority))
            }
            SchemaKind::ApplicationFileImportReceipt => {
                write_json(&schema_for!(ApplicationFileImportReceipt))
            }
            SchemaKind::ApplicationFileImportVerification => {
                write_json(&schema_for!(ApplicationFileImportVerification))
            }
            SchemaKind::PortableDirectoryImportReceipt => {
                write_json(&schema_for!(PortableDirectoryImportReceipt))
            }
            SchemaKind::PortableDirectoryImportVerification => {
                write_json(&schema_for!(PortableDirectoryImportVerification))
            }
            SchemaKind::ApplicationInspection => write_json(&schema_for!(ApplicationInspection)),
            SchemaKind::PortableDirectoryAuthority => {
                write_json(&schema_for!(PortableDirectoryAuthority))
            }
            SchemaKind::PortableContentManifest => {
                write_json(&schema_for!(PortableContentManifest))
            }
            SchemaKind::Project | SchemaKind::ProjectV0Alpha2 => write_json(&schema_for!(Project)),
            SchemaKind::ProjectV0Alpha1 => write_json(&schema_for!(LegacyProjectV0Alpha1)),
            SchemaKind::RunPlan | SchemaKind::RunPlanV0Alpha3 | SchemaKind::RunPlanV0Alpha4 => {
                write_json(&schema_for!(RunPlan))
            }
            SchemaKind::RunPlanV0Alpha1 => write_json(&schema_for!(LegacyRunPlanV0Alpha1)),
            SchemaKind::RunPlanV0Alpha2 => write_json(&schema_for!(LegacyRunPlanV0Alpha2)),
            SchemaKind::ApprovalRecord => write_json(&schema_for!(ApprovalRecord)),
            SchemaKind::RunEvent => write_json(&schema_for!(RunEvent)),
            SchemaKind::RunResult => write_json(&schema_for!(RunResult)),
            SchemaKind::CancellationRequest => write_json(&schema_for!(CancellationRequest)),
            SchemaKind::RecoveryStatus => write_json(&schema_for!(RecoveryStatus)),
            SchemaKind::RunStatus => write_json(&schema_for!(RunStatusEnvelope)),
            SchemaKind::ErrorEnvelope => write_json(&schema_for!(AiwError)),
            SchemaKind::ModelPack => write_json(&schema_for!(ModelPack)),
            SchemaKind::EvidenceRecord => write_json(&schema_for!(EvidenceRecord)),
            SchemaKind::AssessmentBundleSpec => write_json(&schema_for!(AssessmentBundleSpec)),
            SchemaKind::AssessmentBundleManifest => {
                write_json(&schema_for!(AssessmentBundleManifest))
            }
            SchemaKind::AssessmentBundleVerification => {
                write_json(&schema_for!(BundleVerification))
            }
            SchemaKind::CanaryPlan => write_json(&schema_for!(CanaryPlan)),
            SchemaKind::CanaryObservationSet => write_json(&schema_for!(CanaryObservationSet)),
            SchemaKind::CanaryReport => write_json(&schema_for!(CanaryReport)),
            SchemaKind::AnalystReport => write_json(&schema_for!(AnalystReport)),
            SchemaKind::AnalystReportValidation => {
                write_json(&schema_for!(AnalystReportValidation))
            }
            SchemaKind::TokenEvidence => write_json(&schema_for!(TokenEvidence)),
            SchemaKind::WindowsSandboxReadiness => {
                write_json(&schema_for!(WindowsSandboxReadiness))
            }
            SchemaKind::WorkspaceBindingEvidence => {
                write_json(&schema_for!(WorkspaceBindingEvidence))
            }
            SchemaKind::WsbGoldenProbeStart => write_json(&schema_for!(WsbGoldenProbeStart)),
            SchemaKind::WsbGoldenProbeExecution => {
                write_json(&schema_for!(WsbGoldenProbeExecution))
            }
            SchemaKind::WsbSessionTransaction => write_json(&schema_for!(SessionTransaction)),
            SchemaKind::WsbSessionStatus => write_json(&schema_for!(WsbSessionStatus)),
            SchemaKind::WsbPreparationReceipt => write_json(&schema_for!(WsbPreparationReceipt)),
            SchemaKind::WsbPreparationResult => write_json(&schema_for!(WsbPreparationResult)),
            SchemaKind::WsbPlanningImportReceipt => {
                write_json(&schema_for!(WsbPlanningImportReceipt))
            }
            SchemaKind::WsbPlanningImportResult => {
                write_json(&schema_for!(WsbPlanningImportResult))
            }
            SchemaKind::WsbRevocationRecord => write_json(&schema_for!(WsbRevocationRecord)),
            SchemaKind::WindowsSandboxPlan => write_json(&schema_for!(WindowsSandboxPlan)),
            SchemaKind::WindowsSandboxCliLifecyclePlan => {
                write_json(&schema_for!(WindowsSandboxCliLifecyclePlan))
            }
            SchemaKind::WindowsSandboxCompletionExpectation => {
                write_json(&schema_for!(WindowsSandboxCompletionExpectation))
            }
            SchemaKind::WindowsSandboxCompletionReceipt => {
                write_json(&schema_for!(WindowsSandboxCompletionReceipt))
            }
            SchemaKind::WindowsSandboxCompletionVerification => {
                write_json(&schema_for!(WindowsSandboxCompletionVerification))
            }
            SchemaKind::MxcGoldenProbePlan => write_json(&schema_for!(MxcGoldenProbePlan)),
        },
        Command::Compare(args) => {
            let left: RunSummary = read_document(&args.left, MAX_CONFIG_BYTES)?;
            let right: RunSummary = read_document(&args.right, MAX_CONFIG_BYTES)?;
            write_json(&compare_runs(&left, &right))
        }
    }
}

fn document_export_error(run_id: &str, source: RunnerError) -> anyhow::Error {
    let destination = matches!(&source, RunnerError::DocumentExportDestination(_));
    anyhow!(AiwError {
        code: if destination { "AIW_WSB_EXPORT_DESTINATION_REJECTED" } else { "AIW_WSB_EXPORT_FAILED" }.into(),
        summary: if destination { "document export destination was refused" } else { "document export did not complete" }.into(),
        stage: "wsbDocumentExport".into(),
        run_id: Some(run_id.to_owned().into()),
        retryable: false,
        remediation: if destination {
            "Choose a new absolute file path in an existing ordinary folder outside the retained workspace. No existing file was overwritten."
        } else {
            "Preserve the run and any destination file. Inspect the retained report and exact run status before retrying; do not overwrite an existing export."
        }.into(),
        detail: source.to_string().chars().take(512).collect::<String>().into(),
    })
}

fn document_export_output_error(run_id: &str, error: anyhow::Error) -> anyhow::Error {
    anyhow!(AiwError {
        code: "AIW_WSB_EXPORT_OUTPUT_FAILED".into(),
        summary: "document exported, but console output failed".into(),
        stage: "wsbDocumentExport".into(),
        run_id: Some(run_id.to_owned().into()),
        retryable: false,
        remediation: "Preserve the exported file and verify it against the retained report. Do not repeat export because console output failed.".into(),
        detail: error.to_string().chars().take(512).collect::<String>().into(),
    })
}

fn write_document_export_summary(
    output: &mut impl Write,
    export: &aiw_runner::WsbMsiDocumentExport,
) -> Result<()> {
    writeln!(
        output,
        "Document exported and verified ({} bytes).",
        export.output_size_bytes
    )?;
    write!(output, "Saved file: ")?;
    approval_review::write_review_json(output, &export.destination)?;
    writeln!(
        output,
        "\nNo existing file was overwritten. Detailed hashes remain in the retained report.json."
    )?;
    output.flush()?;
    Ok(())
}

fn emit_validation(issues: Vec<ValidationIssue>) -> Result<()> {
    let valid = issues.is_empty();
    write_json(&ValidationResult { valid, issues })
}

fn migration_review_status(project: &Project) -> MigrationReviewStatus {
    if project_requires_migration_review(project) {
        MigrationReviewStatus::Pending
    } else {
        MigrationReviewStatus::NotRequired
    }
}

fn read_project(path: &Path) -> Result<LoadedProject> {
    let value: Value = read_document(path, MAX_CONFIG_BYTES)?;
    let source_schema_version = project_schema_version(&value)?.to_owned();
    let project = match source_schema_version.as_str() {
        PROJECT_SCHEMA_VERSION => serde_json::from_value(value)
            .with_context(|| format!("invalid v0alpha2 project document: {}", path.display()))?,
        LEGACY_PROJECT_SCHEMA_VERSION => {
            let legacy: LegacyProjectV0Alpha1 =
                serde_json::from_value(value).with_context(|| {
                    format!("invalid v0alpha1 project document: {}", path.display())
                })?;
            migrate_v0alpha1(&legacy)
        }
        version => bail!("unsupported project schema version: {version}"),
    };
    Ok(LoadedProject {
        source_schema_version,
        project,
    })
}

fn read_legacy_project(path: &Path) -> Result<LegacyProjectV0Alpha1> {
    let value: Value = read_document(path, MAX_CONFIG_BYTES)?;
    match project_schema_version(&value)? {
        LEGACY_PROJECT_SCHEMA_VERSION => serde_json::from_value(value)
            .with_context(|| format!("invalid v0alpha1 project document: {}", path.display())),
        PROJECT_SCHEMA_VERSION => bail!("project is already at {PROJECT_SCHEMA_VERSION}"),
        version => bail!("unsupported project schema version: {version}"),
    }
}

fn project_schema_version(value: &Value) -> Result<&str> {
    value
        .get("schemaVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("project document is missing string schemaVersion"))
}

fn read_evidence_log(path: &Path) -> Result<Vec<EvidenceRecord>> {
    let bytes = read_file_bounded(path, MAX_EVIDENCE_BYTES)?;
    let mut records = Vec::new();
    for (index, raw_line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.len() > MAX_EVIDENCE_LINE_BYTES {
            bail!(
                "{} line {} is {} bytes; maximum accepted line size is {} bytes",
                path.display(),
                index + 1,
                line.len(),
                MAX_EVIDENCE_LINE_BYTES
            );
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let value = parse_unique_value(line, DocumentFormat::Json).with_context(|| {
            format!(
                "invalid evidence JSON in {} line {}",
                path.display(),
                index + 1
            )
        })?;
        let record = serde_json::from_value(value).with_context(|| {
            format!(
                "invalid evidence record in {} line {}",
                path.display(),
                index + 1
            )
        })?;
        records.push(record);
    }
    Ok(records)
}

fn read_document<T>(path: &Path, max_bytes: u64) -> Result<T>
where
    T: serde::de::DeserializeOwned,
{
    let format = document_format(path)?;
    let bytes = read_file_bounded(path, max_bytes)?;
    let value = parse_unique_value(&bytes, format)
        .with_context(|| format!("invalid {} document: {}", format.name(), path.display()))?;
    serde_json::from_value(value)
        .with_context(|| format!("invalid {} document: {}", format.name(), path.display()))
}

#[derive(Clone, Copy, Debug)]
enum DocumentFormat {
    Json,
    Yaml,
}

impl DocumentFormat {
    fn name(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Yaml => "YAML",
        }
    }
}

fn document_format(path: &Path) -> Result<DocumentFormat> {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json" | "jsn") => Ok(DocumentFormat::Json),
        Some("yaml" | "yml") => Ok(DocumentFormat::Yaml),
        _ => bail!(
            "unsupported document extension for {}; use .json, .jsn, .yaml, or .yml",
            path.display()
        ),
    }
}

fn parse_unique_value(bytes: &[u8], format: DocumentFormat) -> Result<Value> {
    match format {
        DocumentFormat::Json => {
            let mut deserializer = serde_json::Deserializer::from_slice(bytes);
            let value = UniqueValue::deserialize(&mut deserializer)?.0;
            deserializer.end()?;
            Ok(value)
        }
        DocumentFormat::Yaml => {
            let value: UniqueValue = serde_yaml::from_slice(bytes)?;
            Ok(value.0)
        }
    }
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueValueVisitor)
    }
}

struct UniqueValueVisitor;

impl<'de> Visitor<'de> for UniqueValueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON-compatible value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(UniqueValue)
            .ok_or_else(|| E::custom("non-finite numbers are not supported"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_string(value.to_owned())
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        UniqueValue::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<UniqueValue>()? {
            values.push(value.0);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate object key: {key}"
                )));
            }
            let value = object.next_value::<UniqueValue>()?;
            values.insert(key, value.0);
        }
        Ok(UniqueValue(Value::Object(values)))
    }
}

fn write_document_new<T>(path: &Path, value: &T) -> Result<()>
where
    T: Serialize,
{
    let format = document_format(path)?;
    let mut bytes = match format {
        DocumentFormat::Yaml => serde_yaml::to_string(value)
            .context("could not serialize migration output as YAML")?
            .into_bytes(),
        DocumentFormat::Json => serde_json::to_vec_pretty(value)
            .context("could not serialize migration output as JSON")?,
    };
    bytes.push(b'\n');
    publish_bytes_new(path, &bytes)
}

fn publish_bytes_new(path: &Path, bytes: &[u8]) -> Result<()> {
    publish_bytes_new_with(path, bytes, |_| Ok(()))
}

fn publish_bytes_new_with(
    path: &Path,
    bytes: &[u8],
    before_publish: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    if path.exists() {
        bail!("migration output already exists: {}", path.display());
    }

    let (staging_path, mut output) = create_staging_file(path)?;
    let staging = StagingFile::new(staging_path);
    output
        .write_all(bytes)
        .and_then(|_| output.sync_all())
        .with_context(|| format!("could not stage migration output {}", path.display()))?;
    drop(output);

    before_publish(path)?;
    publish_staged_new(staging.path(), path)
        .with_context(|| format!("could not publish migration output {}", path.display()))?;
    Ok(())
}

fn create_staging_file(path: &Path) -> Result<(PathBuf, File)> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            anyhow!(
                "migration output must have a valid file name: {}",
                path.display()
            )
        })?;

    for _ in 0..MAX_STAGING_ATTEMPTS {
        let sequence = NEXT_STAGING_FILE.fetch_add(1, Ordering::Relaxed);
        let staging_path = parent.join(format!(
            ".{file_name}.aiw-stage-{}-{sequence}",
            std::process::id()
        ));
        match File::options()
            .write(true)
            .create_new(true)
            .open(&staging_path)
        {
            Ok(file) => return Ok((staging_path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "could not create migration staging file in {}",
                        parent.display()
                    )
                });
            }
        }
    }
    bail!(
        "could not allocate a unique migration staging file in {}",
        parent.display()
    )
}

fn publish_staged_new(staging_path: &Path, output_path: &Path) -> io::Result<()> {
    fs::hard_link(staging_path, output_path)
}

struct StagingFile {
    path: PathBuf,
}

impl StagingFile {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    read_file_bounded_with(path, max_bytes, || Ok(()))
}

fn read_file_bounded_with(
    path: &Path,
    max_bytes: u64,
    after_open: impl FnOnce() -> Result<()>,
) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("could not inspect {}", path.display()))?;
    if !metadata.is_file() {
        bail!("path is not a regular file: {}", path.display());
    }
    after_open()?;
    read_bounded(file, max_bytes, path)
}

fn read_bounded(reader: impl Read, max_bytes: u64, path: &Path) -> Result<Vec<u8>> {
    let read_limit = max_bytes
        .checked_add(1)
        .ok_or_else(|| anyhow!("maximum input size is too large"))?;
    let initial_capacity = usize::try_from(max_bytes.min(1024 * 1024)).unwrap_or(1024 * 1024);
    let mut bytes = Vec::with_capacity(initial_capacity);
    reader
        .take(read_limit)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read {}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        bail!(
            "{} exceeds the maximum accepted size of {} bytes",
            path.display(),
            max_bytes
        );
    }
    Ok(bytes)
}

fn write_json(value: &impl Serialize) -> Result<()> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer_pretty(&mut lock, value)?;
    lock.write_all(b"\n")?;
    Ok(())
}

fn clap_error_envelope() -> ErrorEnvelope {
    ErrorEnvelope {
        code: "AIW_CLI_ARGUMENT_INVALID".to_owned(),
        summary: "command-line arguments are invalid".to_owned(),
        stage: "cliParse".to_owned(),
        run_id: None,
        retryable: false,
        remediation: "Use --help and provide the required supported arguments.".to_owned(),
        detail: "Argument values are omitted from diagnostics.".to_owned(),
    }
}

fn generic_error_envelope() -> ErrorEnvelope {
    ErrorEnvelope {
        code: "AIW_CLI_FAILED".to_owned(),
        summary: "command could not be completed".to_owned(),
        stage: "cli".to_owned(),
        run_id: None,
        retryable: false,
        remediation: "Correct the supplied input or persisted state and retry.".to_owned(),
        detail: "The command failed before completion; sensitive input is not included.".to_owned(),
    }
}

fn observe_wsb_status(layout: &RunLayout) -> Result<WsbSessionStatus> {
    observe_wsb_session_status(layout).map_err(|error| {
        anyhow!(WsbSessionStatusInvalid {
            run_id: layout.run_id().to_owned(),
            detail: error.to_string().chars().take(512).collect(),
        })
    })
}

fn preparation_error_envelope(error: &RunPreparationFailed) -> ErrorEnvelope {
    typed_preparation_error_envelope(&error.source, Some(error.run_id.clone()))
}

fn preparation_error_from_anyhow(error: &anyhow::Error) -> Option<ErrorEnvelope> {
    if let Some(error) = error.downcast_ref::<RunPreparationFailed>() {
        Some(preparation_error_envelope(error))
    } else {
        error
            .downcast_ref::<WsbPreparationError>()
            .map(|source| typed_preparation_error_envelope(source, None))
    }
}

fn typed_preparation_error_envelope(
    source: &WsbPreparationError,
    run_id: Option<String>,
) -> ErrorEnvelope {
    // Match the preparation contract's bounded ASCII run-ID domain before
    // disclosing a wrapper's caller-supplied identifier on preflight failure.
    let run_id = run_id.filter(|value| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    });
    let (code, summary, stage, remediation) = match source {
        WsbPreparationError::Project(_) => (
            "AIW_WSB_PREPARATION_PROJECT_INVALID",
            "project is not valid for Windows Sandbox preparation",
            "wsbPreparationPreflight",
            "Correct the project validation findings and retry before creating a workspace.",
        ),
        WsbPreparationError::Readiness(_) | WsbPreparationError::ReadinessBlocked(_) => (
            "AIW_WSB_PREPARATION_READINESS_BLOCKED",
            "Windows Sandbox readiness blocks preparation",
            "wsbPreparationPreflight",
            "Resolve the reported readiness or active-session blocker and rerun the non-mutating host assessment.",
        ),
        WsbPreparationError::Workspace(_) => (
            "AIW_WSB_PREPARATION_WORKSPACE_REJECTED",
            "protected Windows Sandbox workspace could not be created",
            "wsbWorkspace",
            "Use a canonical existing local fixed-volume parent and a fresh run ID; never adopt or repair an existing leaf.",
        ),
        WsbPreparationError::GuestAgent(_) => (
            "AIW_WSB_PREPARATION_GUEST_AGENT_REJECTED",
            "fixed-function guest agent could not be staged",
            "guestAgentStaging",
            "Supply the canonical ordinary file and its independently obtained lowercase SHA-256; use a fresh run ID if a workspace was created.",
        ),
        WsbPreparationError::Contract(_) => (
            "AIW_WSB_PREPARATION_CONTRACT_INVALID",
            "Windows Sandbox preparation contract is invalid",
            "wsbPreparationPlan",
            "Correct the bounded run metadata or contract drift before retrying.",
        ),
        WsbPreparationError::Persistence(_) => (
            "AIW_WSB_PREPARATION_PUBLISH_FAILED",
            "Windows Sandbox preparation artifacts could not be published",
            "wsbPreparationPublish",
            "Preserve the incomplete workspace for inspection; do not treat it as complete without a valid final receipt.",
        ),
        WsbPreparationError::WorkspacePreserved { .. } => (
            "AIW_WSB_PREPARATION_INCOMPLETE",
            "Windows Sandbox preparation stopped and preserved its fresh workspace",
            "wsbPreparation",
            "Preserve the incomplete workspace for inspection. Never adopt, repair, or blindly delete it; use a fresh run ID only after correcting the cause.",
        ),
    };
    // Native errors may contain local paths, user identities and opaque input.
    // Public classification depends only on the typed variant, never its text.
    let detail = match source {
        WsbPreparationError::Project(_) => "Project validation rejected preparation.",
        WsbPreparationError::Readiness(_) | WsbPreparationError::ReadinessBlocked(_) => {
            "Static or runtime readiness did not satisfy preparation requirements."
        }
        WsbPreparationError::Workspace(_) => "Protected workspace requirements were not satisfied.",
        WsbPreparationError::GuestAgent(_) => {
            "Guest-agent identity or staging requirements were not satisfied."
        }
        WsbPreparationError::Contract(_) => "The bounded preparation contract was not satisfied.",
        WsbPreparationError::Persistence(_) => "Preparation publication did not complete.",
        WsbPreparationError::WorkspacePreserved { .. } => {
            "Preparation is incomplete and its workspace was preserved; cleanup and execution success are not inferred."
        }
    };
    let (detail, remediation) = source.readiness_guidance().unwrap_or((detail, remediation));
    ErrorEnvelope {
        code: code.to_owned(),
        summary: summary.to_owned(),
        stage: stage.to_owned(),
        run_id,
        retryable: false,
        remediation: remediation.to_owned(),
        detail: detail.to_owned(),
    }
}

fn preparation_import_error_envelope(error: &RunPreparationImportFailed) -> ErrorEnvelope {
    ErrorEnvelope {
        code: "AIW_WSB_PREPARATION_IMPORT_REJECTED".to_owned(),
        summary: "verified Windows Sandbox preparation could not be imported".to_owned(),
        stage: "wsbPreparationImport".to_owned(),
        run_id: Some(error.run_id.clone()),
        retryable: false,
        remediation: "Preserve the preparation and authoritative run artifacts; inspect the exact reported drift or conflict before retrying.".to_owned(),
        detail: error.source.to_string().chars().take(512).collect(),
    }
}

fn emit_anyhow_error(error: &anyhow::Error) {
    use aiw_admin_workflow::application_package::ReplayValidationError;

    if let Some(error) = error.downcast_ref::<ReplayValidationError>() {
        let (code, remediation) = match error {
            ReplayValidationError::MissingManifest => (
                "AIW_REPLAY_MANIFEST_MISSING",
                "Select the complete exported package directory or export the package again.",
            ),
            ReplayValidationError::UnsupportedSchema => (
                "AIW_REPLAY_SCHEMA_UNSUPPORTED",
                "Use an AIW version that supports the package schema or export a compatible package.",
            ),
            ReplayValidationError::InvalidPlan => (
                "AIW_REPLAY_PLAN_INVALID",
                "Review the source project and settings, then export a fresh replay package.",
            ),
            ReplayValidationError::InventoryMismatch { .. } => (
                "AIW_REPLAY_INVENTORY_MISMATCH",
                "Use the complete original export with its exact files and directories, or export the package again.",
            ),
            ReplayValidationError::ContentMismatch => (
                "AIW_REPLAY_CONTENT_MISMATCH",
                "Restore the original exported file bytes or export a fresh replay package from the reviewed inputs.",
            ),
            ReplayValidationError::InvalidExpectedManifestSha256 => (
                "AIW_REPLAY_EXPECTED_MANIFEST_SHA256_INVALID",
                "Supply the 64-character lowercase packageManifestSha256 from the package review or comparison.",
            ),
            ReplayValidationError::ManifestSha256Mismatch => (
                "AIW_REPLAY_MANIFEST_SHA256_MISMATCH",
                "Select the package that was reviewed, or review the current package before using its manifest SHA-256.",
            ),
        };
        emit_error(&ErrorEnvelope {
            code: code.to_owned(),
            summary: "assessment replay package could not be validated".to_owned(),
            stage: "replayValidation".to_owned(),
            run_id: None,
            retryable: false,
            remediation: remediation.to_owned(),
            detail: error.to_string(),
        });
        return;
    }
    #[cfg(windows)]
    if let Some(error) =
        error.downcast_ref::<aiw_admin_workflow::application_package::ReplayManifestParseError>()
    {
        emit_error(&ErrorEnvelope {
            code: "AIW_REPLAY_MANIFEST_PARSE_FAILED".to_owned(),
            summary: "assessment replay manifest could not be parsed".to_owned(),
            stage: "replayManifest".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Inspect package.json at the reported location and regenerate the replay package from its reviewed inputs.".to_owned(),
            detail: error.to_string(),
        });
        return;
    }
    #[cfg(windows)]
    if let Some(error) = error.downcast_ref::<PortableImportFailed>() {
        emit_error(&ErrorEnvelope {
            code: if error.verification {
                "AIW_PORTABLE_IMPORT_VERIFICATION_REJECTED"
            } else {
                "AIW_PORTABLE_IMPORT_REJECTED"
            }
            .to_owned(),
            summary: if error.verification {
                "protected portable import could not be verified"
            } else {
                "protected portable import could not be completed"
            }
            .to_owned(),
            stage: if error.verification {
                "portableImportVerification"
            } else {
                "portableImport"
            }
            .to_owned(),
            run_id: None,
            retryable: matches!(
                error.source,
                PortableImportError::Source(
                    SourceInspectionError::Busy | SourceInspectionError::Drift
                )
            ),
            remediation: "Preserve incomplete or conflicting portable intake state for inspection. Retry with a new intake ID only after correcting the reported source, destination, or receipt condition."
                .to_owned(),
            detail: error.source.to_string().chars().take(512).collect(),
        });
        return;
    }
    #[cfg(windows)]
    if let Some(error) = error.downcast_ref::<SourceImportFailed>() {
        emit_error(&ErrorEnvelope {
            code: if error.verification {
                "AIW_APPLICATION_IMPORT_VERIFICATION_REJECTED"
            } else {
                "AIW_APPLICATION_IMPORT_REJECTED"
            }
            .to_owned(),
            summary: if error.verification {
                "protected application import could not be verified"
            } else {
                "protected application import could not be completed"
            }
            .to_owned(),
            stage: if error.verification {
                "applicationImportVerification"
            } else {
                "applicationImport"
            }
            .to_owned(),
            run_id: None,
            retryable: matches!(
                error.source,
                SourceImportError::Source(
                    SourceInspectionError::Busy | SourceInspectionError::Drift
                )
            ),
            remediation: "Preserve incomplete or conflicting intake state for inspection. Retry with a new intake ID only after correcting the reported source, destination, or receipt condition."
                .to_owned(),
            detail: error.source.to_string().chars().take(512).collect(),
        });
        return;
    }
    #[cfg(windows)]
    if let Some(error) = error.downcast_ref::<ApplicationAuthorityFailed>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_APPLICATION_AUTHORITY_REJECTED".to_owned(),
            summary: "application file authority could not be established".to_owned(),
            stage: "applicationInspection".to_owned(),
            run_id: None,
            retryable: matches!(
                error.source,
                SourceInspectionError::Drift | SourceInspectionError::Busy
            ),
            remediation: "Close processes that can modify the source, remove hard links or named streams, and retry from an absolute local fixed-volume path.".to_owned(),
            detail: error.source.to_string().chars().take(512).collect(),
        });
        return;
    }
    if let Some(error) = error.downcast_ref::<admin_workflow::AdminOutputFailed>() {
        emit_error(&error.structured_error());
    } else if let Some(error) = error.downcast_ref::<AiwError>() {
        emit_error(error);
    } else if let Some(error) = error.downcast_ref::<RunOperationUnavailable>() {
        emit_error(&ErrorEnvelope {
            code: error.code.to_owned(),
            summary: error.summary.to_owned(),
            stage: error.stage.to_owned(),
            run_id: Some(error.run_id.clone()),
            retryable: false,
            remediation: error.remediation.to_owned(),
            detail: error.detail.to_owned(),
        });
    } else if let Some(error) = error.downcast_ref::<WsbSessionStatusInvalid>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_WSB_SESSION_STATUS_INVALID".to_owned(),
            summary: "persisted Windows Sandbox session status could not be validated".to_owned(),
            stage: "wsbSessionStatus".to_owned(),
            run_id: Some(error.run_id.clone()),
            retryable: false,
            remediation: "Do not start or recover the provider. Inspect or restore the run-bound session transaction from trusted evidence.".to_owned(),
            detail: error.detail.clone(),
        });
    } else if let Some(error) = error.downcast_ref::<RunRecoveryFailed>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_WSB_RECOVERY_FAILED".to_owned(),
            summary: "Windows Sandbox recovery could not be safely completed".to_owned(),
            stage: "wsbRecovery".to_owned(),
            run_id: Some(error.run_id.clone()),
            retryable: start_error_is_retryable(&error.source),
            remediation: "Preserve the run directory and provider state, resolve the reported authority or drift condition, and retry the same run recovery command.".to_owned(),
            detail: error.source.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<RunReportFailed>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_WSB_REPORT_REJECTED".to_owned(),
            summary: "retained MSI evidence could not be verified".to_owned(),
            stage: "wsbReport".to_owned(), run_id: Some(error.run_id.clone()), retryable: false,
            remediation: "Preserve the workspace; inspect run status and the original project and guest-agent hash. Reporting does not repair state.".to_owned(),
            detail: error.source.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<RunStartFailed>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_WSB_START_REJECTED".to_owned(),
            summary: "approved Windows Sandbox run was not completed".to_owned(),
            stage: "wsbRunner".to_owned(),
            run_id: Some(error.run_id.clone()),
            retryable: start_error_is_retryable(&error.source),
            remediation: "Preserve the run directory and provider state; inspect readiness, approval binding, drift, and recovery status before retrying.".to_owned(),
            detail: error.source.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<aiw_runner::SandboxBundleError>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_SANDBOX_BUNDLE_REJECTED".to_owned(),
            summary: "Sandbox bundle operation could not be completed".to_owned(),
            stage: "sandboxBundle".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Preserve the bundle and any incomplete destination. Resolve the reported identity, inventory, or copy failure; never adopt an incomplete intake.".to_owned(),
            detail: error.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<LaunchProfileFailed>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_WSB_LAUNCH_PROFILE_REJECTED".to_owned(),
            summary: "Sandbox replay profile or preparation did not pass preflight".to_owned(),
            stage: "wsbLaunchProfile".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Preserve the profile and evidence. Resolve the reported mismatch; changed application or environment requires fresh validation and a reviewed profile hash.".to_owned(),
            detail: error.0.chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<RecipeInspectionFailed>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_WSB_RECIPE_INSPECTION_REJECTED".to_owned(),
            summary: "MSI preparation could not be inspected".to_owned(),
            stage: "wsbRecipeInspection".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Inspect before planning import. Preserve the workspace and resolve the reported identity, readiness, or preparation mismatch; use retained reports for completed runs.".to_owned(),
            detail: error.0.to_string().chars().take(512).collect(),
        });
    } else if let Some(envelope) = preparation_error_from_anyhow(error) {
        emit_error(&envelope);
    } else if let Some(error) = error.downcast_ref::<RunPreparationImportFailed>() {
        emit_error(&preparation_import_error_envelope(error));
    } else if let Some(error) = error.downcast_ref::<ApplicationInspectionFailed>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_APPLICATION_INSPECTION_REJECTED".to_owned(),
            summary: "application source could not be safely inspected".to_owned(),
            stage: "applicationInspection".to_owned(),
            run_id: None,
            retryable: matches!(error.source, ApplicationInspectionError::SourceDrift),
            remediation: "Preserve the source, resolve the reported type, path, link, bounds, or drift condition, and retry without executing it.".to_owned(),
            detail: error.source.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<aiw_provider_wsb::BambuExportCompileError>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_BAMBU_EXPORT_SCENARIO_REJECTED".to_owned(),
            summary: "project scenario is outside the approved Bambu export profile".to_owned(),
            stage: "scenarioCompilation".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Use the reviewed Bambu export example and fixed installer/fixture bindings; execution requires separate preparation and approval.".to_owned(),
            detail: error.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<BambuScenarioCompileError>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_BAMBU_SCENARIO_REJECTED".to_owned(),
            summary: "project scenario is outside the experimental Bambu profile".to_owned(),
            stage: "scenarioCompilation".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Use the reviewed Bambu example and fixed profile; compilation does not enable execution.".to_owned(),
            detail: error.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<ScenarioCompileError>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_MSI_SCENARIO_REJECTED".to_owned(),
            summary: "project scenario is outside the supported MSI profile".to_owned(),
            stage: "scenarioCompilation".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Review the typed MSI profile and correct unsupported project fields or steps before compiling again.".to_owned(),
            detail: error.to_string().chars().take(512).collect(),
        });
    } else if let Some(error) = error.downcast_ref::<RunnerError>() {
        emit_error(&ErrorEnvelope {
            code: "AIW_WSB_RUNNER_FAILED".to_owned(),
            summary: "Windows Sandbox run was not completed".to_owned(),
            stage: "wsbRunner".to_owned(),
            run_id: None,
            retryable: false,
            remediation: "Inspect readiness, the approved plan, provider state, and run journal before retrying.".to_owned(),
            detail: error.to_string().chars().take(512).collect(),
        });
    } else {
        emit_error(&generic_error_envelope());
    }
}

fn emit_error(envelope: &impl Serialize) {
    let stderr = io::stderr();
    let mut lock = stderr.lock();
    let _ = serde_json::to_writer(&mut lock, envelope);
    let _ = lock.write_all(b"\n");
}

#[cfg(test)]
mod tests {
    #[test]
    fn paired_source_identity_is_closed_and_accepts_no_execution_arguments() {
        use clap::Parser;
        assert!(super::Cli::try_parse_from(["aiw", "provider", "paired-control-identity"]).is_ok());
        for extra in ["--root", "--execute", "--provider", "--script"] {
            assert!(
                super::Cli::try_parse_from([
                    "aiw",
                    "provider",
                    "paired-control-identity",
                    extra,
                    "untrusted"
                ])
                .is_err()
            );
        }
    }
    #[test]
    fn document_export_keeps_json_default_and_accepts_summary() {
        let arguments = [
            "aiw",
            "run",
            "export-wsb-msi-document",
            "--root",
            ".",
            "--run-id",
            "run-one",
            "--project",
            "project.yaml",
            "--guest-agent-sha256",
            "abc",
            "--destination",
            "export.txt",
        ];
        for (extra, expected) in [
            (vec![], AdminOutputFormat::Json),
            (vec!["--format", "summary"], AdminOutputFormat::Summary),
        ] {
            let cli = Cli::try_parse_from(arguments.into_iter().chain(extra)).unwrap();
            let Command::Run(RunArgs {
                command: RunCommand::ExportWsbMsiDocument { format, .. },
            }) = cli.command
            else {
                panic!("wrong command")
            };
            assert_eq!(format, expected);
        }
    }

    #[test]
    fn document_export_errors_distinguish_destination_from_evidence() {
        for (source, code) in [
            (
                RunnerError::DocumentExportDestination("exists".into()),
                "AIW_WSB_EXPORT_DESTINATION_REJECTED",
            ),
            (
                RunnerError::Receipt("tampered".into()),
                "AIW_WSB_EXPORT_FAILED",
            ),
        ] {
            let error = document_export_error("run-one", source);
            let envelope = error.downcast_ref::<AiwError>().unwrap();
            assert_eq!(envelope.code.as_ref(), code);
            assert_eq!(envelope.stage.as_ref(), "wsbDocumentExport");
            assert!(!envelope.retryable);
        }
        let error = document_export_output_error("run-one", anyhow!("broken pipe"));
        let envelope = error.downcast_ref::<AiwError>().unwrap();
        assert_eq!(envelope.code.as_ref(), "AIW_WSB_EXPORT_OUTPUT_FAILED");
        assert!(envelope.remediation.contains("Do not repeat export"));
    }

    #[test]
    fn document_export_summary_escapes_paths_and_leaves_hashes_in_advanced_record() {
        let export = aiw_runner::WsbMsiDocumentExport {
            schema_version: "test".into(),
            run_id: "run-one".into(),
            receipt_sha256: "a".repeat(64),
            scenario_sha256: "b".repeat(64),
            source_artifact: "output/document-output.txt".into(),
            destination: "C:\\export\u{1b}[2J.txt".into(),
            input_sha256: "c".repeat(64),
            input_size_bytes: 164,
            output_sha256: "d".repeat(64),
            output_size_bytes: 192,
        };
        let mut output = Vec::new();
        write_document_export_summary(&mut output, &export).unwrap();
        let summary = String::from_utf8(output).unwrap();
        assert!(summary.contains("verified (192 bytes)"));
        assert!(!summary.contains('\u{1b}'));
        assert!(!summary.contains(&export.output_sha256));
        assert!(summary.contains("report.json"));
        assert_eq!(
            serde_json::to_value(&export).unwrap()["outputSha256"],
            export.output_sha256
        );
    }

    #[test]
    fn paired_preparation_command_has_no_approval_start_or_executable_inputs() {
        let base = [
            "aiw",
            "admin",
            "prepare-paired",
            "--evidence",
            "fresh-parent",
            "--identity",
            "operator",
        ];
        assert!(Cli::try_parse_from(base).is_ok());
        for version in ["10.0.26100.1", "10.0.26300.9711"] {
            let mut args = base.to_vec();
            args.extend(["--guest-windows", version]);
            assert!(Cli::try_parse_from(args).is_ok());
        }
        for version in ["10.0.1", "10.0.65536.0", "10.0.1.0;Start", "10.0.1.0\n"] {
            let mut args = base.to_vec();
            args.extend(["--guest-windows", version]);
            assert!(Cli::try_parse_from(args).is_err());
        }
        for forbidden in [
            "--start",
            "--approve",
            "--guest-agent",
            "--project",
            "--installer",
            "--policy",
            "--recover",
        ] {
            let mut args = base.to_vec();
            args.push(forbidden);
            args.push("override");
            assert!(Cli::try_parse_from(args).is_err(), "accepted {forbidden}");
        }
        assert!(
            Cli::try_parse_from([
                "aiw",
                "admin",
                "prepare-paired",
                "--evidence",
                "fresh-parent"
            ])
            .is_err()
        );
    }

    #[test]
    fn admin_document_export_requires_exact_run_and_has_no_asset_overrides() {
        let base = [
            "aiw",
            "admin",
            "export-document",
            "--workspace",
            "workspace",
            "--destination",
            "output.txt",
        ];
        assert!(Cli::try_parse_from(base).is_err());
        let mut arguments = base.to_vec();
        arguments.extend(["--run-id", "retained-run"]);
        let parsed = Cli::try_parse_from(&arguments).unwrap();
        assert!(matches!(
            parsed.command,
            Command::Admin(AdminArgs {
                command: AdminCommand::ExportDocument {
                    format: AdminOutputFormat::Summary,
                    ..
                }
            })
        ));
        arguments.extend(["--project", "substitute.yaml"]);
        assert!(Cli::try_parse_from(arguments).is_err());
    }

    #[test]
    fn admin_document_launch_requires_explicit_input_and_routes_to_fixed_command() {
        use super::{AdminCommand, Cli, Command};

        let arguments = [
            "aiw",
            "admin",
            "launch-document",
            "--installer",
            "installer.msi",
            "--evidence",
            "evidence",
            "--identity",
            "operator",
        ];
        assert!(Cli::try_parse_from(arguments).is_err());
        let parsed = Cli::try_parse_from([
            "aiw",
            "admin",
            "launch-document",
            "--installer",
            "installer.msi",
            "--document-input",
            "document.txt",
            "--evidence",
            "evidence",
            "--identity",
            "operator",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Command::Admin(super::AdminArgs {
                command: AdminCommand::LaunchDocument { .. },
            })
        ));
    }

    #[test]
    fn package_import_requires_an_independent_manifest_hash() {
        assert!(
            super::Cli::try_parse_from([
                "aiw",
                "package",
                "import",
                "--bundle",
                "bundle",
                "--intake-parent",
                "intakes",
                "--intake-id",
                "replay"
            ])
            .is_err()
        );
        assert!(matches!(
            super::Cli::try_parse_from([
                "aiw",
                "package",
                "verify",
                "--bundle",
                "bundle",
                "--manifest-sha256",
                &"a".repeat(64)
            ])
            .unwrap()
            .command,
            super::Command::Package(_)
        ));
    }
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::*;

    #[test]
    fn start_retryability_preserves_provider_coordination_semantics() {
        assert!(start_error_is_retryable(&RunnerError::LeaseUnavailable));
        assert!(start_error_is_retryable(&RunnerError::RecoveryRequired(
            "exact recovery required".to_owned()
        )));
        assert!(!start_error_is_retryable(&RunnerError::ApprovalBinding));
    }

    fn example_path(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("examples")
            .join(name)
    }

    fn temp_output(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        std::env::temp_dir().join(format!(
            "aiw-cli-test-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn current_example_validates() {
        let loaded = read_project(&example_path("minimal.aiw.yaml")).unwrap();
        assert_eq!(loaded.source_schema_version, PROJECT_SCHEMA_VERSION);
        assert!(validate_project_for_planning(&loaded.project).is_empty());
        assert!(!project_requires_migration_review(&loaded.project));
    }

    #[test]
    fn mixed_and_legacy_report_schema_names_are_distinct() {
        for (kind, expected) in [
            (SchemaKind::WsbReportSetInput, "wsb-report-set-input"),
            (SchemaKind::WsbReportSet, "wsb-report-set"),
            (
                SchemaKind::ApplicationAssessmentInput,
                "application-assessment-input",
            ),
            (
                SchemaKind::ApplicationAssessmentReport,
                "application-assessment-report",
            ),
            (SchemaKind::WsbMsiReportSetInput, "wsb-msi-report-set-input"),
            (SchemaKind::WsbMsiReportSet, "wsb-msi-report-set"),
            (SchemaKind::WsbSettingsComparison, "wsb-settings-comparison"),
        ] {
            assert_eq!(kind.to_possible_value().unwrap().get_name(), expected);
        }
    }

    #[test]
    fn bambu_export_example_uses_a_separate_fixed_command() {
        let loaded = read_project(&example_path("bambu-studio-export.json")).unwrap();
        let export = aiw_provider_wsb::compile_bambu_studio_export_scenario(
            &loaded.project,
            "local-file-export",
        )
        .unwrap();
        assert_eq!(export.launch_arguments[0], "--export-3mf");
        assert!(export.launch_arguments[1].ends_with("aiw-tetrahedron.3mf"));
        assert!(
            aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario(
                &loaded.project,
                "local-file-export"
            )
            .is_err()
        );
        assert_eq!(export.canonical_sha256().unwrap().len(), 64);
    }

    #[test]
    fn bambu_compilation_is_explicitly_non_executable_and_separate_from_msi() {
        let loaded = read_project(&example_path("bambu-studio-info.json")).unwrap();
        let scenario =
            compile_bambu_studio_info_scenario(&loaded.project, "local-file-info").unwrap();
        assert!(
            aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario(
                &loaded.project,
                "local-file-info"
            )
            .is_err()
        );
        let compilation = BambuScenarioCompilation {
            schema_version: "aiw.dev/bambu-scenario-compilation/v0alpha1",
            execution_supported: false,
            project_revision_sha256: project_revision_hash(&loaded.project).unwrap(),
            scenario_sha256: scenario.canonical_sha256().unwrap(),
            scenario,
        };
        let wire = serde_json::to_value(compilation).unwrap();
        assert_eq!(wire["executionSupported"], false);
        assert_eq!(
            wire["scenario"]["installArguments"],
            serde_json::json!(["/S"])
        );
        assert_eq!(wire["scenario"]["launchArguments"][0], "--info");
        assert!(wire.get("outcome").is_none());
        let npp = read_project(&example_path("notepad-plus-plus-msi.aiw.yaml")).unwrap();
        assert!(compile_bambu_studio_info_scenario(&npp.project, "install-launch-close").is_err());
    }

    #[test]
    fn notepad_msi_example_compiles_without_reading_installer() {
        let loaded = read_project(&example_path("notepad-plus-plus-msi.aiw.yaml")).unwrap();
        let compiled = aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario(
            &loaded.project,
            "install-launch-close",
        )
        .unwrap();
        compiled.validate().unwrap();
        assert_eq!(compiled.canonical_sha256().unwrap().len(), 64);
        assert!(
            aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario(&loaded.project, "missing")
                .is_err()
        );

        let mut changed_requirements = loaded.project.clone();
        changed_requirements
            .isolation_intent
            .require_descendant_coverage = !changed_requirements
            .isolation_intent
            .require_descendant_coverage;
        assert_ne!(
            project_revision_hash(&loaded.project).unwrap(),
            project_revision_hash(&changed_requirements).unwrap()
        );
        assert_eq!(
            compiled.canonical_sha256().unwrap(),
            aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario(
                &changed_requirements,
                "install-launch-close"
            )
            .unwrap()
            .canonical_sha256()
            .unwrap()
        );
    }

    #[test]
    fn report_set_input_validation_rejects_empty_and_oversized_manifests() {
        use aiw_runner::WsbMsiReportSetEntry;

        let empty = WsbMsiReportSetInput {
            schema_version: "aiw.dev/wsb-msi-report-set-input/v0alpha1".to_owned(),
            entries: vec![],
        };
        assert!(empty.validate().is_err());
        let entry = WsbMsiReportSetEntry {
            id: "one".to_owned(),
            workspace_root: PathBuf::from(r"C:\AIW\retained\one"),
            run_id: "run-one".to_owned(),
            project_path: PathBuf::from(r"C:\AIW\projects\one.json"),
            guest_agent_sha256: "a".repeat(64),
        };
        let oversized = WsbMsiReportSetInput {
            schema_version: "aiw.dev/wsb-msi-report-set-input/v0alpha1".to_owned(),
            entries: vec![entry; 33],
        };
        assert!(oversized.validate().is_err());
    }

    #[test]
    fn legacy_example_is_migrated_to_pending_review() {
        let loaded = read_project(&example_path("minimal-v0alpha1.aiw.yaml")).unwrap();
        assert_eq!(loaded.source_schema_version, LEGACY_PROJECT_SCHEMA_VERSION);
        assert_eq!(loaded.project.schema_version, PROJECT_SCHEMA_VERSION);
        assert!(project_requires_migration_review(&loaded.project));
        assert!(
            validate_project_for_planning(&loaded.project)
                .iter()
                .any(|issue| issue.code == "migrationReviewPending")
        );
    }

    #[test]
    fn migration_output_is_create_new_only() {
        let output = temp_output("project.yaml");
        let loaded = read_project(&example_path("minimal.aiw.yaml")).unwrap();
        write_document_new(&output, &loaded.project).unwrap();
        assert!(write_document_new(&output, &loaded.project).is_err());
        fs::remove_file(output).unwrap();
    }

    #[test]
    fn failed_no_replace_publish_cleans_staging_file() {
        let output = temp_output("publish-race.yaml");
        let file_name = output.file_name().unwrap().to_string_lossy();
        let stage_prefix = format!(".{file_name}.aiw-stage-");
        let result = publish_bytes_new_with(&output, b"test\n", |path| {
            fs::write(path, b"competitor")?;
            Ok(())
        });
        assert!(result.is_err());
        let parent = output.parent().unwrap();
        let staging_files = fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&stage_prefix)
            })
            .count();
        assert_eq!(staging_files, 0);
        assert_eq!(fs::read(&output).unwrap(), b"competitor");
        fs::remove_file(output).unwrap();
    }

    #[test]
    fn unique_json_loader_rejects_duplicate_keys() {
        let error = parse_unique_value(
            br#"{"schemaVersion":"aiw.dev/v0alpha1","schemaVersion":"aiw.dev/v0alpha2"}"#,
            DocumentFormat::Json,
        )
        .unwrap_err();
        assert!(error.to_string().contains("duplicate object key"));
    }

    #[test]
    fn bounded_reader_checks_actual_bytes_read() {
        let input = io::Cursor::new(vec![0_u8; 9]);
        let error = read_bounded(input, 8, Path::new("growing.json")).unwrap_err();
        assert!(error.to_string().contains("maximum accepted size"));
    }

    #[test]
    fn bounded_file_reader_rejects_growth_after_open() {
        let path = temp_output("growing.json");
        fs::write(&path, vec![0_u8; 8]).unwrap();
        let error = read_file_bounded_with(&path, 8, || {
            let mut writer = File::options().append(true).open(&path)?;
            writer.write_all(&[0])?;
            writer.sync_all()?;
            Ok(())
        })
        .unwrap_err();
        assert!(error.to_string().contains("maximum accepted size"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn evidence_log_rejects_oversized_individual_line() {
        let path = temp_output("evidence.jsonl");
        fs::write(&path, vec![b'a'; MAX_EVIDENCE_LINE_BYTES + 1]).unwrap();
        let error = read_evidence_log(&path).unwrap_err();
        assert!(error.to_string().contains("maximum accepted line size"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn clap_argument_failure_maps_to_one_safe_envelope() {
        let error = Cli::try_parse_from(["aiw", "run", "status", "--root", "."]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        let envelope = clap_error_envelope();
        assert_eq!(envelope.code, "AIW_CLI_ARGUMENT_INVALID");
        assert!(!envelope.detail.contains("--root"));
    }

    #[test]
    fn orchestrator_recovery_status_is_serializable() {
        let status = RecoveryStatus::PendingApproval {
            plan_hash: "a".repeat(64),
            last_sequence: 1,
        };
        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["status"], "pendingApproval");
    }

    #[test]
    fn preparation_failures_have_stage_specific_stable_envelopes() {
        let cases = [
            (
                WsbPreparationError::Project("detail".to_owned()),
                "AIW_WSB_PREPARATION_PROJECT_INVALID",
                "wsbPreparationPreflight",
            ),
            (
                WsbPreparationError::Readiness("detail".to_owned()),
                "AIW_WSB_PREPARATION_READINESS_BLOCKED",
                "wsbPreparationPreflight",
            ),
            (
                WsbPreparationError::GuestAgent("detail".to_owned()),
                "AIW_WSB_PREPARATION_GUEST_AGENT_REJECTED",
                "guestAgentStaging",
            ),
            (
                WsbPreparationError::Persistence("detail".to_owned()),
                "AIW_WSB_PREPARATION_PUBLISH_FAILED",
                "wsbPreparationPublish",
            ),
            (
                WsbPreparationError::WorkspacePreserved {
                    workspace_path: "C:\\held".to_owned(),
                    detail: "detail".to_owned(),
                },
                "AIW_WSB_PREPARATION_INCOMPLETE",
                "wsbPreparation",
            ),
        ];
        for (source, code, stage) in cases {
            let envelope = preparation_error_envelope(&RunPreparationFailed {
                run_id: "run-one".to_owned(),
                source,
            });
            assert_eq!(envelope.code, code);
            assert_eq!(envelope.stage, stage);
            assert_eq!(envelope.run_id.as_deref(), Some("run-one"));
            assert!(envelope.detail.len() <= 512);
        }
    }

    #[test]
    fn preparation_readiness_guidance_reaches_cli_and_desktop_without_native_diagnostics() {
        use aiw_windows_platform::WindowsSandboxReadinessIssue::*;

        let cases = [
            (Some(ActiveSessions), "active session", "if you own it"),
            (
                Some(PackageMissingForCurrentUser),
                "no matching",
                "Open Windows Sandbox once",
            ),
            (
                Some(PackageQueryUnavailable),
                "could not be checked",
                "under the account",
            ),
            (
                Some(ProviderCheckFailedInSessionZero),
                "Windows session 0",
                "Retry preparation there",
            ),
            (None, "Static or runtime readiness", "under the account"),
        ];
        let private = r"C:\Private\AIW_WSB_CLI_PACKAGE_MISSING S-1-5-21-123456789";
        for (issue, expected_detail, expected_remediation) in cases {
            let source = || {
                issue
                    .map(WsbPreparationError::ReadinessBlocked)
                    .unwrap_or_else(|| WsbPreparationError::Readiness(private.into()))
            };
            let cli_error = anyhow::Error::new(source()).context(private);
            let cli = preparation_error_from_anyhow(&cli_error).unwrap();
            assert_eq!(cli.code, "AIW_WSB_PREPARATION_READINESS_BLOCKED");
            assert_eq!(cli.stage, "wsbPreparationPreflight");
            assert!(!cli.retryable);
            assert!(cli.detail.contains(expected_detail));
            assert!(cli.remediation.contains(expected_remediation));
            assert!(cli.remediation.contains("aiw host assess"));

            let desktop_error =
                aiw_admin_workflow::public_error(anyhow::Error::new(source()).context(private));
            let desktop = desktop_error
                .downcast_ref::<aiw_orchestrator::AiwError>()
                .unwrap();
            assert_eq!(desktop.code.as_ref(), "AIW_ADMIN_WORKFLOW_FAILED");
            assert_eq!(desktop.stage.as_ref(), "adminWorkflow");
            assert!(!desktop.retryable);
            assert_eq!(desktop.detail.as_ref(), cli.detail);
            assert_eq!(desktop.remediation.as_ref(), cli.remediation);
            assert!(!cli.detail.contains(private));
            assert!(!cli.remediation.contains(private));
        }
    }

    #[test]
    fn direct_and_wrapped_preparation_routing_preserves_typed_codes_without_private_text() {
        fn source(index: usize) -> WsbPreparationError {
            let private = "C:\\Private\\secret-input\nS-1-5-21-123456789-504\n秘密".to_owned();
            match index {
                0 => WsbPreparationError::Project(private),
                1 => WsbPreparationError::Readiness(private),
                2 => WsbPreparationError::Workspace(private),
                3 => WsbPreparationError::GuestAgent(private),
                4 => WsbPreparationError::Contract(private),
                5 => WsbPreparationError::Persistence(private),
                6 => WsbPreparationError::WorkspacePreserved {
                    workspace_path: private.clone(),
                    detail: private,
                },
                _ => unreachable!(),
            }
        }
        let expected = [
            (
                "AIW_WSB_PREPARATION_PROJECT_INVALID",
                "wsbPreparationPreflight",
            ),
            (
                "AIW_WSB_PREPARATION_READINESS_BLOCKED",
                "wsbPreparationPreflight",
            ),
            ("AIW_WSB_PREPARATION_WORKSPACE_REJECTED", "wsbWorkspace"),
            (
                "AIW_WSB_PREPARATION_GUEST_AGENT_REJECTED",
                "guestAgentStaging",
            ),
            ("AIW_WSB_PREPARATION_CONTRACT_INVALID", "wsbPreparationPlan"),
            (
                "AIW_WSB_PREPARATION_PUBLISH_FAILED",
                "wsbPreparationPublish",
            ),
            ("AIW_WSB_PREPARATION_INCOMPLETE", "wsbPreparation"),
        ];
        for (index, (code, stage)) in expected.into_iter().enumerate() {
            // Exercise the helper actually used by emit_anyhow_error, including
            // the admin service's direct typed error through anyhow context.
            let direct = anyhow::Error::new(source(index)).context("private context: secret-input");
            let wrapped = anyhow::Error::new(RunPreparationFailed {
                run_id: "run-one".into(),
                source: source(index),
            });
            let direct = preparation_error_from_anyhow(&direct).unwrap();
            let wrapped = preparation_error_from_anyhow(&wrapped).unwrap();
            assert_eq!(direct.code, code);
            assert_eq!(direct.stage, stage);
            assert_eq!(direct.run_id, None);
            assert_eq!(wrapped.run_id.as_deref(), Some("run-one"));
            assert!(!direct.retryable && !wrapped.retryable);
            let mut direct_value = serde_json::to_value(&direct).unwrap();
            let mut wrapped_value = serde_json::to_value(&wrapped).unwrap();
            direct_value.as_object_mut().unwrap().remove("runId");
            wrapped_value.as_object_mut().unwrap().remove("runId");
            assert_eq!(direct_value, wrapped_value);
            for envelope in [&direct, &wrapped] {
                let public = serde_json::to_string(envelope).unwrap();
                for private in [
                    "Private",
                    "secret-input",
                    "S-1-5-21-",
                    "秘密",
                    "private context",
                ] {
                    assert!(!public.contains(private), "private text in {code}");
                }
            }
        }
    }

    #[test]
    fn preparation_routing_omits_invalid_wrapper_ids_and_keeps_unrelated_errors_generic() {
        let oversized = "x".repeat(129);
        for run_id in [
            "",
            "C:\\Private\\secret",
            "run\nsecret",
            "秘密",
            oversized.as_str(),
        ] {
            let error = anyhow::Error::new(RunPreparationFailed {
                run_id: run_id.into(),
                source: WsbPreparationError::Contract("private detail".into()),
            });
            let envelope = preparation_error_from_anyhow(&error).unwrap();
            assert_eq!(envelope.run_id, None);
            assert_eq!(envelope.code, "AIW_WSB_PREPARATION_CONTRACT_INVALID");
        }
        let unrelated = anyhow!("secret unrelated failure");
        assert!(preparation_error_from_anyhow(&unrelated).is_none());
        let fallback =
            preparation_error_from_anyhow(&unrelated).unwrap_or_else(generic_error_envelope);
        assert_eq!(fallback.code, "AIW_CLI_FAILED");
        assert!(!serde_json::to_string(&fallback).unwrap().contains("secret"));
    }
}
