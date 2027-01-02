//! Non-executing Windows Sandbox preparation contracts.
//!
//! Preparation binds a fresh protected workspace, a fixed guest agent, the
//! currently trusted provider observation, and a hardened Sandbox plan into a
//! current run plan. It cannot approve a run or acquire, start, connect, stop,
//! or recover a Windows Sandbox provider lease.

use std::path::Path;
pub(crate) mod application_assessment;
#[cfg(test)]
mod application_assessment_tests;
#[cfg(windows)]
pub use application_assessment::{
    ApplicationAssessmentPreparationInput, ApplicationAssessmentPreparationSource,
    prepare_windows_sandbox_application_assessment,
};
pub use application_assessment::{
    AssessmentIntakeReceipt, WsbApplicationAssessment, WsbAssessmentInput,
    build_wsb_application_assessment_preparation,
};
pub(crate) mod exe_capture_intake;
pub use exe_capture_intake::WsbExeCaptureStagedPayload;
#[cfg(windows)]
pub use exe_capture_intake::hold_exe_install_capture_source;
pub(crate) mod exe_install_capture;
pub use exe_install_capture::WsbExeInstallCapture;
#[cfg(windows)]
pub use exe_install_capture::{
    WsbExeInstallCapturePreparationInput, prepare_windows_sandbox_exe_install_capture,
};
pub(crate) mod portable_operator;
pub use portable_operator::WsbPortableOperatorSession;
#[cfg(windows)]
pub use portable_operator::{
    WsbPortableOperatorPreparationInput, prepare_windows_sandbox_portable_operator_session,
};
pub(crate) mod paired;
pub(crate) mod sevenzip;
#[cfg(windows)]
pub use paired::prepare_windows_sandbox_paired_controls;
pub use paired::{WsbPairedControls, build_wsb_paired_controls_preparation};
#[cfg(windows)]
pub use sevenzip::prepare_windows_sandbox_sevenzip_assessment;
pub use sevenzip::{
    WsbSevenZipAssessment, WsbSevenZipInstaller, build_wsb_sevenzip_preparation,
    build_wsb_static_sevenzip_preparation,
};

use aiw_evidence::canonical_json_bytes;
pub use aiw_orchestrator::WsbPlanningImportReceipt;
#[cfg(windows)]
use aiw_orchestrator::{PendingRunDisposition, RecoveryStatus, RunLayout, WsbPlanningImportStatus};
use aiw_orchestrator::{PlannedAction, RunLifecycleKind, RunPlan, project_revision_hash};
use aiw_probe::{
    BinaryIdentity, CatalogTrustIdentity, ReadinessState, WindowsFileIdentity,
    WindowsPackageIdentity, WindowsSandboxCliProtocol, WindowsSandboxReadiness,
    WorkspaceBindingEvidence,
};
use aiw_provider_wsb::{
    GoldenProbe, MappedFolder, MappingPurpose, WINDOWS_SANDBOX_PLAN_SCHEMA_VERSION,
    WindowsSandboxPlan, validate_plan,
};
use aiw_schema::{Project, validate_project_for_planning};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const WSB_PREPARATION_RECEIPT_SCHEMA_VERSION: &str = "aiw.dev/wsb-preparation-receipt/v0alpha1";
pub const WSB_MSI_PREPARATION_RECEIPT_SCHEMA_VERSION: &str =
    "aiw.dev/wsb-preparation-receipt/v0alpha2";
pub const WSB_BAMBU_PREPARATION_RECEIPT_SCHEMA_VERSION: &str =
    "aiw.dev/wsb-preparation-receipt/v0alpha3";
pub const WSB_MSI_DOCUMENT_PREPARATION_RECEIPT_SCHEMA_VERSION: &str =
    "aiw.dev/wsb-preparation-receipt/v0alpha4";
pub const WSB_MSI_OBSERVATION_PREPARATION_RECEIPT_SCHEMA_VERSION: &str =
    "aiw.dev/wsb-preparation-receipt/v0alpha5";
pub const WSB_MSI_PROFILE_PREPARATION_RECEIPT_SCHEMA_VERSION: &str =
    "aiw.dev/wsb-preparation-receipt/v0alpha6";
pub const WSB_PLANNING_IMPORT_RESULT_SCHEMA_VERSION: &str =
    "aiw.dev/wsb-planning-import-result/v0alpha1";

const READINESS_SCHEMA: &str = "aiw.dev/windows-sandbox-readiness/v0alpha2";
pub const MACHINE_X86_MSI_CAPTURE_PREPARATION: &str =
    "aiw.dev/wsb-preparation-receipt/msi-machine-x86-capture/v1";
const INSTALL_DISCOVERY_PREPARATION: &str = "aiw.dev/wsb-preparation-receipt/v0alpha7";
const HISTORICAL_CLI_VERSION: &str = "0.8.107.0";
const GUEST_AGENT_FILE: &str = "aiw-guest-agent.exe";
const MSI_FILE: &str = "application.msi";
const BAMBU_FILE: &str = "application.exe";
const GUEST_MSI_RESULT: &str = r"C:\AIW\Output\scenario-result.json";
const TRUST_DELTA_MSI: &str = "installs and exercises the approved imported MSI in Windows Sandbox";
pub(crate) fn msi_trust_delta(msi: &WsbMsiApplication) -> String {
    let mut execution = msi_execution_trust_delta(msi);
    if let Some(profile) = &msi.launch_profile {
        execution.push_str(&format!("; replay requires validated launch profile SHA-256 {} with comparison SHA-256 {}; retained source evidence must reverify before start; fresh run approval is required", profile.profile_sha256, profile.profile.comparison_sha256));
    }
    if msi.required_observations.is_some() {
        format!(
            "{execution}; requires fixed file ACL controls using the launched application's token: create and read a local-data control and deny reading an owner-and-SYSTEM-only guest control; both controls are discarded with the worker"
        )
    } else {
        execution
    }
}
fn msi_execution_trust_delta(msi: &WsbMsiApplication) -> String {
    if let Some(contract) = &msi.scenario.current_user_x86_capture {
        return format!(
            "installs the exact approved MSI declared Intel by held package Template Summary {} as one fresh ordinary user in an offline disposable Windows Sandbox for up to {} seconds; measures the actual native x64 System32 client, exact unmanaged same-user registration and absence of managed/machine registration, natural client exit, empty owned job and verified account/profile cleanup; captures only the reviewed initially absent LocalAppData Programs subtree {} into a bounded ZIP, independently measures x86/x64 executable candidates for explicit portable reassessment; no elevation or machine fallback, separate application launch, host install, automatic export, reboot, or compatibility/isolation claim; service/custom-action behavior outside the owned job and outside-root dependencies are unmeasured",
            contract.package_template,
            msi.scenario.install_timeout_seconds,
            contract.root_relative_path
        );
    }
    if let Some(contract) = &msi.scenario.machine_x86_capture {
        return format!(
            "installs the exact approved MSI declared Intel by held package Template Summary {} elevated in one fresh offline disposable Windows Sandbox; measures the actual native x64 System32 MSI client, exact machine registration, natural root exit and empty owned client job; captures only the reviewed initially absent Program Files (x86) subtree {} into a bounded ZIP, independently measures x86/x64 executable candidates for explicit portable reassessment; no separate application launch, host install, automatic export, reboot, or compatibility/isolation claim; service/custom-action behavior outside the owned client job and outside-root dependencies are unmeasured",
            contract.package_template, contract.root_relative_path
        );
    }
    if let Some(contract) = &msi.scenario.current_user_installed_operator {
        if let Some(intel) = &contract.intel_capture {
            return format!(
                "repeats exact reviewed Intel MSI (Template Summary {}) in one fresh ordinary logon for up to {} seconds in offline Windows Sandbox; measures actual native x64 System32 client, same-user unmanaged ProductCode {} registration (no managed or machine registration), fresh reviewed subtree {}, and exact selected {:?} executable {} (SHA-256 {}) from settled capture {}; uses the exact held installed application in the same ordinary logon for up to {} seconds after an owned visible window, requiring actual I386-on-AMD64 root and window if selected x86, natural exits, empty owned jobs and verified account/profile cleanup; no elevation, fallback, host install, capture ZIP or automatic export; outside-owned-job installer behavior, task success, dependencies, compatibility and isolation are unmeasured",
                intel.package_template,
                msi.scenario.install_timeout_seconds,
                contract.source_product_code,
                contract.root_relative_path,
                contract.operator.selected.architecture,
                contract.operator.selected.relative_path,
                contract.operator.selected.sha256,
                contract.operator.source_run_id,
                contract.operator.operator_session_seconds
            );
        }
        return format!(
            "repeats the exact approved current-user MSI in one fresh ordinary logon inside an offline disposable Windows Sandbox for up to {} seconds; verifies ProductCode {} same-user unmanaged registration (no managed or machine registration), fresh LocalAppData Programs subtree {}, and selected x64 executable {} (SHA-256 {}) from settled capture {}; uses the exact selected installed application in the same ordinary logon for up to {} seconds after an owned visible window, requires natural installer/application exits, empty owned jobs and one verified account/profile cleanup; no elevation, fallback, host install, capture ZIP or automatic export; installer service/custom-action behavior outside the owned client job, task success, dependencies, compatibility and isolation are unmeasured",
            msi.scenario.install_timeout_seconds,
            contract.source_product_code,
            contract.root_relative_path,
            contract.operator.selected.relative_path,
            contract.operator.selected.sha256,
            contract.operator.source_run_id,
            contract.operator.operator_session_seconds,
        );
    }
    if msi.scenario.is_current_user_capture()
        && let Some(root) = msi.scenario.capture_root_relative_path.as_deref()
    {
        return format!(
            "installs the exact approved MSI as one fresh ordinary user inside an offline disposable Windows Sandbox for up to {} seconds; verifies actual same-user unmanaged registration, absent machine registration, and fresh LocalAppData Programs subtree {}; captures only that subtree into a bounded ZIP, measures eligible x64 candidates without separate AIW application launch, and requires verified same-user account/profile cleanup; no elevation or machine fallback, host installation, automatic export, reboot, or compatibility/isolation claim; outside-root dependencies and installer child behavior unmeasured",
            msi.scenario.install_timeout_seconds, root
        );
    }
    if msi.scenario.is_reviewed_capture()
        && let Some((selection, root)) = msi
            .scenario
            .reviewed_entry_point
            .as_ref()
            .zip(msi.scenario.capture_root_relative_path.as_deref())
    {
        return format!(
            "installs the exact approved MSI elevated in one fresh offline disposable Windows Sandbox; rechecks fresh machine registration and exact reviewed executable from run {} ({}; SHA-256 {}); captures only the reviewed Program Files subtree {} into a bounded ZIP; no launch, host installation or automatic export; files outside the subtree, dependencies and compatibility are unmeasured",
            selection.source_run_id,
            selection.candidate.relative_path,
            selection.candidate.sha256,
            root
        );
    }

    if let Some(selection) = &msi.scenario.reviewed_entry_point {
        if msi.scenario.is_reviewed_document_edit()
            && let (Some(document), Some(seconds)) = (
                &msi.scenario.document_exercise,
                msi.scenario.interactive_session_seconds,
            )
        {
            return format!(
                "installs the approved MSI elevated in one offline disposable Windows Sandbox, rechecks the executable selected from run {} and opens {} (SHA-256 {}) as the fresh standard user with only {} as its argument. The guest creates the initial UTF-8 document (SHA-256 {}). Replace its contents with the line '{}' followed by one Windows newline, save in UTF-8 without BOM, and close within {seconds} seconds of window readiness. Completion verifies the empty job and saved SHA-256 {}. The Sandbox discards the document.",
                selection.source_run_id,
                selection.candidate.relative_path,
                selection.candidate.sha256,
                document.document_path,
                document.initial_sha256,
                aiw_provider_wsb::DOCUMENT_EXPECTED_TEXT.trim_end(),
                document.expected_sha256
            );
        }
        if let (Some(artifact), Some(seconds)) = (
            &msi.scenario.operator_artifact,
            msi.scenario.interactive_session_seconds,
        ) {
            let input = artifact.input.as_ref().map(|input| format!("copies one reviewed input {} ({} bytes, SHA-256 {}) into guest-local scratch; ", input.leaf, input.size_bytes, input.sha256)).unwrap_or_default();
            return format!(
                "installs the approved MSI elevated in one offline disposable Windows Sandbox, rechecks the exact measured executable {} (SHA-256 {}) from run {}, and opens it as the fresh ordinary user without arguments; {input}allows {seconds} seconds from visible window readiness, verifies natural exit and job cleanup, then verifies absent-before-launch guest output {} under {} against the approved {} bytes (SHA-256 {}); retains only the matching output in the run evidence; no reference file transfer, host execution, clipboard, network, or additional host mappings",
                selection.candidate.relative_path,
                selection.candidate.sha256,
                selection.source_run_id,
                artifact.output.leaf,
                aiw_provider_wsb::OPERATOR_ARTIFACT_GUEST_ROOT,
                artifact.output.size_bytes,
                artifact.output.sha256
            );
        }
        let close = if let Some(seconds) = msi.scenario.interactive_session_seconds {
            format!(
                "allows a scratch-only operator session for up to {seconds} seconds after its own window is observed; requires natural exit and verifies job cleanup; scratch data is discarded"
            )
        } else if msi.scenario.closes_reviewed_window_sequence() {
            format!(
                "observes its own window, requests graceful closure of the application's visible windows for up to {} seconds, and verifies job cleanup",
                msi.scenario.graceful_close_timeout_seconds,
            )
        } else {
            "observes its own window, requests graceful closure, and verifies job cleanup".into()
        };
        return format!(
            "installs the approved MSI elevated in one offline disposable Windows Sandbox, then rechecks the executable selected from run {} and opens exact path {} (SHA-256 {}) as the fresh standard user with no arguments; {close}; no host execution, network, or clipboard access",
            selection.source_run_id, selection.candidate.relative_path, selection.candidate.sha256,
        );
    }
    if msi.scenario.is_current_user_msi() {
        return format!(
            "installs the approved MSI as a fresh ordinary user inside one offline disposable Windows Sandbox for up to {} seconds, verifies same-user unmanaged registration and requires machine registration to remain absent; does not measure file placement, select or launch an executable, or grant host trust",
            msi.scenario.install_timeout_seconds,
        );
    }
    if msi.scenario.is_generic_install_only() {
        return format!(
            "installs the approved MSI elevated inside one offline disposable Windows Sandbox for up to {} seconds, observes fresh machine registration, and reports executable component candidates for a separate operator choice; installation grants no host execution or trust and selects no executable",
            msi.scenario.install_timeout_seconds,
        );
    }
    if msi.scenario.requires_local_settings() {
        return format!(
            "installs and exercises the approved imported MSI in Windows Sandbox; creates the fresh directory {} as the standard user with inherited permissions and redirects Notepad++ settings there; settings are discarded with the worker; no additional host mappings, network access, capabilities, or ACL grants",
            aiw_provider_wsb::NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_DIRECTORY,
        );
    }
    match (
        msi.scenario.interactive_session_seconds,
        &msi.scenario.interactive_document,
    ) {
        (Some(seconds), Some(document)) => format!(
            "opens Notepad++ in Windows Sandbox for up to {seconds} seconds after window readiness with an approved {} byte UTF-8 document (SHA-256 {}); retains the staged input and receipt-bound output in the run workspace; export requires a separate explicit command; no personal folder mapping, clipboard, or network access",
            document.input_size_bytes, document.input_sha256,
        ),
        (Some(seconds), None) => format!(
            "opens scratch-only Notepad++ in Windows Sandbox for up to {seconds} seconds after window readiness; all user data is discarded; no host file, clipboard, or network access"
        ),
        (None, _) => TRUST_DELTA_MSI.to_owned(),
    }
}
fn msi_lifecycle(msi: Option<&WsbMsiApplication>) -> RunLifecycleKind {
    if msi.is_some_and(|value| value.scenario.interactive_session_seconds.is_some()) {
        RunLifecycleKind::Launch
    } else {
        RunLifecycleKind::Assessment
    }
}
const TRUST_DELTA_BAMBU: &str = "installs the approved Bambu Studio EXE with an elevated token inside Windows Sandbox, then runs Bambu Studio, the fixed STL fixture, and local 3MF export as AiwStandardUser; no host export is automatic";
const GUEST_TOOLS: &str = r"C:\AIW\Tools";
const GUEST_OUTPUT: &str = r"C:\AIW\Output";
const GUEST_AGENT: &str = r"C:\AIW\Tools\aiw-guest-agent.exe";
const GUEST_REQUEST: &str = r"C:\AIW\Tools\request.json";
const GUEST_TOKEN: &str = r"C:\AIW\Output\token.json";
const WSB_PLAN_FILE: &str = "wsb-plan.json";
const RUN_PLAN_FILE: &str = "plan.json";
const RECEIPT_FILE: &str = "preparation.json";
#[cfg(windows)]
const MAX_FIXED_PREPARATION_ARTIFACT_BYTES: u64 = 1024 * 1024;
// The portable intake receipt alone can be 16 MiB. Reserve additional space
// for the bounded compiled assessment and the outer preparation binding.
#[cfg(windows)]
const MAX_GENERIC_PREPARATION_RECEIPT_BYTES: u64 = 20 * 1024 * 1024;
const TRUST_DELTA_START: &str =
    "starts a separately approved hardened Windows Sandbox golden probe";
const TRUST_DELTA_MAPPINGS: &str =
    "maps fixed guest tools read-only and treats writable output as untrusted";

#[derive(Debug, Clone, Copy, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum WsbPreparationStatus {
    PendingApproval,
}

#[derive(Debug, Clone, Copy, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum WsbPlanningImportDisposition {
    Imported,
    AlreadyImported,
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsbPlanningImportResult {
    pub schema_version: String,
    pub run_id: String,
    pub disposition: WsbPlanningImportDisposition,
    pub receipt: WsbPlanningImportReceipt,
}

impl WsbPlanningImportResult {
    pub fn validate(&self) -> Result<(), WsbPreparationError> {
        if self.schema_version != WSB_PLANNING_IMPORT_RESULT_SCHEMA_VERSION
            || self.run_id != self.receipt.run_id
        {
            return Err(WsbPreparationError::Contract(
                "planning import result is invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsbPreparationReceipt {
    pub schema_version: String,
    pub run_id: String,
    pub created_at: String,
    pub status: WsbPreparationStatus,
    pub project_id: String,
    pub project_revision_sha256: String,
    pub workspace: WorkspaceBindingEvidence,
    pub workspace_identity_sha256: String,
    pub readiness_schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_os_version: Option<aiw_probe::WindowsVersionObservation>,
    pub provider: BinaryIdentity,
    pub provider_package: WindowsPackageIdentity,
    pub provider_catalog: CatalogTrustIdentity,
    pub provider_file_identity: WindowsFileIdentity,
    pub provider_protocol: WindowsSandboxCliProtocol,
    /// For new static paired receipts this is required protocol, not an observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_protocol_observation: Option<ProviderProtocolObservation>,
    pub guest_agent: BinaryIdentity,
    pub wsb_plan_relative_path: String,
    pub wsb_plan_sha256: String,
    pub run_plan_relative_path: String,
    pub run_plan_sha256: String,
    pub approval_required: bool,
    pub provider_acquired: bool,
    pub provider_mutated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msi: Option<WsbMsiApplication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bambu: Option<WsbBambuApplication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_controls: Option<WsbPairedControls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seven_zip: Option<WsbSevenZipAssessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_assessment: Option<WsbApplicationAssessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portable_operator_session: Option<WsbPortableOperatorSession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_install_capture: Option<WsbExeInstallCapture>,
}

#[derive(Debug, Clone, Copy, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProviderProtocolObservation {
    RequiredAtStartNotObserved,
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsbMsiApplication {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_profile: Option<crate::WsbLaunchProfileExport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_observations: Option<aiw_provider_wsb::MsiRequiredObservations>,
    pub import_receipt: aiw_probe::ApplicationFileImportReceipt,
    pub import_receipt_sha256: String,
    pub scenario: aiw_provider_wsb::CompiledMsiScenario,
    pub scenario_sha256: String,
    pub staged_payload: BinaryIdentity,
    pub staged_identity: WindowsFileIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_document: Option<WsbMsiDocument>,
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schemars(rename = "WsbMsiDocument")]
pub struct WsbStagedAuxiliaryInput {
    pub staged_payload: BinaryIdentity,
    pub staged_identity: WindowsFileIdentity,
}

/// Historical Rust/API alias; the serialized fields and schema name remain unchanged.
pub type WsbMsiDocument = WsbStagedAuxiliaryInput;

impl WsbMsiApplication {
    pub(crate) fn validate(
        &self,
        workspace: &WorkspaceBindingEvidence,
    ) -> Result<(), WsbPreparationError> {
        if (self.scenario.is_capture() || self.scenario.is_current_user_installed_operator())
            && (self.launch_profile.is_some()
                || self.required_observations.is_some()
                || self.staged_document.is_some())
        {
            return Err(WsbPreparationError::Contract("reviewed MSI subtree operation cannot request auxiliary input, legacy launch profile or observation overrides".into()));
        }
        if self.scenario.is_reviewed_launch()
            && (self.launch_profile.is_some()
                || self.required_observations.is_some()
                || (self.staged_document.is_some()
                    && !self.scenario.is_reviewed_operator_artifact()))
        {
            return Err(WsbPreparationError::Contract(
                "reviewed MSI launch cannot request a legacy profile, document, or observation override".into(),
            ));
        }
        if let Some(profile) = &self.launch_profile {
            crate::launch_profile::verify_profile_hash(profile, &profile.profile_sha256)
                .map_err(WsbPreparationError::Contract)?;
            if !self.scenario.requires_local_settings()
                || self.required_observations.is_none()
                || profile.profile.application_sha256 != self.staged_payload.sha256
                || profile.profile.scenario_sha256 != self.scenario_sha256
            {
                return Err(WsbPreparationError::Contract(
                    "launch profile differs from the fixed required-ACL MSI scenario".into(),
                ));
            }
        }
        if let Some(required) = self.required_observations {
            required
                .validate_for(&self.scenario)
                .map_err(WsbPreparationError::Contract)?;
        }
        self.scenario
            .validate()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        validate_msi_installer_extent(&self.scenario, self.staged_payload.size_bytes)?;
        let receipt_bytes = serde_json::to_vec(&self.import_receipt)
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        if !matches!(
            self.import_receipt.schema_version.as_str(),
            aiw_probe::APPLICATION_FILE_IMPORT_RECEIPT_SCHEMA
                | aiw_probe::APPLICATION_DOWNLOAD_IMPORT_RECEIPT_SCHEMA
        ) || self.import_receipt.source_kind != aiw_probe::ApplicationInspectionKind::Msi
            || hex::encode(Sha256::digest(receipt_bytes)) != self.import_receipt_sha256
            || canonical_hash(&self.scenario)? != self.scenario_sha256
            || self.scenario.application_sha256 != self.import_receipt.sha256
            || self.staged_payload.sha256 != self.import_receipt.sha256
            || self.staged_payload.size_bytes != self.import_receipt.size_bytes
            || self.staged_payload.version.is_some()
            || self.staged_payload.signature_status != ReadinessState::Unknown
            || normalized_windows_path(&self.staged_payload.canonical_path)
                != format!(
                    "{}\\{}",
                    normalized_windows_path(&workspace.tools.final_path),
                    MSI_FILE
                )
            || normalized_windows_path(&self.staged_identity.final_path)
                != normalized_windows_path(&self.staged_payload.canonical_path)
            || self.staged_identity.volume_serial_number != workspace.tools.volume_serial_number
        {
            return Err(WsbPreparationError::Contract(
                "MSI preparation bindings are inconsistent".to_owned(),
            ));
        }
        match (
            self.scenario.staged_auxiliary_input(),
            self.staged_document.as_ref(),
        ) {
            (None, None) => {}
            (Some(contract), Some(document)) => {
                if document.staged_payload.sha256 != contract.sha256
                    || document.staged_payload.size_bytes != contract.size_bytes
                    || document.staged_payload.size_bytes > contract.maximum_bytes
                    || document.staged_payload.version.is_some()
                    || document.staged_payload.signature_status != ReadinessState::Unknown
                    || normalized_windows_path(&document.staged_payload.canonical_path)
                        != format!(
                            "{}\\{}",
                            normalized_windows_path(&workspace.tools.final_path),
                            contract.leaf
                        )
                    || normalized_windows_path(&document.staged_identity.final_path)
                        != normalized_windows_path(&document.staged_payload.canonical_path)
                    || document.staged_identity.volume_serial_number
                        != workspace.tools.volume_serial_number
                {
                    return Err(WsbPreparationError::Contract(
                        "interactive document preparation bindings are inconsistent".to_owned(),
                    ));
                }
            }
            (Some(_), None) => {
                return Err(WsbPreparationError::Contract(
                    "interactive document profile requires a staged input".to_owned(),
                ));
            }
            (None, Some(_)) => {
                return Err(WsbPreparationError::Contract(
                    "non-transfer MSI profile cannot stage an interactive document".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsbBambuApplication {
    pub import_receipt: aiw_probe::ApplicationFileImportReceipt,
    pub import_receipt_sha256: String,
    pub scenario: aiw_provider_wsb::CompiledBambuExportScenario,
    pub scenario_sha256: String,
    pub staged_payload: BinaryIdentity,
    pub staged_identity: WindowsFileIdentity,
}

impl WsbBambuApplication {
    pub(crate) fn validate(
        &self,
        workspace: &WorkspaceBindingEvidence,
    ) -> Result<(), WsbPreparationError> {
        self.scenario
            .validate()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        let receipt_bytes = serde_json::to_vec(&self.import_receipt)
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        if !matches!(
            self.import_receipt.schema_version.as_str(),
            aiw_probe::APPLICATION_FILE_IMPORT_RECEIPT_SCHEMA
                | aiw_probe::APPLICATION_DOWNLOAD_IMPORT_RECEIPT_SCHEMA
        ) || self.import_receipt.source_kind != aiw_probe::ApplicationInspectionKind::Exe
            || hex::encode(Sha256::digest(receipt_bytes)) != self.import_receipt_sha256
            || canonical_hash(&self.scenario)? != self.scenario_sha256
            || self.scenario.application_sha256 != self.import_receipt.sha256
            || self.staged_payload.sha256 != self.import_receipt.sha256
            || self.staged_payload.size_bytes != self.import_receipt.size_bytes
            || self.staged_payload.size_bytes == 0
            || self.staged_payload.size_bytes > 512 * 1024 * 1024
            || self.staged_payload.version.is_some()
            || self.staged_payload.signature_status != ReadinessState::Unknown
            || normalized_windows_path(&self.staged_payload.canonical_path)
                != format!(
                    "{}\\{}",
                    normalized_windows_path(&workspace.tools.final_path),
                    BAMBU_FILE
                )
            || normalized_windows_path(&self.staged_identity.final_path)
                != normalized_windows_path(&self.staged_payload.canonical_path)
            || self.staged_identity.volume_serial_number != workspace.tools.volume_serial_number
        {
            return Err(WsbPreparationError::Contract(
                "Bambu preparation bindings are inconsistent".to_owned(),
            ));
        }
        Ok(())
    }
}

impl WsbPreparationReceipt {
    pub(crate) fn verify_host_os_version(
        &self,
        current: Option<&aiw_probe::WindowsVersionObservation>,
    ) -> Result<(), WsbPreparationError> {
        if self
            .host_os_version
            .as_ref()
            .is_some_and(|recorded| Some(recorded) != current)
        {
            return Err(WsbPreparationError::Contract(
                "host OS version changed since preparation or could not be reobserved".into(),
            ));
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<(), WsbPreparationError> {
        self.validate_for_read(false)
    }
    pub(crate) fn validate_historical(&self) -> Result<(), WsbPreparationError> {
        self.validate_for_read(true)
    }
    fn validate_for_read(&self, historical: bool) -> Result<(), WsbPreparationError> {
        if let Some(os) = &self.host_os_version {
            os.validate().map_err(WsbPreparationError::Contract)?;
        }
        let deferred = self.provider_protocol_observation.is_some();
        let install_discovery = self
            .msi
            .as_ref()
            .is_some_and(|msi| msi.scenario.uses_generic_installer());
        let expected_schema = if self
            .msi
            .as_ref()
            .is_some_and(|msi| msi.scenario.is_intel_capture())
        {
            MACHINE_X86_MSI_CAPTURE_PREPARATION
        } else if install_discovery {
            INSTALL_DISCOVERY_PREPARATION
        } else if let Some(capture) = &self.exe_install_capture {
            capture.preparation_schema()
        } else if self.portable_operator_session.is_some() {
            portable_operator::PORTABLE_OPERATOR_PREPARATION_SCHEMA
        } else if self.application_assessment.is_some() {
            if historical
                && matches!(
                    self.schema_version.as_str(),
                    application_assessment::HISTORICAL_APPLICATION_PREPARATION_V1
                        | application_assessment::HISTORICAL_APPLICATION_PREPARATION_V2
                        | application_assessment::HISTORICAL_APPLICATION_PREPARATION_V3
                )
            {
                self.schema_version.as_str()
            } else {
                application_assessment::APPLICATION_ASSESSMENT_PREPARATION_SCHEMA
            }
        } else if self.seven_zip.is_some() {
            sevenzip::SEVENZIP_PREPARATION_SCHEMA
        } else if self.paired_controls.is_some() && deferred {
            paired::PAIRED_STATIC_PREPARATION_SCHEMA
        } else if self.paired_controls.is_some() {
            paired::PAIRED_PREPARATION_SCHEMA
        } else if self.bambu.is_some() {
            WSB_BAMBU_PREPARATION_RECEIPT_SCHEMA_VERSION
        } else if self.msi.is_some() {
            if self
                .msi
                .as_ref()
                .is_some_and(|msi| msi.launch_profile.is_some())
            {
                WSB_MSI_PROFILE_PREPARATION_RECEIPT_SCHEMA_VERSION
            } else if self
                .msi
                .as_ref()
                .is_some_and(|msi| msi.required_observations.is_some())
            {
                WSB_MSI_OBSERVATION_PREPARATION_RECEIPT_SCHEMA_VERSION
            } else if self
                .msi
                .as_ref()
                .is_some_and(|msi| msi.scenario.requires_document_transfer())
            {
                WSB_MSI_DOCUMENT_PREPARATION_RECEIPT_SCHEMA_VERSION
            } else {
                WSB_MSI_PREPARATION_RECEIPT_SCHEMA_VERSION
            }
        } else {
            WSB_PREPARATION_RECEIPT_SCHEMA_VERSION
        };
        if [
            self.msi.is_some(),
            self.bambu.is_some(),
            self.paired_controls.is_some(),
            self.seven_zip.is_some(),
            self.application_assessment.is_some(),
            self.portable_operator_session.is_some(),
            self.exe_install_capture.is_some(),
        ]
        .iter()
        .filter(|v| **v)
        .count()
            > 1
            || self.schema_version != expected_schema
            || self.status != WsbPreparationStatus::PendingApproval
            || self.run_id.is_empty()
            || self.created_at.is_empty()
            || self.project_id.is_empty()
            || self.readiness_schema_version
                != if deferred {
                    aiw_probe::WINDOWS_SANDBOX_STATIC_IDENTITY_SCHEMA
                } else {
                    READINESS_SCHEMA
                }
            || (deferred
                && self.paired_controls.is_none()
                && self.seven_zip.is_none()
                && self.application_assessment.is_none()
                && self.portable_operator_session.is_none()
                && self.exe_install_capture.is_none())
            || (self.seven_zip.is_some() && !deferred)
            || (self.application_assessment.is_some() && !deferred)
            || ((self.portable_operator_session.is_some() || self.exe_install_capture.is_some())
                && (!deferred || self.host_os_version.is_none()))
            || (self.application_assessment.is_some() && self.host_os_version.is_none())
            || self.wsb_plan_relative_path != WSB_PLAN_FILE
            || self.run_plan_relative_path != RUN_PLAN_FILE
            || !self.approval_required
            || self.provider_acquired
            || self.provider_mutated
        {
            return Err(WsbPreparationError::Contract(
                "preparation receipt state or fixed artifact contract is invalid".to_owned(),
            ));
        }
        for value in [
            &self.project_revision_sha256,
            &self.workspace_identity_sha256,
            &self.provider.sha256,
            &self.provider_catalog.catalog_sha256,
            &self.guest_agent.sha256,
            &self.wsb_plan_sha256,
            &self.run_plan_sha256,
        ] {
            require_hash(value)?;
        }
        self.workspace
            .validate()
            .map_err(|detail| WsbPreparationError::Workspace(detail.to_owned()))?;
        validate_workspace_hierarchy(&self.workspace)?;
        validate_guest_agent(&self.workspace, &self.guest_agent)?;
        let workspace_leaf = provider_path(&self.workspace.root.final_path)
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .rsplit('\\')
            .next()
            .unwrap_or_default()
            .to_owned();
        if workspace_leaf != self.run_id {
            return Err(WsbPreparationError::Contract(
                "receipt run ID does not match the exact workspace leaf".to_owned(),
            ));
        }
        if canonical_hash(&self.workspace)? != self.workspace_identity_sha256
            || self.provider.signature_status != ReadinessState::Available
            || if deferred {
                self.provider.version.is_some()
            } else {
                self.provider
                    .version
                    .as_deref()
                    .is_none_or(|v| aiw_probe::WindowsSandboxCliAdapter::from_version(v).is_err())
            }
            || self.provider_package.architecture != "x64"
            || self.provider_package.signature_kind != "store"
            || !self.provider_package.status_ok
            || self.provider_catalog.verification_status != ReadinessState::Available
            || normalized_windows_path(&self.provider.canonical_path)
                != normalized_windows_path(&self.provider_file_identity.final_path)
        {
            return Err(WsbPreparationError::Contract(
                "receipt identity bindings are inconsistent".to_owned(),
            ));
        }
        require_supported_protocol(&self.provider_protocol)?;
        if historical
            && self.application_assessment.is_some()
            && self.schema_version == application_assessment::HISTORICAL_APPLICATION_PREPARATION_V1
            && self.provider_protocol.cli_version != HISTORICAL_CLI_VERSION
        {
            return Err(WsbPreparationError::Contract(
                "historical v1 preparation did not authorize a new protocol".into(),
            ));
        }
        let historical_static_baseline = deferred
            && self.application_assessment.is_none()
            && self.portable_operator_session.is_none()
            && self.exe_install_capture.is_none()
            && self.provider_protocol.cli_version == HISTORICAL_CLI_VERSION;
        let historical_generic_v1 = historical
            && self.schema_version == application_assessment::HISTORICAL_APPLICATION_PREPARATION_V1;
        if (!historical_static_baseline
            && !historical_generic_v1
            && self.provider_package.version != self.provider_protocol.cli_version)
            || (!deferred
                && self.provider.version.as_deref() != Some(&self.provider_protocol.cli_version))
        {
            return Err(WsbPreparationError::Readiness(
                "preparation protocol differs from the recorded provider or Store package version"
                    .into(),
            ));
        }
        if let Some(operator) = &self.portable_operator_session {
            operator.validate(&self.workspace)?;
        }
        if let Some(capture) = &self.exe_install_capture {
            capture.validate(&self.workspace)?;
        }
        if let Some(assessment) = &self.application_assessment {
            assessment.validate(&self.workspace)?;
        }
        if let Some(msi) = &self.msi {
            msi.validate(&self.workspace)?;
            if let Some(profile) = &msi.launch_profile
                && (self.host_os_version.is_none()
                    || profile.profile.project_revision_sha256 != self.project_revision_sha256
                    || profile.profile.guest_agent_sha256 != self.guest_agent.sha256)
            {
                return Err(WsbPreparationError::Contract(
                    "launch profile project or agent binding differs from preparation".into(),
                ));
            }
        }
        if let Some(controls) = &self.paired_controls {
            if historical {
                controls.validate_historical(&self.workspace, &self.guest_agent)?;
            } else {
                controls.validate(&self.workspace, &self.guest_agent)?;
            }
            if self.host_os_version.as_ref() != Some(controls.profile.approved_host_windows()) {
                return Err(WsbPreparationError::Contract(
                    "Paired environment provenance differs".into(),
                ));
            }
        }
        if let Some(bambu) = &self.bambu {
            bambu.validate(&self.workspace)?;
        }
        if let Some(assessment) = &self.seven_zip {
            if historical {
                assessment.validate_historical(&self.workspace, &self.guest_agent)?;
            } else {
                assessment.validate(&self.workspace, &self.guest_agent)?;
            }
            if self.host_os_version.as_ref() != Some(assessment.profile.approved_host_windows()) {
                return Err(WsbPreparationError::Contract(
                    "7-Zip environment provenance differs".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PreparedWsbArtifacts {
    pub run_plan: RunPlan,
    pub wsb_plan: WindowsSandboxPlan,
    pub receipt: WsbPreparationReceipt,
}

impl PreparedWsbArtifacts {
    pub fn validate(&self) -> Result<(), WsbPreparationError> {
        self.validate_for_read(false)
    }
    pub(crate) fn validate_historical(&self) -> Result<(), WsbPreparationError> {
        self.validate_for_read(true)
    }
    fn validate_for_read(&self, historical: bool) -> Result<(), WsbPreparationError> {
        if historical {
            self.receipt.validate_historical()?;
        } else {
            self.receipt.validate()?;
        }
        if self.receipt.exe_install_capture.is_some() {
            return exe_install_capture::validate_exe_install_capture_artifacts(self);
        }
        if self.receipt.portable_operator_session.is_some() {
            return portable_operator::validate_operator_artifacts(self);
        }
        if self.receipt.application_assessment.is_some() {
            return application_assessment::validate_application_artifacts(self, historical);
        }
        let legacy = aiw_probe::WindowsSandboxCliAdapter::V0_8_107_0.protocol();
        if self.run_plan.windows_sandbox_protocol().unwrap_or(&legacy)
            != &self.receipt.provider_protocol
        {
            return Err(WsbPreparationError::Contract(
                "approved plan and preparation provider protocols differ".into(),
            ));
        }
        let mut profile_plan = self.wsb_plan.clone();
        if self.receipt.msi.is_some()
            || self.receipt.bambu.is_some()
            || self.receipt.paired_controls.is_some()
            || self.receipt.seven_zip.is_some()
        {
            if profile_plan.probe.output != GUEST_MSI_RESULT {
                return Err(WsbPreparationError::Contract(
                    "imported application output path is not fixed".to_owned(),
                ));
            }
            profile_plan.probe.output = GUEST_TOKEN.to_owned();
        }
        validate_fixed_wsb_plan(&profile_plan, &self.receipt.workspace)?;
        if self.run_plan.run_id != self.receipt.run_id
            || self.run_plan.project_id != self.receipt.project_id
            || self.run_plan.project_revision_hash != self.receipt.project_revision_sha256
            || self.run_plan.lifecycle != msi_lifecycle(self.receipt.msi.as_ref())
            || self.run_plan.created_at != self.receipt.created_at
            || self.run_plan.trust_deltas
                != [
                    if let Some(msi) = &self.receipt.msi {
                        msi_trust_delta(msi)
                    } else if self.receipt.seven_zip.is_some() {
                        sevenzip::SEVENZIP_TRUST_DELTA.to_owned()
                    } else if self.receipt.paired_controls.is_some() {
                        paired::CONTROL_TRUST_DELTA.to_owned()
                    } else if self.receipt.bambu.is_some() {
                        TRUST_DELTA_BAMBU.to_owned()
                    } else {
                        TRUST_DELTA_START.to_owned()
                    },
                    TRUST_DELTA_MAPPINGS.to_owned(),
                ]
            || self
                .run_plan
                .hash()
                .map_err(|error| WsbPreparationError::Contract(error.to_string()))?
                != self.receipt.run_plan_sha256
            || canonical_hash(&self.wsb_plan)? != self.receipt.wsb_plan_sha256
        {
            return Err(WsbPreparationError::Contract(
                "published plans do not match the preparation receipt".to_owned(),
            ));
        }
        let matching_action = match self.run_plan.actions.as_slice() {
            [
                PlannedAction::AssessHost,
                PlannedAction::PrepareWorkspace,
                PlannedAction::ExecuteWindowsSandboxGoldenProbe {
                    sandbox_plan_sha256,
                    provider_sha256,
                    guest_agent_sha256,
                    workspace,
                    workspace_identity_sha256,
                },
                PlannedAction::CollectEvidence,
            ] => {
                self.receipt.msi.is_none()
                    && self.receipt.bambu.is_none()
                    && self.receipt.paired_controls.is_none()
                    && self.receipt.seven_zip.is_none()
                    && sandbox_plan_sha256 == &self.receipt.wsb_plan_sha256
                    && provider_sha256 == &self.receipt.provider.sha256
                    && guest_agent_sha256 == &self.receipt.guest_agent.sha256
                    && workspace.as_ref() == &self.receipt.workspace
                    && workspace_identity_sha256 == &self.receipt.workspace_identity_sha256
            }
            [
                PlannedAction::AssessHost,
                PlannedAction::PrepareWorkspace,
                PlannedAction::ExecuteWindowsSandboxImportedMsiScenario {
                    machine_x86_capture,
                    current_user_x86_capture,
                    sandbox_plan_sha256,
                    provider_sha256,
                    guest_agent_sha256,
                    workspace,
                    workspace_identity_sha256,
                    import_receipt_sha256,
                    application_sha256,
                    scenario_sha256,
                    provider_protocol,
                },
                PlannedAction::CollectEvidence,
            ] => self.receipt.msi.as_ref().is_some_and(|msi| {
                let expected_protocol = msi
                    .scenario
                    .uses_generic_installer()
                    .then_some(&self.receipt.provider_protocol);
                sandbox_plan_sha256 == &self.receipt.wsb_plan_sha256
                    && provider_sha256 == &self.receipt.provider.sha256
                    && guest_agent_sha256 == &self.receipt.guest_agent.sha256
                    && workspace.as_ref() == &self.receipt.workspace
                    && workspace_identity_sha256 == &self.receipt.workspace_identity_sha256
                    && import_receipt_sha256 == &msi.import_receipt_sha256
                    && application_sha256 == &msi.staged_payload.sha256
                    && scenario_sha256 == &msi.scenario_sha256
                    && provider_protocol.as_ref() == expected_protocol
                    && *machine_x86_capture == msi.scenario.is_machine_x86_capture()
                    && *current_user_x86_capture == msi.scenario.is_current_user_x86_capture()
            }),
            [
                PlannedAction::AssessHost,
                PlannedAction::PrepareWorkspace,
                PlannedAction::ExecuteWindowsSandboxImportedBambuScenario {
                    sandbox_plan_sha256,
                    provider_sha256,
                    guest_agent_sha256,
                    workspace,
                    workspace_identity_sha256,
                    import_receipt_sha256,
                    application_sha256,
                    scenario_sha256,
                },
                PlannedAction::CollectEvidence,
            ] => self.receipt.bambu.as_ref().is_some_and(|bambu| {
                sandbox_plan_sha256 == &self.receipt.wsb_plan_sha256
                    && provider_sha256 == &self.receipt.provider.sha256
                    && guest_agent_sha256 == &self.receipt.guest_agent.sha256
                    && workspace.as_ref() == &self.receipt.workspace
                    && workspace_identity_sha256 == &self.receipt.workspace_identity_sha256
                    && import_receipt_sha256 == &bambu.import_receipt_sha256
                    && application_sha256 == &bambu.staged_payload.sha256
                    && scenario_sha256 == &bambu.scenario_sha256
            }),
            [
                PlannedAction::AssessHost,
                PlannedAction::PrepareWorkspace,
                PlannedAction::ExecuteWindowsSandboxPairedControls {
                    sandbox_plan_sha256,
                    provider_sha256,
                    guest_agent_sha256,
                    workspace,
                    workspace_identity_sha256,
                    profile,
                },
                PlannedAction::CollectEvidence,
            ] => self
                .receipt
                .paired_controls
                .as_ref()
                .is_some_and(|controls| {
                    sandbox_plan_sha256 == &self.receipt.wsb_plan_sha256
                        && provider_sha256 == &self.receipt.provider.sha256
                        && guest_agent_sha256 == &self.receipt.guest_agent.sha256
                        && workspace.as_ref() == &self.receipt.workspace
                        && workspace_identity_sha256 == &self.receipt.workspace_identity_sha256
                        && profile.as_ref() == &controls.profile
                }),
            [
                PlannedAction::AssessHost,
                PlannedAction::PrepareWorkspace,
                PlannedAction::ExecuteWindowsSandboxSevenZipAssessment {
                    sandbox_plan_sha256,
                    provider_sha256,
                    guest_agent_sha256,
                    workspace,
                    workspace_identity_sha256,
                    import_receipt_sha256,
                    application_sha256,
                    profile,
                },
                PlannedAction::CollectEvidence,
            ] => self.receipt.seven_zip.as_ref().is_some_and(|assessment| {
                sandbox_plan_sha256 == &self.receipt.wsb_plan_sha256
                    && provider_sha256 == &self.receipt.provider.sha256
                    && guest_agent_sha256 == &self.receipt.guest_agent.sha256
                    && workspace.as_ref() == &self.receipt.workspace
                    && workspace_identity_sha256 == &self.receipt.workspace_identity_sha256
                    && import_receipt_sha256 == &assessment.installer.import_receipt_sha256
                    && application_sha256 == &assessment.installer.staged_payload.sha256
                    && profile.as_ref() == &assessment.profile
            }),
            _ => false,
        };
        if !matching_action {
            return Err(WsbPreparationError::Contract(
                "run plan does not contain the receipt-bound Windows Sandbox action".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum WsbPreparationError {
    #[error("project is not valid for planning: {0}")]
    Project(String),
    #[error("Windows Sandbox readiness is not sufficient for preparation: {0}")]
    Readiness(String),
    #[error("Windows Sandbox readiness is not sufficient for preparation")]
    ReadinessBlocked(aiw_windows_platform::WindowsSandboxReadinessIssue),
    #[error("workspace binding is invalid: {0}")]
    Workspace(String),
    #[error("guest-agent identity is invalid: {0}")]
    GuestAgent(String),
    #[error("preparation contract is invalid: {0}")]
    Contract(String),
    #[error("preparation bundle could not be published: {0}")]
    Persistence(String),
    #[error("new workspace was preserved at {workspace_path}: {detail}")]
    WorkspacePreserved {
        workspace_path: String,
        detail: String,
    },
}

impl WsbPreparationError {
    /// Public detail and remediation contain only fixed text, never native diagnostics.
    pub fn readiness_guidance(&self) -> Option<(&'static str, &'static str)> {
        use aiw_windows_platform::WindowsSandboxReadinessIssue::*;

        Some(match self {
            Self::ReadinessBlocked(ActiveSessions) => (
                "Windows Sandbox reported an active session.",
                "Wait for the existing session to finish or close it if you own it, then run `aiw host assess` before retrying preparation.",
            ),
            Self::ReadinessBlocked(PackageMissingForCurrentUser) => (
                "Windows found no matching Windows Sandbox Store CLI package for the current account.",
                "Open Windows Sandbox once from the Windows desktop under the account that will prepare the run. Close your Sandbox when ready, then run `aiw host assess` under that account.",
            ),
            Self::ReadinessBlocked(PackageQueryUnavailable) => (
                "Windows Sandbox Store package registration could not be checked for the current account.",
                "From the Windows desktop under the account that will prepare the run, run `aiw host assess` and resolve the reported package registration issue before retrying.",
            ),
            Self::ReadinessBlocked(ProviderCheckFailedInSessionZero) => (
                "A read-only Windows Sandbox provider check failed while preparation was running in Windows session 0.",
                "From the Windows desktop under the account that owns the run, run `aiw host assess`. Retry preparation there after readiness passes.",
            ),
            Self::Readiness(_) => (
                "Static or runtime readiness did not satisfy preparation requirements.",
                "Run `aiw host assess` under the account that will prepare the run and resolve the reported blocker before retrying.",
            ),
            _ => return None,
        })
    }
}

pub fn build_wsb_preparation(
    run_id: &str,
    project: &Project,
    readiness: &WindowsSandboxReadiness,
    workspace: &WorkspaceBindingEvidence,
    guest_agent: &BinaryIdentity,
    created_at: &str,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    let trusted = require_readiness(readiness)?;
    let protocol = readiness
        .cli_protocol
        .as_ref()
        .ok_or_else(|| WsbPreparationError::Readiness("CLI protocol is absent".into()))?;
    let artifacts = build_preparation_identity(
        run_id,
        project,
        workspace,
        guest_agent,
        created_at,
        trusted,
        &readiness.schema_version,
        readiness.os_version.as_ref(),
        protocol,
        false,
    )?;
    artifacts.validate()?;
    Ok(artifacts)
}
#[allow(clippy::too_many_arguments)]
fn build_preparation_identity(
    run_id: &str,
    project: &Project,
    workspace: &WorkspaceBindingEvidence,
    guest_agent: &BinaryIdentity,
    created_at: &str,
    trusted: TrustedReadiness<'_>,
    identity_schema: &str,
    os: Option<&aiw_probe::WindowsVersionObservation>,
    protocol: &WindowsSandboxCliProtocol,
    deferred: bool,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    validate_request_contract(run_id, project, created_at)?;
    let provider = trusted.provider.clone();
    workspace
        .validate()
        .map_err(|detail| WsbPreparationError::Workspace(detail.to_owned()))?;
    validate_workspace_hierarchy(workspace)?;
    validate_guest_agent(workspace, guest_agent)?;

    let workspace_identity_sha256 = canonical_hash(workspace)?;
    let wsb_plan = WindowsSandboxPlan {
        schema_version: WINDOWS_SANDBOX_PLAN_SCHEMA_VERSION.to_owned(),
        workspace_root: provider_path(&workspace.root.final_path),
        mappings: vec![
            MappedFolder {
                purpose: MappingPurpose::Tools,
                host_folder: provider_path(&workspace.tools.final_path),
                sandbox_folder: GUEST_TOOLS.to_owned(),
            },
            MappedFolder {
                purpose: MappingPurpose::Output,
                host_folder: provider_path(&workspace.output.final_path),
                sandbox_folder: GUEST_OUTPUT.to_owned(),
            },
        ],
        probe: GoldenProbe {
            executable: GUEST_AGENT.to_owned(),
            request: Some(GUEST_REQUEST.to_owned()),
            output: GUEST_TOKEN.to_owned(),
        },
        memory_mb: Some(2048),
    };
    validate_plan(&wsb_plan).map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    let wsb_plan_sha256 = canonical_hash(&wsb_plan)?;
    let project_revision_sha256 = project_revision_hash(project)
        .map_err(|error| WsbPreparationError::Project(error.to_string()))?;
    let mut run_plan = RunPlan::new(
        run_id,
        &project.metadata.name,
        &project_revision_sha256,
        RunLifecycleKind::Assessment,
        created_at,
        vec![
            PlannedAction::AssessHost,
            PlannedAction::PrepareWorkspace,
            PlannedAction::ExecuteWindowsSandboxGoldenProbe {
                sandbox_plan_sha256: wsb_plan_sha256.clone(),
                provider_sha256: provider.sha256.clone(),
                guest_agent_sha256: guest_agent.sha256.clone(),
                workspace: Box::new(workspace.clone()),
                workspace_identity_sha256: workspace_identity_sha256.clone(),
            },
            PlannedAction::CollectEvidence,
        ],
        vec![
            TRUST_DELTA_START.to_owned(),
            TRUST_DELTA_MAPPINGS.to_owned(),
        ],
    )
    .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    bind_legacy_provider_protocol(&mut run_plan, protocol)?;
    let run_plan_sha256 = run_plan
        .hash()
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    let receipt = WsbPreparationReceipt {
        schema_version: WSB_PREPARATION_RECEIPT_SCHEMA_VERSION.to_owned(),
        run_id: run_id.to_owned(),
        created_at: created_at.to_owned(),
        status: WsbPreparationStatus::PendingApproval,
        project_id: project.metadata.name.clone(),
        project_revision_sha256,
        workspace: workspace.clone(),
        workspace_identity_sha256,
        readiness_schema_version: identity_schema.into(),
        host_os_version: os.cloned(),
        provider,
        provider_package: trusted.package.clone(),
        provider_catalog: trusted.catalog.clone(),
        provider_file_identity: trusted.file_identity.clone(),
        provider_protocol: protocol.clone(),
        provider_protocol_observation: deferred
            .then_some(ProviderProtocolObservation::RequiredAtStartNotObserved),
        guest_agent: guest_agent.clone(),
        wsb_plan_relative_path: WSB_PLAN_FILE.to_owned(),
        wsb_plan_sha256,
        run_plan_relative_path: RUN_PLAN_FILE.to_owned(),
        run_plan_sha256,
        approval_required: true,
        provider_acquired: false,
        provider_mutated: false,
        msi: None,
        bambu: None,
        paired_controls: None,
        seven_zip: None,
        application_assessment: None,
        portable_operator_session: None,
        exe_install_capture: None,
    };
    let artifacts = PreparedWsbArtifacts {
        run_plan,
        wsb_plan,
        receipt,
    };
    Ok(artifacts)
}

fn bind_legacy_provider_protocol(
    plan: &mut RunPlan,
    protocol: &WindowsSandboxCliProtocol,
) -> Result<(), WsbPreparationError> {
    if protocol.cli_version != HISTORICAL_CLI_VERSION {
        plan.bind_windows_sandbox_protocol(protocol.clone())
            .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    }
    Ok(())
}

pub fn build_wsb_msi_preparation(
    run_id: &str,
    project: &Project,
    readiness: &WindowsSandboxReadiness,
    workspace: &WorkspaceBindingEvidence,
    guest_agent: &BinaryIdentity,
    created_at: &str,
    msi: WsbMsiApplication,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    msi.validate(workspace)?;
    let compiled =
        if msi.scenario.is_capture() || msi.scenario.is_current_user_installed_operator() {
            recompile_msi_subtree_operation(&msi.scenario, project, run_id)
        } else if msi.scenario.reviewed_entry_point.is_some() {
            msi.scenario.recompile_reviewed_launch(project, run_id)
        } else if let Some(document) = &msi.staged_document {
            aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario_with_document(
                project,
                &msi.scenario.scenario_id,
                &document.staged_payload.sha256,
                document.staged_payload.size_bytes,
            )
        } else {
            aiw_provider_wsb::compile_imported_msi_scenario(project, &msi.scenario.scenario_id)
        }
        .map_err(|e| WsbPreparationError::Project(e.to_string()))?;
    if compiled != msi.scenario {
        return Err(WsbPreparationError::Project(
            "compiled scenario differs from project".to_owned(),
        ));
    }
    let mut artifacts = build_wsb_preparation(
        run_id,
        project,
        readiness,
        workspace,
        guest_agent,
        created_at,
    )?;
    artifacts.wsb_plan.probe.output = GUEST_MSI_RESULT.to_owned();
    artifacts.receipt.wsb_plan_sha256 = canonical_hash(&artifacts.wsb_plan)?;
    artifacts.run_plan = RunPlan::new(
        run_id,
        &project.metadata.name,
        &artifacts.receipt.project_revision_sha256,
        msi_lifecycle(Some(&msi)),
        created_at,
        vec![
            PlannedAction::AssessHost,
            PlannedAction::PrepareWorkspace,
            PlannedAction::ExecuteWindowsSandboxImportedMsiScenario {
                machine_x86_capture: msi.scenario.is_machine_x86_capture(),
                current_user_x86_capture: msi.scenario.is_current_user_x86_capture(),
                sandbox_plan_sha256: artifacts.receipt.wsb_plan_sha256.clone(),
                provider_sha256: artifacts.receipt.provider.sha256.clone(),
                guest_agent_sha256: guest_agent.sha256.clone(),
                workspace: Box::new(workspace.clone()),
                workspace_identity_sha256: artifacts.receipt.workspace_identity_sha256.clone(),
                import_receipt_sha256: msi.import_receipt_sha256.clone(),
                application_sha256: msi.staged_payload.sha256.clone(),
                scenario_sha256: msi.scenario_sha256.clone(),
                provider_protocol: msi
                    .scenario
                    .uses_generic_installer()
                    .then(|| artifacts.receipt.provider_protocol.clone()),
            },
            PlannedAction::CollectEvidence,
        ],
        vec![msi_trust_delta(&msi), TRUST_DELTA_MAPPINGS.to_owned()],
    )
    .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    if !msi.scenario.uses_generic_installer() {
        bind_legacy_provider_protocol(
            &mut artifacts.run_plan,
            &artifacts.receipt.provider_protocol,
        )?;
    }
    artifacts.receipt.run_plan_sha256 = artifacts
        .run_plan
        .hash()
        .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    artifacts.receipt.schema_version = if msi.scenario.is_intel_capture() {
        MACHINE_X86_MSI_CAPTURE_PREPARATION.to_owned()
    } else if msi.scenario.uses_generic_installer() {
        INSTALL_DISCOVERY_PREPARATION.to_owned()
    } else if msi.launch_profile.is_some() {
        WSB_MSI_PROFILE_PREPARATION_RECEIPT_SCHEMA_VERSION.to_owned()
    } else if msi.required_observations.is_some() {
        WSB_MSI_OBSERVATION_PREPARATION_RECEIPT_SCHEMA_VERSION.to_owned()
    } else if msi.scenario.requires_document_transfer() {
        WSB_MSI_DOCUMENT_PREPARATION_RECEIPT_SCHEMA_VERSION.to_owned()
    } else {
        WSB_MSI_PREPARATION_RECEIPT_SCHEMA_VERSION.to_owned()
    };
    artifacts.receipt.msi = Some(msi);
    artifacts.validate()?;
    Ok(artifacts)
}

pub fn build_wsb_bambu_preparation(
    run_id: &str,
    project: &Project,
    readiness: &WindowsSandboxReadiness,
    workspace: &WorkspaceBindingEvidence,
    guest_agent: &BinaryIdentity,
    created_at: &str,
    bambu: WsbBambuApplication,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    bambu.validate(workspace)?;
    let compiled = aiw_provider_wsb::compile_bambu_studio_export_scenario(
        project,
        &bambu.scenario.scenario_id,
    )
    .map_err(|e| WsbPreparationError::Project(e.to_string()))?;
    if compiled != bambu.scenario {
        return Err(WsbPreparationError::Project(
            "compiled scenario differs from project".to_owned(),
        ));
    }
    let mut artifacts = build_wsb_preparation(
        run_id,
        project,
        readiness,
        workspace,
        guest_agent,
        created_at,
    )?;
    artifacts.wsb_plan.probe.output = GUEST_MSI_RESULT.to_owned();
    artifacts.receipt.wsb_plan_sha256 = canonical_hash(&artifacts.wsb_plan)?;
    artifacts.run_plan = RunPlan::new(
        run_id,
        &project.metadata.name,
        &artifacts.receipt.project_revision_sha256,
        RunLifecycleKind::Assessment,
        created_at,
        vec![
            PlannedAction::AssessHost,
            PlannedAction::PrepareWorkspace,
            PlannedAction::ExecuteWindowsSandboxImportedBambuScenario {
                sandbox_plan_sha256: artifacts.receipt.wsb_plan_sha256.clone(),
                provider_sha256: artifacts.receipt.provider.sha256.clone(),
                guest_agent_sha256: guest_agent.sha256.clone(),
                workspace: Box::new(workspace.clone()),
                workspace_identity_sha256: artifacts.receipt.workspace_identity_sha256.clone(),
                import_receipt_sha256: bambu.import_receipt_sha256.clone(),
                application_sha256: bambu.staged_payload.sha256.clone(),
                scenario_sha256: bambu.scenario_sha256.clone(),
            },
            PlannedAction::CollectEvidence,
        ],
        vec![
            TRUST_DELTA_BAMBU.to_owned(),
            TRUST_DELTA_MAPPINGS.to_owned(),
        ],
    )
    .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    bind_legacy_provider_protocol(
        &mut artifacts.run_plan,
        &artifacts.receipt.provider_protocol,
    )?;
    artifacts.receipt.run_plan_sha256 = artifacts
        .run_plan
        .hash()
        .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    artifacts.receipt.schema_version = WSB_BAMBU_PREPARATION_RECEIPT_SCHEMA_VERSION.to_owned();
    artifacts.receipt.bambu = Some(bambu);
    artifacts.validate()?;
    Ok(artifacts)
}

fn validate_request_contract(
    run_id: &str,
    project: &Project,
    created_at: &str,
) -> Result<(), WsbPreparationError> {
    let project_issues = validate_project_for_planning(project);
    if !project_issues.is_empty() {
        return Err(WsbPreparationError::Project(format!(
            "{} validation issue(s)",
            project_issues.len()
        )));
    }
    if run_id.is_empty()
        || run_id.len() > 128
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || created_at.is_empty()
        || created_at.len() > 4096
    {
        return Err(WsbPreparationError::Contract(
            "run ID or creation time is outside its fixed bound".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) struct TrustedReadiness<'a> {
    pub(crate) provider: &'a BinaryIdentity,
    pub(crate) package: &'a WindowsPackageIdentity,
    pub(crate) catalog: &'a CatalogTrustIdentity,
    pub(crate) file_identity: &'a WindowsFileIdentity,
}

pub(crate) fn require_readiness(
    readiness: &WindowsSandboxReadiness,
) -> Result<TrustedReadiness<'_>, WsbPreparationError> {
    if readiness.schema_version != READINESS_SCHEMA
        || !readiness.supported
        || readiness.current_sessions != ReadinessState::Available
        || !readiness.current_session_ids.is_empty()
        || !readiness.blockers.is_empty()
    {
        if readiness.schema_version == READINESS_SCHEMA
            && readiness.current_sessions == ReadinessState::Available
            && !readiness.current_session_ids.is_empty()
        {
            return Err(WsbPreparationError::ReadinessBlocked(
                aiw_windows_platform::WindowsSandboxReadinessIssue::ActiveSessions,
            ));
        }
        return Err(WsbPreparationError::Readiness(
            "provider is unsupported, blocked, or has current sessions".to_owned(),
        ));
    }
    let provider = readiness.provider_binary.as_ref().ok_or_else(|| {
        WsbPreparationError::Readiness("trusted provider identity is absent".to_owned())
    })?;
    if provider.signature_status != ReadinessState::Available
        || provider
            .version
            .as_deref()
            .is_none_or(|v| aiw_probe::WindowsSandboxCliAdapter::from_version(v).is_err())
        || provider.size_bytes == 0
        || !provider
            .canonical_path
            .to_ascii_lowercase()
            .ends_with("\\wsb.exe")
    {
        return Err(WsbPreparationError::Readiness(
            "provider binary identity is not trusted and pinned".to_owned(),
        ));
    }
    require_hash(&provider.sha256)?;
    let protocol = readiness
        .cli_protocol
        .as_ref()
        .ok_or_else(|| WsbPreparationError::Readiness("CLI protocol is absent".to_owned()))?;
    require_supported_protocol(protocol)?;
    if provider.version.as_deref() != Some(protocol.cli_version.as_str()) {
        return Err(WsbPreparationError::Readiness(
            "runtime binary version and tuple differ".into(),
        ));
    }
    let package = readiness.provider_package.as_ref().ok_or_else(|| {
        WsbPreparationError::Readiness("trusted Store package identity is absent".to_owned())
    })?;
    let catalog = readiness.catalog_trust.as_ref().ok_or_else(|| {
        WsbPreparationError::Readiness("trusted catalog identity is absent".to_owned())
    })?;
    let file_identity = readiness.provider_file_identity.as_ref().ok_or_else(|| {
        WsbPreparationError::Readiness("held provider file identity is absent".to_owned())
    })?;
    if package.version != protocol.cli_version
        || package.architecture != "x64"
        || package.signature_kind != "store"
        || !package.status_ok
        || catalog.verification_status != ReadinessState::Available
        || normalized_windows_path(&provider.canonical_path)
            != normalized_windows_path(&file_identity.final_path)
    {
        return Err(WsbPreparationError::Readiness(
            "Store package, catalog, or held provider identity is not trusted".to_owned(),
        ));
    }
    Ok(TrustedReadiness {
        provider,
        package,
        catalog,
        file_identity,
    })
}

fn require_static_identity(
    identity: &aiw_probe::WindowsSandboxStaticIdentity,
) -> Result<TrustedReadiness<'_>, WsbPreparationError> {
    identity
        .os_version
        .validate()
        .map_err(WsbPreparationError::Contract)?;
    if identity.schema_version != aiw_probe::WINDOWS_SANDBOX_STATIC_IDENTITY_SCHEMA
        || identity.process_architecture != "x86_64"
        || identity.os_version.build < 26100
        || identity.virtualization != ReadinessState::Available
        || identity.provider.version.is_some()
        || identity.provider.signature_status != ReadinessState::Available
        || identity.provider.size_bytes == 0
        || !identity
            .provider
            .canonical_path
            .to_ascii_lowercase()
            .ends_with("\\wsb.exe")
        || identity.package.architecture != "x64"
        || identity.package.signature_kind != "store"
        || !identity.package.status_ok
        || identity.catalog.verification_status != ReadinessState::Available
        || normalized_windows_path(&identity.provider.canonical_path)
            != normalized_windows_path(&identity.file_identity.final_path)
    {
        return Err(WsbPreparationError::Readiness(
            "Static provider identity is not trusted; runtime checks remain deferred".into(),
        ));
    }
    require_hash(&identity.provider.sha256)?;
    require_hash(&identity.catalog.catalog_sha256)?;
    Ok(TrustedReadiness {
        provider: &identity.provider,
        package: &identity.package,
        catalog: &identity.catalog,
        file_identity: &identity.file_identity,
    })
}
fn static_identity_matches_receipt(
    receipt: &WsbPreparationReceipt,
    identity: &aiw_probe::WindowsSandboxStaticIdentity,
) -> Result<(), WsbPreparationError> {
    let trusted = require_static_identity(identity)?;
    let mut recorded = receipt.provider.clone();
    recorded.version = None;
    if trusted.provider != &recorded
        || trusted.package != &receipt.provider_package
        || trusted.catalog != &receipt.provider_catalog
        || trusted.file_identity != &receipt.provider_file_identity
    {
        return Err(WsbPreparationError::Readiness(
            "Static provider identity drifted since preparation".into(),
        ));
    }
    receipt.verify_host_os_version(Some(&identity.os_version))
}
pub(crate) fn runtime_identity_matches_receipt(
    receipt: &WsbPreparationReceipt,
    readiness: &WindowsSandboxReadiness,
) -> Result<(), WsbPreparationError> {
    let trusted = require_readiness(readiness)?;
    if readiness.sandbox_feature != ReadinessState::Available
        || readiness.virtualization != ReadinessState::Available
        || readiness.process_architecture != "x86_64"
    {
        return Err(WsbPreparationError::Readiness(
            "Runtime feature, virtualization or architecture is unavailable".into(),
        ));
    }
    let mut expected = receipt.provider.clone();
    if receipt.provider_protocol_observation.is_some() {
        expected.version = Some(receipt.provider_protocol.cli_version.clone());
    }
    if trusted.provider != &expected
        || trusted.package != &receipt.provider_package
        || trusted.catalog != &receipt.provider_catalog
        || trusted.file_identity != &receipt.provider_file_identity
        || readiness.cli_protocol.as_ref() != Some(&receipt.provider_protocol)
    {
        return Err(WsbPreparationError::Readiness(
            "Runtime provider identity/protocol drifted since approval".into(),
        ));
    }
    receipt.verify_host_os_version(readiness.os_version.as_ref())
}

#[cfg(windows)]
pub(crate) fn require_current_readiness_matches_receipt(
    receipt: &WsbPreparationReceipt,
) -> Result<(), WsbPreparationError> {
    if receipt.paired_controls.is_some() || receipt.seven_zip.is_some() {
        let identity = aiw_windows_platform::inspect_windows_sandbox_static()
            .map_err(WsbPreparationError::Readiness)?;
        return static_identity_matches_receipt(receipt, &identity);
    }
    let readiness = aiw_windows_platform::assess_windows_sandbox();
    let trusted = require_readiness(&readiness)?;
    if trusted.provider != &receipt.provider
        || trusted.package != &receipt.provider_package
        || trusted.catalog != &receipt.provider_catalog
        || trusted.file_identity != &receipt.provider_file_identity
        || readiness.cli_protocol.as_ref() != Some(&receipt.provider_protocol)
    {
        return Err(WsbPreparationError::Readiness(
            "provider identity or protocol drifted since preparation".to_owned(),
        ));
    }
    Ok(())
}

fn require_supported_protocol(
    protocol: &WindowsSandboxCliProtocol,
) -> Result<(), WsbPreparationError> {
    if protocol.adapter().is_err() {
        return Err(WsbPreparationError::Readiness(
            "Windows Sandbox CLI protocol does not match the supported contract".to_owned(),
        ));
    }
    Ok(())
}

fn validate_workspace_hierarchy(
    workspace: &WorkspaceBindingEvidence,
) -> Result<(), WsbPreparationError> {
    let parent = normalized_windows_path(&workspace.parent.final_path);
    let root = normalized_windows_path(&workspace.root.final_path);
    let tools = normalized_windows_path(&workspace.tools.final_path);
    let output = normalized_windows_path(&workspace.output.final_path);
    if parent.is_empty()
        || root.rsplit_once('\\').map(|value| value.0) != Some(parent.as_str())
        || tools != format!("{root}\\tools")
        || output != format!("{root}\\output")
        || workspace.parent.volume_serial_number != workspace.root.volume_serial_number
        || workspace.root.volume_serial_number != workspace.tools.volume_serial_number
        || workspace.root.volume_serial_number != workspace.output.volume_serial_number
    {
        return Err(WsbPreparationError::Workspace(
            "workspace paths or volumes do not form the fixed parent/root/tools/output hierarchy"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_guest_agent(
    workspace: &WorkspaceBindingEvidence,
    guest_agent: &BinaryIdentity,
) -> Result<(), WsbPreparationError> {
    require_hash(&guest_agent.sha256)?;
    let expected = format!(
        "{}\\{}",
        normalized_windows_path(&workspace.tools.final_path),
        GUEST_AGENT_FILE
    );
    if guest_agent.size_bytes == 0
        || guest_agent.version.is_some()
        || guest_agent.signature_status != ReadinessState::Unknown
        || normalized_windows_path(&guest_agent.canonical_path) != expected
    {
        return Err(WsbPreparationError::GuestAgent(
            "staged identity is not the fixed non-empty tools/aiw-guest-agent.exe".to_owned(),
        ));
    }
    Ok(())
}

fn validate_fixed_wsb_plan(
    plan: &WindowsSandboxPlan,
    workspace: &WorkspaceBindingEvidence,
) -> Result<(), WsbPreparationError> {
    validate_plan(plan).map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    let fixed = plan.memory_mb == Some(2048)
        && plan.workspace_root == provider_path(&workspace.root.final_path)
        && plan.probe.executable == GUEST_AGENT
        && plan.probe.request.as_deref() == Some(GUEST_REQUEST)
        && plan.probe.output == GUEST_TOKEN
        && matches!(
            plan.mappings.as_slice(),
            [
                MappedFolder {
                    purpose: MappingPurpose::Tools,
                    host_folder: tools_host,
                    sandbox_folder: tools_guest,
                },
                MappedFolder {
                    purpose: MappingPurpose::Output,
                    host_folder: output_host,
                    sandbox_folder: output_guest,
                },
            ] if tools_host == &provider_path(&workspace.tools.final_path)
                && tools_guest == GUEST_TOOLS
                && output_host == &provider_path(&workspace.output.final_path)
                && output_guest == GUEST_OUTPUT
        );
    if !fixed {
        return Err(WsbPreparationError::Contract(
            "Windows Sandbox plan differs from the fixed preparation profile".to_owned(),
        ));
    }
    Ok(())
}

fn require_hash(value: &str) -> Result<(), WsbPreparationError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(WsbPreparationError::Contract(
            "identity hash is not lowercase SHA-256".to_owned(),
        ));
    }
    Ok(())
}

fn canonical_hash(value: &impl Serialize) -> Result<String, WsbPreparationError> {
    let value = serde_json::to_value(value)
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    let bytes = canonical_json_bytes(&value)
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn provider_path(value: &str) -> String {
    value.strip_prefix(r"\\?\").unwrap_or(value).to_owned()
}

fn normalized_windows_path(value: &str) -> String {
    provider_path(value)
        .trim_end_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase()
}

#[cfg(windows)]
pub fn prepare_windows_sandbox_bundle(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    workspace_leaf: &str,
    created_at: &str,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        workspace_leaf,
        created_at,
        None,
    )
}

#[cfg(windows)]
pub struct WsbMsiPreparationInput<'a> {
    pub import_receipt: &'a aiw_probe::ApplicationFileImportReceipt,
    pub scenario_id: &'a str,
    pub reviewed_entry_point: Option<&'a crate::VerifiedWsbMsiEntryPoint>,
    pub document_input: Option<&'a Path>,
    pub launch_profile: Option<(&'a crate::WsbLaunchProfileExport, &'a str)>,
}

#[cfg(windows)]
pub struct WsbMsiCapturePreparationInput<'a> {
    pub import_receipt: &'a aiw_probe::ApplicationFileImportReceipt,
    pub scenario_id: &'a str,
    pub reviewed_entry_point: &'a crate::VerifiedWsbMsiEntryPoint,
    pub capture_root_relative_path: &'a str,
}

pub(crate) fn recompile_msi_subtree_operation(
    scenario: &aiw_provider_wsb::CompiledMsiScenario,
    project: &Project,
    run_id: &str,
) -> Result<aiw_provider_wsb::CompiledMsiScenario, aiw_provider_wsb::ScenarioCompileError> {
    if let Some(contract) = &scenario.current_user_x86_capture {
        return aiw_provider_wsb::compile_current_user_x86_msi_capture(
            project,
            &scenario.scenario_id,
            contract,
        );
    }
    if let Some(contract) = &scenario.machine_x86_capture {
        return aiw_provider_wsb::compile_machine_x86_msi_capture(
            project,
            &scenario.scenario_id,
            contract,
        );
    }
    if scenario.is_current_user_installed_operator() {
        let contract = scenario
            .current_user_installed_operator
            .as_ref()
            .ok_or(aiw_provider_wsb::ScenarioCompileError::InvalidCompiledProfile)?;
        return aiw_provider_wsb::compile_current_user_msi_installed_operator(
            project,
            &scenario.scenario_id,
            run_id,
            contract,
        );
    }
    if scenario.is_current_user_capture() {
        let root = scenario
            .capture_root_relative_path
            .as_deref()
            .ok_or(aiw_provider_wsb::ScenarioCompileError::InvalidCompiledProfile)?;
        return aiw_provider_wsb::compile_current_user_msi_capture(
            project,
            &scenario.scenario_id,
            root,
        );
    }
    let (reviewed, root) = scenario
        .reviewed_entry_point
        .as_ref()
        .zip(scenario.capture_root_relative_path.as_deref())
        .ok_or(aiw_provider_wsb::ScenarioCompileError::InvalidCompiledProfile)?;
    aiw_provider_wsb::compile_reviewed_msi_capture(
        project,
        &scenario.scenario_id,
        run_id,
        reviewed,
        root,
    )
}

#[cfg(windows)]
pub struct WsbCurrentUserMsiCapturePreparationInput<'a> {
    pub import_receipt: &'a aiw_probe::ApplicationFileImportReceipt,
    pub scenario_id: &'a str,
    pub capture_root_relative_path: &'a str,
}

#[cfg(windows)]
pub struct WsbMachineX86MsiCapturePreparationInput<'a> {
    pub import_receipt: &'a aiw_probe::ApplicationFileImportReceipt,
    pub scenario_id: &'a str,
    pub capture_root_relative_path: &'a str,
}

#[cfg(windows)]
pub struct WsbCurrentUserX86MsiCapturePreparationInput<'a> {
    pub import_receipt: &'a aiw_probe::ApplicationFileImportReceipt,
    pub scenario_id: &'a str,
    pub capture_root_relative_path: &'a str,
}

#[cfg(windows)]
enum MsiCaptureProfile<'a> {
    ReviewedMachine(&'a str),
    MachineX86(&'a str),
    CurrentUserX86(&'a str),
    CurrentUser(&'a str),
    CurrentUserInstalledOperator(&'a aiw_provider_wsb::CurrentUserMsiInstalledOperatorContract),
}

#[cfg(windows)]
pub struct WsbBambuPreparationInput<'a> {
    pub import_receipt: &'a aiw_probe::ApplicationFileImportReceipt,
    pub scenario_id: &'a str,
}

#[cfg(windows)]
enum WsbPreparationApplicationInput<'a> {
    Msi(WsbMsiPreparationInput<'a>, Option<MsiCaptureProfile<'a>>),
    Bambu(WsbBambuPreparationInput<'a>),
}

#[cfg(windows)]
enum PreparedApplicationScenario {
    Msi(Box<aiw_provider_wsb::CompiledMsiScenario>),
    Bambu(Box<aiw_provider_wsb::CompiledBambuExportScenario>),
}

fn validate_msi_installer_extent(
    scenario: &aiw_provider_wsb::CompiledMsiScenario,
    size_bytes: u64,
) -> Result<(), WsbPreparationError> {
    let limit = scenario.max_installer_bytes();
    if !(1..=limit).contains(&size_bytes) {
        return Err(WsbPreparationError::Contract(format!(
            "MSI installer size is {size_bytes} bytes. The permitted range for this scenario is 1 to {limit} bytes."
        )));
    }
    Ok(())
}

#[cfg(windows)]
pub fn prepare_windows_sandbox_msi_bundle(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    created_at: &str,
    msi: WsbMsiPreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        run_id,
        created_at,
        Some(WsbPreparationApplicationInput::Msi(msi, None)),
    )
}

#[cfg(windows)]
pub fn prepare_windows_sandbox_msi_capture(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    created_at: &str,
    input: WsbMsiCapturePreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        run_id,
        created_at,
        Some(WsbPreparationApplicationInput::Msi(
            WsbMsiPreparationInput {
                import_receipt: input.import_receipt,
                scenario_id: input.scenario_id,
                reviewed_entry_point: Some(input.reviewed_entry_point),
                document_input: None,
                launch_profile: None,
            },
            Some(MsiCaptureProfile::ReviewedMachine(
                input.capture_root_relative_path,
            )),
        )),
    )
}

#[cfg(windows)]
pub fn prepare_windows_sandbox_current_user_msi_capture(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    created_at: &str,
    input: WsbCurrentUserMsiCapturePreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        run_id,
        created_at,
        Some(WsbPreparationApplicationInput::Msi(
            WsbMsiPreparationInput {
                import_receipt: input.import_receipt,
                scenario_id: input.scenario_id,
                reviewed_entry_point: None,
                document_input: None,
                launch_profile: None,
            },
            Some(MsiCaptureProfile::CurrentUser(
                input.capture_root_relative_path,
            )),
        )),
    )
}

#[cfg(windows)]
pub fn prepare_windows_sandbox_machine_x86_msi_capture(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    created_at: &str,
    input: WsbMachineX86MsiCapturePreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        run_id,
        created_at,
        Some(WsbPreparationApplicationInput::Msi(
            WsbMsiPreparationInput {
                import_receipt: input.import_receipt,
                scenario_id: input.scenario_id,
                reviewed_entry_point: None,
                document_input: None,
                launch_profile: None,
            },
            Some(MsiCaptureProfile::MachineX86(
                input.capture_root_relative_path,
            )),
        )),
    )
}

#[cfg(windows)]
pub fn prepare_windows_sandbox_current_user_x86_msi_capture(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    created_at: &str,
    input: WsbCurrentUserX86MsiCapturePreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        run_id,
        created_at,
        Some(WsbPreparationApplicationInput::Msi(
            WsbMsiPreparationInput {
                import_receipt: input.import_receipt,
                scenario_id: input.scenario_id,
                reviewed_entry_point: None,
                document_input: None,
                launch_profile: None,
            },
            Some(MsiCaptureProfile::CurrentUserX86(
                input.capture_root_relative_path,
            )),
        )),
    )
}
/// Exact protected import authority plus held local bytes, measured read-only.
/// The MSI API reads the pathname under the retained immutable file/parent
/// handle checks; nothing is installed or executed during inspection.
#[cfg(windows)]
pub(crate) fn read_bound_msi_template(
    receipt: &aiw_probe::ApplicationFileImportReceipt,
    intake: &aiw_windows_platform::HeldVerifiedApplicationFileImport,
) -> Result<String, WsbPreparationError> {
    intake
        .revalidate()
        .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    let held =
        aiw_windows_platform::HeldApplicationFile::open(Path::new(&receipt.payload.final_path))
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    if receipt.source_kind != aiw_probe::ApplicationInspectionKind::Msi
        || held.observation().identity != receipt.payload
        || held.observation().sha256 != receipt.sha256
        || held.observation().size_bytes != receipt.size_bytes
    {
        return Err(WsbPreparationError::Contract(
            "imported MSI template source differs".into(),
        ));
    }
    let value =
        aiw_windows_platform::read_msi_template(&held).map_err(WsbPreparationError::Contract)?;
    held.revalidate()
        .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    intake
        .revalidate()
        .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    Ok(value)
}

#[cfg(windows)]
pub(crate) fn verify_intel_msi_template(
    msi: &WsbMsiApplication,
    staged: &aiw_windows_platform::HeldApplicationFile,
) -> Result<(), WsbPreparationError> {
    if let Some(contract) = msi.scenario.intel_package_contract() {
        let intake =
            aiw_windows_platform::open_verified_application_file_import(&msi.import_receipt)
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        let original = read_bound_msi_template(&msi.import_receipt, &intake)?;
        let actual = aiw_windows_platform::read_msi_template(staged)
            .map_err(WsbPreparationError::Contract)?;
        if original != contract.package_template
            || actual != contract.package_template
            || staged.observation().identity != msi.staged_identity
            || staged.observation().sha256 != msi.staged_payload.sha256
            || staged.observation().size_bytes != msi.staged_payload.size_bytes
        {
            return Err(WsbPreparationError::Contract(
                "MSI Intel package template or held staged bytes differ from reviewed capture"
                    .into(),
            ));
        }
        staged
            .revalidate()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        intake
            .revalidate()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    }
    Ok(())
}
/// Only the retained-capture verifier may call this fresh installed-use profile.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_current_user_msi_installed_operator(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    created_at: &str,
    import_receipt: &aiw_probe::ApplicationFileImportReceipt,
    scenario_id: &str,
    contract: &aiw_provider_wsb::CurrentUserMsiInstalledOperatorContract,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        run_id,
        created_at,
        Some(WsbPreparationApplicationInput::Msi(
            WsbMsiPreparationInput {
                import_receipt,
                scenario_id,
                reviewed_entry_point: None,
                document_input: None,
                launch_profile: None,
            },
            Some(MsiCaptureProfile::CurrentUserInstalledOperator(contract)),
        )),
    )
}

#[cfg(windows)]
pub fn prepare_windows_sandbox_bambu_bundle(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    created_at: &str,
    bambu: WsbBambuPreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_bundle(
        run_id,
        project,
        guest_agent_source,
        expected_guest_agent_sha256,
        workspace_parent,
        run_id,
        created_at,
        Some(WsbPreparationApplicationInput::Bambu(bambu)),
    )
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn prepare_bundle(
    run_id: &str,
    project: &Project,
    guest_agent_source: &Path,
    expected_guest_agent_sha256: &str,
    workspace_parent: &Path,
    workspace_leaf: &str,
    created_at: &str,
    application_input: Option<WsbPreparationApplicationInput<'_>>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    use aiw_windows_platform::{
        HeldRunWorkspace, WorkspaceError, assess_windows_sandbox_with_issue,
    };

    validate_request_contract(run_id, project, created_at)?;
    let profile_validation = match &application_input {
        Some(WsbPreparationApplicationInput::Msi(input, _)) => input
            .launch_profile
            .map(|(profile, expected)| crate::launch_profile::reverify_profile(profile, expected))
            .transpose()
            .map_err(WsbPreparationError::Contract)?,
        _ => None,
    };
    let operator_input = matches!(&application_input, Some(WsbPreparationApplicationInput::Msi(input,_)) if input.reviewed_entry_point.is_some());
    let held_document_input = match &application_input {
        Some(WsbPreparationApplicationInput::Msi(input, _)) => input
            .document_input
            .map(|path| open_auxiliary_input(path, operator_input))
            .transpose()?,
        _ => None,
    };
    let mut held_application = match &application_input {
        Some(WsbPreparationApplicationInput::Msi(input, capture_root)) => {
            let intake =
                aiw_windows_platform::open_verified_application_file_import(input.import_receipt)
                    .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
            let scenario = if let Some(MsiCaptureProfile::MachineX86(root) | MsiCaptureProfile::CurrentUserX86(root)) = capture_root {
                if input.reviewed_entry_point.is_some() || input.launch_profile.is_some() || input.document_input.is_some() {
                    return Err(WsbPreparationError::Contract("Direct Intel MSI capture accepts no prior selection, launch or auxiliary options.".into()));
                }
                let contract = aiw_provider_wsb::MachineX86MsiCaptureContract {
                    root_relative_path: (*root).into(),
                    installer_architecture: aiw_schema::ApplicationArchitecture::X86,
                    package_template: read_bound_msi_template(input.import_receipt, &intake)?,
                };
                if matches!(capture_root, Some(MsiCaptureProfile::CurrentUserX86(_))) {
                    aiw_provider_wsb::compile_current_user_x86_msi_capture(project, input.scenario_id, &contract)
                } else {
                    aiw_provider_wsb::compile_machine_x86_msi_capture(project, input.scenario_id, &contract)
                }
            } else if let Some(MsiCaptureProfile::CurrentUserInstalledOperator(contract)) = capture_root {
                if input.reviewed_entry_point.is_some() || input.launch_profile.is_some() || input.document_input.is_some() {
                    return Err(WsbPreparationError::Contract("Current-user installed use accepts no legacy selection, profile or auxiliary options.".into()));
                }
                aiw_provider_wsb::compile_current_user_msi_installed_operator(
                    project, input.scenario_id, run_id, contract,
                )
            } else if let Some(MsiCaptureProfile::CurrentUser(root)) = capture_root {
                if input.reviewed_entry_point.is_some() || input.launch_profile.is_some() || input.document_input.is_some() {
                    return Err(WsbPreparationError::Contract("Current-user capture accepts no discovery selection, launch or auxiliary options.".into()));
                }
                aiw_provider_wsb::compile_current_user_msi_capture(project, input.scenario_id, root)
            } else if let Some(MsiCaptureProfile::ReviewedMachine(root)) = capture_root {
                let reviewed = input.reviewed_entry_point.ok_or_else(|| {
                    WsbPreparationError::Contract(
                        "capture requires reverified discovery selection".into(),
                    )
                })?;
                if input.launch_profile.is_some() || input.document_input.is_some() {
                    return Err(WsbPreparationError::Contract(
                        "capture cannot carry launch or auxiliary options".into(),
                    ));
                }
                aiw_provider_wsb::compile_reviewed_msi_capture(
                    project,
                    input.scenario_id,
                    run_id,
                    reviewed.selection(),
                    root,
                )
            } else if let Some(reviewed) = input.reviewed_entry_point {
                if input.launch_profile.is_some() {
                    return Err(WsbPreparationError::Contract(
                        "reviewed MSI launch does not accept legacy launch options".into(),
                    ));
                }
                aiw_provider_wsb::compile_reviewed_msi_launch(
                    project,
                    input.scenario_id,
                    run_id,
                    reviewed.selection(),
                )
            } else if let Some(document) = held_document_input.as_ref() {
                aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario_with_document(
                    project,
                    input.scenario_id,
                    &document.observation().sha256,
                    document.observation().size_bytes,
                )
            } else {
                aiw_provider_wsb::compile_imported_msi_scenario(project, input.scenario_id)
            }
            .map_err(|e| WsbPreparationError::Project(e.to_string()))?;
            match (
                scenario.staged_auxiliary_input(),
                held_document_input.as_ref(),
            ) {
                (None, None) => (),
                (Some(contract), Some(held))
                    if held.observation().sha256 == contract.sha256
                        && held.observation().size_bytes == contract.size_bytes => {}
                _ => {
                    return Err(WsbPreparationError::Contract(
                        "staged auxiliary input differs from reviewed contract".into(),
                    ));
                }
            }
            if input.import_receipt.source_kind != aiw_probe::ApplicationInspectionKind::Msi
                || input.import_receipt.sha256 != scenario.application_sha256
            {
                return Err(WsbPreparationError::Contract(
                    "MSI intake kind or SHA-256 differs from the scenario".to_owned(),
                ));
            }
            validate_msi_installer_extent(&scenario, input.import_receipt.size_bytes)?;
            Some((intake, PreparedApplicationScenario::Msi(Box::new(scenario))))
        }
        Some(WsbPreparationApplicationInput::Bambu(input)) => {
            let scenario =
                aiw_provider_wsb::compile_bambu_studio_export_scenario(project, input.scenario_id)
                    .map_err(|e| WsbPreparationError::Project(e.to_string()))?;
            if input.import_receipt.source_kind != aiw_probe::ApplicationInspectionKind::Exe
                || input.import_receipt.sha256 != scenario.application_sha256
                || input.import_receipt.size_bytes > 512 * 1024 * 1024
            {
                return Err(WsbPreparationError::Contract(
                    "Bambu intake differs from scenario or exceeds size limit".to_owned(),
                ));
            }
            Some((
                aiw_windows_platform::open_verified_application_file_import(input.import_receipt)
                    .map_err(|e| WsbPreparationError::Contract(e.to_string()))?,
                PreparedApplicationScenario::Bambu(Box::new(scenario)),
            ))
        }
        None => None,
    };
    if workspace_leaf != run_id {
        return Err(WsbPreparationError::Contract(
            "workspace leaf must exactly match the run ID".to_owned(),
        ));
    }
    let mut held_guest_agent =
        open_guest_agent_source(guest_agent_source, expected_guest_agent_sha256)?;
    let (readiness, issue) = assess_windows_sandbox_with_issue();
    require_readiness(&readiness).map_err(|error| match (error, issue) {
        (WsbPreparationError::Readiness(_), Some(issue)) => {
            WsbPreparationError::ReadinessBlocked(issue)
        }
        (error, _) => error,
    })?;

    let workspace = match HeldRunWorkspace::create(workspace_parent, workspace_leaf) {
        Ok(value) => value,
        Err(WorkspaceError::PartialWorkspace { path, detail }) => {
            return Err(WsbPreparationError::WorkspacePreserved {
                workspace_path: path,
                detail,
            });
        }
        Err(error) => return Err(WsbPreparationError::Workspace(error.to_string())),
    };
    let workspace_path = workspace.root_path().to_string_lossy().into_owned();
    let result: Result<PreparedWsbArtifacts, WsbPreparationError> = (|| {
        workspace
            .revalidate()
            .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
        ensure_empty_directory(&workspace.output_path())?;
        require_tools_allowlist(&workspace.tools_path())?;
        let (_held_agent, guest_agent) = stage_guest_agent(&mut held_guest_agent, &workspace)?;
        let auxiliary_leaf = if held_document_input.is_some() {
            Some(if operator_input {
                aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE
            } else {
                "document-input.txt"
            })
        } else {
            None
        };
        let staged_document =
            if let (Some(document), Some(leaf)) = (&held_document_input, auxiliary_leaf) {
                Some(stage_auxiliary_input(
                    document,
                    &workspace,
                    leaf,
                    operator_input,
                )?)
            } else {
                None
            };
        require_profile_tools_allowlist(
            &workspace.tools_path(),
            None, // The installer is staged only after the base preparation is built.
            auxiliary_leaf,
        )?;
        let mut artifacts = build_wsb_preparation(
            run_id,
            project,
            &readiness,
            workspace.evidence(),
            &guest_agent,
            created_at,
        )?;
        let held_staged_application = if let Some((held, scenario)) = &mut held_application {
            let (file_name, expected_receipt) = match (&application_input, &*scenario) {
                (
                    Some(WsbPreparationApplicationInput::Msi(input, _)),
                    PreparedApplicationScenario::Msi(_),
                ) => (MSI_FILE, input.import_receipt),
                (
                    Some(WsbPreparationApplicationInput::Bambu(input)),
                    PreparedApplicationScenario::Bambu(_),
                ) => (BAMBU_FILE, input.import_receipt),
                _ => {
                    return Err(WsbPreparationError::Contract(
                        "application preparation input changed during staging".to_owned(),
                    ));
                }
            };
            let created = workspace
                .create_tools_file_new(file_name)
                .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
            let staged = held
                .copy_to(created)
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
            let staged_identity = staged.identity().clone();
            drop(staged);
            let staged = workspace
                .reopen_tools_file_readonly(file_name)
                .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
            let observed = aiw_windows_platform::HeldApplicationFile::open(staged.final_path())
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
            if staged.identity() != &staged_identity
                || observed.observation().identity != staged_identity
                || observed.observation().sha256 != expected_receipt.sha256
                || observed.observation().size_bytes != expected_receipt.size_bytes
            {
                return Err(WsbPreparationError::Contract(
                    "staged application drifted during readonly reopen".to_owned(),
                ));
            }
            match scenario {
                PreparedApplicationScenario::Msi(scenario) => {
                    let binding = WsbMsiApplication {
                        launch_profile: match &application_input {
                            Some(WsbPreparationApplicationInput::Msi(input, _)) => {
                                input.launch_profile.map(|(profile, _)| profile.clone())
                            }
                            _ => None,
                        },
                        required_observations: (scenario.interactive_session_seconds.is_none()
                            && !scenario.uses_generic_installer())
                        .then_some(aiw_provider_wsb::MsiRequiredObservations::StandardUserAclV1),
                        import_receipt: expected_receipt.clone(),
                        import_receipt_sha256: held.verification().receipt_sha256.clone(),
                        scenario: scenario.as_ref().clone(),
                        scenario_sha256: canonical_hash(scenario)?,
                        staged_payload: BinaryIdentity {
                            canonical_path: provider_path(&staged.final_path().to_string_lossy()),
                            sha256: expected_receipt.sha256.clone(),
                            size_bytes: expected_receipt.size_bytes,
                            version: None,
                            signature_status: ReadinessState::Unknown,
                        },
                        staged_identity: staged.identity().clone(),
                        staged_document: staged_document.clone(),
                    };
                    verify_intel_msi_template(&binding, &observed)?;
                    artifacts = build_wsb_msi_preparation(
                        run_id,
                        project,
                        &readiness,
                        workspace.evidence(),
                        &guest_agent,
                        created_at,
                        binding,
                    )?;
                    if let Some(comparison) = &profile_validation {
                        let profile = artifacts
                            .receipt
                            .msi
                            .as_ref()
                            .and_then(|msi| msi.launch_profile.as_ref())
                            .ok_or_else(|| {
                                WsbPreparationError::Contract(
                                    "validated launch profile missing".into(),
                                )
                            })?;
                        crate::launch_profile::match_preparation(
                            &profile.profile,
                            &comparison.replay.recorded_execution,
                            &artifacts,
                        )
                        .map_err(WsbPreparationError::Contract)?;
                    }
                }
                PreparedApplicationScenario::Bambu(scenario) => {
                    let binding = WsbBambuApplication {
                        import_receipt: expected_receipt.clone(),
                        import_receipt_sha256: held.verification().receipt_sha256.clone(),
                        scenario: scenario.as_ref().clone(),
                        scenario_sha256: canonical_hash(scenario)?,
                        staged_payload: BinaryIdentity {
                            canonical_path: provider_path(&staged.final_path().to_string_lossy()),
                            sha256: expected_receipt.sha256.clone(),
                            size_bytes: expected_receipt.size_bytes,
                            version: None,
                            signature_status: ReadinessState::Unknown,
                        },
                        staged_identity: staged.identity().clone(),
                    };
                    artifacts = build_wsb_bambu_preparation(
                        run_id,
                        project,
                        &readiness,
                        workspace.evidence(),
                        &guest_agent,
                        created_at,
                        binding,
                    )?;
                }
            }
            Some((staged, observed))
        } else {
            None
        };
        workspace
            .revalidate()
            .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
        ensure_empty_directory(&workspace.output_path())?;
        let staged = stage_bundle(&workspace, &artifacts)?;
        workspace
            .revalidate()
            .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
        ensure_empty_directory(&workspace.output_path())?;
        require_profile_tools_allowlist(
            &workspace.tools_path(),
            application_file_name(&artifacts.receipt),
            document_file_name(&artifacts.receipt),
        )?;
        require_workspace_allowlist(workspace.root_path(), PreparationWorkspaceState::Building)?;
        if let Some((held, _)) = &mut held_application {
            held.revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        if let Some(document) = &held_document_input {
            document
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        if let Some((file, observed)) = &held_staged_application {
            file.revalidate()
                .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
            observed
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        complete_bundle(&workspace, &artifacts, staged)?;
        Ok(artifacts)
    })();
    result.map_err(|error| WsbPreparationError::WorkspacePreserved {
        workspace_path,
        detail: error.to_string(),
    })
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum PreparationWorkspaceState {
    Building,
    Prepared,
    Imported,
    Revoking,
}

#[cfg(windows)]
pub(crate) struct HeldVerifiedWsbPreparation {
    pub(crate) artifacts: PreparedWsbArtifacts,
    receipt_file: std::fs::File,
    run_plan_file: std::fs::File,
    wsb_plan_file: std::fs::File,
    _held_agent: HeldGuestAgentSource,
    held_application: Option<(
        aiw_windows_platform::BoundWorkspaceFile,
        aiw_windows_platform::HeldApplicationFile,
        aiw_windows_platform::HeldVerifiedApplicationFileImport,
    )>,
    held_controls: paired::HeldControlFiles,
    held_document: Option<(
        aiw_windows_platform::BoundWorkspaceFile,
        aiw_windows_platform::HeldApplicationFile,
    )>,
    held_assessment: Option<application_assessment::HeldApplicationAssessmentFiles>,
    held_mapped_intake: Option<application_assessment::HeldAssessmentIntake>,
    held_exe_capture_intake: Option<exe_capture_intake::HeldExeCaptureIntake>,
    workspace: aiw_windows_platform::HeldRunWorkspace,
}

#[cfg(windows)]
impl HeldVerifiedWsbPreparation {
    pub(crate) fn workspace(&self) -> &aiw_windows_platform::HeldRunWorkspace {
        &self.workspace
    }

    fn revalidate(&mut self, state: PreparationWorkspaceState) -> Result<(), WsbPreparationError> {
        self.workspace
            .revalidate()
            .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
        ensure_empty_directory(&self.workspace.output_path())?;
        paired::require_receipt_tools(&self.workspace.tools_path(), &self.artifacts.receipt)?;
        if let Some(intake) = &self.held_mapped_intake {
            intake.revalidate()?;
        }
        if let Some(intake) = &self.held_exe_capture_intake {
            intake.revalidate()?;
        }
        if let Some(assessment) = &self.held_assessment {
            assessment.revalidate()?;
        }
        for (file, observed) in &self.held_controls {
            file.revalidate()
                .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
            observed
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        if let Some((file, observed, intake)) = &self.held_application {
            intake
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
            file.revalidate()
                .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
            observed
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        if let Some((file, observed)) = &self.held_document {
            file.revalidate()
                .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
            observed
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        require_workspace_for_receipt(self.workspace.root_path(), state, &self.artifacts.receipt)?;
        let receipt = read_preparation_receipt(&self.receipt_file)?;
        let run_plan: RunPlan = read_json_bounded(&mut self.run_plan_file)?;
        let wsb_plan: WindowsSandboxPlan = read_json_bounded(&mut self.wsb_plan_file)?;
        if receipt != self.artifacts.receipt
            || run_plan != self.artifacts.run_plan
            || wsb_plan != self.artifacts.wsb_plan
        {
            return Err(WsbPreparationError::Persistence(
                "held preparation artifacts changed during verification".to_owned(),
            ));
        }
        if matches!(
            state,
            PreparationWorkspaceState::Imported | PreparationWorkspaceState::Revoking
        ) {
            require_importable_runs_allowlist(
                self.workspace.root_path(),
                &self.artifacts.receipt.run_id,
                &self.artifacts.receipt.run_plan_sha256,
            )?;
        }
        self.artifacts.validate()
    }

    pub(crate) fn revalidate_imported(&mut self) -> Result<(), WsbPreparationError> {
        self.revalidate(PreparationWorkspaceState::Imported)
    }

    pub(crate) fn revalidate_revoking(&mut self) -> Result<(), WsbPreparationError> {
        self.revalidate(PreparationWorkspaceState::Revoking)
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProviderInspectionMode {
    LegacyByProfile,
    StaticOnly,
    PairedStaticOnly,
    SevenZipStaticOnly,
}

#[cfg(windows)]
trait PreparationProviderInspector {
    fn static_identity(&self) -> Result<aiw_probe::WindowsSandboxStaticIdentity, String>;
    fn runtime_readiness(&self) -> WindowsSandboxReadiness;
}
#[cfg(windows)]
struct NativePreparationProviderInspector;
#[cfg(windows)]
impl PreparationProviderInspector for NativePreparationProviderInspector {
    fn static_identity(&self) -> Result<aiw_probe::WindowsSandboxStaticIdentity, String> {
        aiw_windows_platform::inspect_windows_sandbox_static()
    }
    fn runtime_readiness(&self) -> WindowsSandboxReadiness {
        aiw_windows_platform::assess_windows_sandbox()
    }
}

#[cfg(windows)]
pub(crate) fn open_verified_windows_sandbox_preparation(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
    allow_imported: bool,
    allow_revoking: bool,
) -> Result<HeldVerifiedWsbPreparation, WsbPreparationError> {
    open_verified_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        allow_imported,
        allow_revoking,
        ProviderInspectionMode::LegacyByProfile,
        &NativePreparationProviderInspector,
    )
}
#[cfg(windows)]
pub(crate) fn open_preparation_for_start(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
) -> Result<HeldVerifiedWsbPreparation, WsbPreparationError> {
    open_verified_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        true,
        false,
        ProviderInspectionMode::StaticOnly,
        &NativePreparationProviderInspector,
    )
}
#[cfg(windows)]
fn open_verified_preparation_with_inspector(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
    allow_imported: bool,
    allow_revoking: bool,
    mode: ProviderInspectionMode,
    inspector: &dyn PreparationProviderInspector,
) -> Result<HeldVerifiedWsbPreparation, WsbPreparationError> {
    use aiw_windows_platform::HeldRunWorkspace;

    let (receipt_file, receipt) = open_preparation_receipt(workspace_root)?;
    receipt.validate()?;
    if mode == ProviderInspectionMode::PairedStaticOnly && receipt.paired_controls.is_none() {
        return Err(WsbPreparationError::Contract(
            "This operation requires the fixed paired profile".into(),
        ));
    }
    if mode == ProviderInspectionMode::SevenZipStaticOnly && receipt.seven_zip.is_none() {
        return Err(WsbPreparationError::Contract(
            "This operation requires the fixed 7-Zip assessment profile".into(),
        ));
    }
    if allow_revoking
        && (receipt.msi.is_some()
            || receipt.bambu.is_some()
            || receipt.paired_controls.is_some()
            || receipt.seven_zip.is_some()
            || receipt.application_assessment.is_some()
            || receipt.portable_operator_session.is_some()
            || receipt.exe_install_capture.is_some())
    {
        return Err(WsbPreparationError::Contract(
            "discard requires the fixed golden-probe workspace shape".to_owned(),
        ));
    }
    require_hash(expected_guest_agent_sha256).map_err(|_| {
        WsbPreparationError::GuestAgent(
            "expected guest-agent identity is not lowercase SHA-256".to_owned(),
        )
    })?;
    if receipt.guest_agent.sha256 != expected_guest_agent_sha256 {
        return Err(WsbPreparationError::GuestAgent(
            "receipt guest-agent identity differs from the independently expected hash".to_owned(),
        ));
    }
    if normalized_windows_path(&workspace_root.to_string_lossy())
        != normalized_windows_path(&receipt.workspace.root.final_path)
    {
        return Err(WsbPreparationError::Workspace(
            "supplied workspace does not match the receipt-bound root".to_owned(),
        ));
    }
    validate_request_contract(&receipt.run_id, project, &receipt.created_at)?;
    if project_revision_hash(project)
        .map_err(|error| WsbPreparationError::Project(error.to_string()))?
        != receipt.project_revision_sha256
    {
        return Err(WsbPreparationError::Project(
            "project revision differs from the preparation receipt".to_owned(),
        ));
    }
    if receipt.project_id != project.metadata.name {
        return Err(WsbPreparationError::Project(
            "project identity differs from the preparation receipt".to_owned(),
        ));
    }
    let workspace = HeldRunWorkspace::reopen_bound(&receipt.workspace)
        .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
    workspace
        .revalidate()
        .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
    ensure_empty_directory(&workspace.output_path())?;
    paired::require_receipt_tools(&workspace.tools_path(), &receipt)?;
    let held_controls = paired::open_control_files(&workspace, &receipt)?;
    let state = if workspace.root_path().join("runs").exists() {
        if !allow_imported {
            return Err(WsbPreparationError::Contract(
                "preparation has already entered authoritative run state".to_owned(),
            ));
        }
        if allow_revoking {
            PreparationWorkspaceState::Revoking
        } else {
            PreparationWorkspaceState::Imported
        }
    } else {
        PreparationWorkspaceState::Prepared
    };
    require_workspace_for_receipt(workspace.root_path(), state, &receipt)?;

    let mut run_plan_file = open_bundle_file(&workspace.root_path().join(RUN_PLAN_FILE))?;
    let mut wsb_plan_file = open_bundle_file(&workspace.root_path().join(WSB_PLAN_FILE))?;
    let run_plan: RunPlan = read_json_bounded(&mut run_plan_file)?;
    let wsb_plan: WindowsSandboxPlan = read_json_bounded(&mut wsb_plan_file)?;
    let agent_path = workspace.tools_path().join(GUEST_AGENT_FILE);
    let held_agent = open_guest_agent_source(&agent_path, expected_guest_agent_sha256)?;
    if held_agent.size_bytes != receipt.guest_agent.size_bytes {
        return Err(WsbPreparationError::GuestAgent(
            "staged guest-agent size differs from the preparation receipt".to_owned(),
        ));
    }
    let held_application = if let Some((
        import_receipt,
        scenario_matches_project,
        staged_identity,
        staged_payload,
        file_name,
    )) = receipt
        .msi
        .as_ref()
        .map(|msi| {
            let compiled = if msi.scenario.is_capture()
                || msi.scenario.is_current_user_installed_operator()
            {
                recompile_msi_subtree_operation(&msi.scenario, project, &receipt.run_id)
            } else if msi.scenario.reviewed_entry_point.is_some() {
                msi.scenario
                    .recompile_reviewed_launch(project, &receipt.run_id)
            } else if let Some(document) = &msi.staged_document {
                aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario_with_document(
                    project,
                    &msi.scenario.scenario_id,
                    &document.staged_payload.sha256,
                    document.staged_payload.size_bytes,
                )
            } else {
                aiw_provider_wsb::compile_imported_msi_scenario(project, &msi.scenario.scenario_id)
            };
            (
                &msi.import_receipt,
                compiled
                    .map(|compiled| compiled == msi.scenario)
                    .map_err(|error| WsbPreparationError::Project(error.to_string())),
                &msi.staged_identity,
                &msi.staged_payload,
                MSI_FILE,
            )
        })
        .or_else(|| {
            receipt.bambu.as_ref().map(|bambu| {
                (
                    &bambu.import_receipt,
                    aiw_provider_wsb::compile_bambu_studio_export_scenario(
                        project,
                        &bambu.scenario.scenario_id,
                    )
                    .map(|compiled| compiled == bambu.scenario)
                    .map_err(|error| WsbPreparationError::Project(error.to_string())),
                    &bambu.staged_identity,
                    &bambu.staged_payload,
                    BAMBU_FILE,
                )
            })
        })
        .or_else(|| {
            receipt.seven_zip.as_ref().map(|assessment| {
                (
                    &assessment.installer.import_receipt,
                    Ok(true),
                    &assessment.installer.staged_identity,
                    &assessment.installer.staged_payload,
                    sevenzip::SEVENZIP_INSTALLER_FILE,
                )
            })
        }) {
        let intake = aiw_windows_platform::open_verified_application_file_import(import_receipt)
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        if !scenario_matches_project? {
            return Err(WsbPreparationError::Project(
                "persisted application scenario differs from project".to_owned(),
            ));
        }
        let file = workspace
            .reopen_tools_file_readonly(file_name)
            .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
        let observed = aiw_windows_platform::HeldApplicationFile::open(file.final_path())
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        if file.identity() != staged_identity
            || observed.observation().identity != *staged_identity
            || observed.observation().sha256 != staged_payload.sha256
            || observed.observation().size_bytes != staged_payload.size_bytes
        {
            return Err(WsbPreparationError::Contract(
                "staged application identity or content drifted".to_owned(),
            ));
        }
        if let Some(msi) = &receipt.msi {
            verify_intel_msi_template(msi, &observed)?;
        }
        Some((file, observed, intake))
    } else {
        None
    };
    let held_document = if let Some(operator) = &receipt.portable_operator_session {
        portable_operator::open_staged_operator_artifact_input(&workspace, operator)?
    } else if let Some(document) = receipt.msi.as_ref().and_then(|msi| {
        msi.staged_document
            .as_ref()
            .zip(msi.scenario.staged_auxiliary_input())
    }) {
        let (document, contract) = document;
        let file = workspace
            .reopen_tools_file_readonly(contract.leaf)
            .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
        let observed = aiw_windows_platform::HeldApplicationFile::open(file.final_path())
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        if file.identity() != &document.staged_identity
            || observed.observation().identity != document.staged_identity
            || observed.observation().sha256 != document.staged_payload.sha256
            || observed.observation().size_bytes != document.staged_payload.size_bytes
        {
            return Err(WsbPreparationError::Contract(
                "staged interactive document identity or content drifted".to_owned(),
            ));
        }
        Some((file, observed))
    } else {
        None
    };
    let observed = PreparedWsbArtifacts {
        run_plan,
        wsb_plan,
        receipt,
    };
    observed.validate()?;
    if let Some(operator) = &observed.receipt.portable_operator_session {
        operator.validate_project(project)?;
    }
    if let Some(capture) = &observed.receipt.exe_install_capture {
        capture.validate_project(project)?;
    }
    if let Some(assessment) = &observed.receipt.application_assessment {
        assessment.validate_project(project)?;
    }
    if matches!(
        state,
        PreparationWorkspaceState::Imported | PreparationWorkspaceState::Revoking
    ) {
        require_importable_runs_allowlist(
            workspace.root_path(),
            &observed.receipt.run_id,
            &observed.receipt.run_plan_sha256,
        )?;
    }

    if mode != ProviderInspectionMode::LegacyByProfile
        || observed.receipt.paired_controls.is_some()
        || observed.receipt.seven_zip.is_some()
        || observed.receipt.application_assessment.is_some()
        || observed.receipt.portable_operator_session.is_some()
        || observed.receipt.exe_install_capture.is_some()
    {
        let identity = inspector
            .static_identity()
            .map_err(WsbPreparationError::Readiness)?;
        static_identity_matches_receipt(&observed.receipt, &identity)?;
    } else {
        let readiness = inspector.runtime_readiness();
        let trusted = require_readiness(&readiness)?;
        if trusted.provider != &observed.receipt.provider
            || trusted.package != &observed.receipt.provider_package
            || trusted.catalog != &observed.receipt.provider_catalog
            || trusted.file_identity != &observed.receipt.provider_file_identity
            || readiness.cli_protocol.as_ref() != Some(&observed.receipt.provider_protocol)
        {
            return Err(WsbPreparationError::Readiness(
                "provider identity drifted since preparation".to_owned(),
            ));
        }
    }
    let held_assessment = if observed.receipt.application_assessment.is_some() {
        Some(application_assessment::open_application_files(
            &workspace,
            &observed.receipt,
        )?)
    } else {
        None
    };
    let held_mapped_intake = observed
        .receipt
        .portable_operator_session
        .as_ref()
        .map(|operator| {
            let intake =
                application_assessment::HeldAssessmentIntake::open(&operator.intake_receipt)?;
            if operator.compiled.architecture == aiw_schema::ApplicationArchitecture::X86 {
                intake.require_operator_architecture(&operator.compiled)?;
            }
            Ok::<_, WsbPreparationError>(intake)
        })
        .transpose()?;
    let held_exe_capture_intake = observed
        .receipt
        .exe_install_capture
        .as_ref()
        .map(|capture| capture.open_intake(&workspace))
        .transpose()?;
    let mut held = HeldVerifiedWsbPreparation {
        artifacts: observed,
        receipt_file,
        run_plan_file,
        wsb_plan_file,
        _held_agent: held_agent,
        held_application,
        held_controls,
        held_document,
        held_assessment,
        held_mapped_intake,
        held_exe_capture_intake,
        workspace,
    };
    held.revalidate(state)?;
    Ok(held)
}

#[cfg(windows)]
pub fn verify_windows_sandbox_preparation(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    Ok(open_verified_windows_sandbox_preparation(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        false,
        false,
    )?
    .artifacts)
}

#[cfg(windows)]
pub fn import_windows_sandbox_preparation(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
    imported_at: &str,
) -> Result<WsbPlanningImportResult, WsbPreparationError> {
    import_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        imported_at,
        ProviderInspectionMode::LegacyByProfile,
        &NativePreparationProviderInspector,
    )
}
#[cfg(windows)]
pub fn import_windows_sandbox_paired_preparation(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
    imported_at: &str,
) -> Result<WsbPlanningImportResult, WsbPreparationError> {
    import_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        imported_at,
        ProviderInspectionMode::PairedStaticOnly,
        &NativePreparationProviderInspector,
    )
}
#[cfg(windows)]
pub fn verify_windows_sandbox_paired_preparation(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    Ok(open_verified_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        false,
        false,
        ProviderInspectionMode::PairedStaticOnly,
        &NativePreparationProviderInspector,
    )?
    .artifacts)
}

#[cfg(windows)]
pub fn import_windows_sandbox_sevenzip_preparation(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
    imported_at: &str,
) -> Result<WsbPlanningImportResult, WsbPreparationError> {
    import_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        imported_at,
        ProviderInspectionMode::SevenZipStaticOnly,
        &NativePreparationProviderInspector,
    )
}
#[cfg(windows)]
pub fn verify_windows_sandbox_sevenzip_preparation(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    Ok(open_verified_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        false,
        false,
        ProviderInspectionMode::SevenZipStaticOnly,
        &NativePreparationProviderInspector,
    )?
    .artifacts)
}

#[cfg(windows)]
fn import_preparation_with_inspector(
    workspace_root: &Path,
    project: &Project,
    expected_guest_agent_sha256: &str,
    imported_at: &str,
    mode: ProviderInspectionMode,
    inspector: &dyn PreparationProviderInspector,
) -> Result<WsbPlanningImportResult, WsbPreparationError> {
    if imported_at.is_empty() {
        return Err(WsbPreparationError::Contract(
            "planning import timestamp must not be empty".to_owned(),
        ));
    }
    let mut held = open_verified_preparation_with_inspector(
        workspace_root,
        project,
        expected_guest_agent_sha256,
        true,
        false,
        mode,
        inspector,
    )?;
    let run_id = held.artifacts.receipt.run_id.clone();
    let receipt = WsbPlanningImportReceipt {
        schema_version: if let Some(capture) = &held.artifacts.receipt.exe_install_capture {
            capture.import_schema()
        } else if held.artifacts.receipt.portable_operator_session.is_some() {
            aiw_orchestrator::WSB_PORTABLE_OPERATOR_IMPORT_SCHEMA
        } else if held.artifacts.receipt.application_assessment.is_some() {
            aiw_orchestrator::WSB_APPLICATION_ASSESSMENT_IMPORT_SCHEMA
        } else if held.artifacts.receipt.seven_zip.is_some() {
            aiw_orchestrator::WSB_SEVENZIP_IMPORT_SCHEMA
        } else if held.artifacts.receipt.paired_controls.is_some() {
            aiw_orchestrator::WSB_PAIRED_CONTROL_IMPORT_SCHEMA
        } else if held.artifacts.receipt.bambu.is_some() {
            aiw_orchestrator::WSB_BAMBU_PLANNING_IMPORT_RECEIPT_SCHEMA_VERSION
        } else if held
            .artifacts
            .receipt
            .msi
            .as_ref()
            .is_some_and(|msi| msi.scenario.is_intel_capture())
        {
            aiw_orchestrator::WSB_MACHINE_X86_MSI_CAPTURE_IMPORT_SCHEMA
        } else if held.artifacts.receipt.msi.is_some() {
            aiw_orchestrator::WSB_MSI_PLANNING_IMPORT_RECEIPT_SCHEMA_VERSION
        } else {
            aiw_orchestrator::WSB_PLANNING_IMPORT_RECEIPT_SCHEMA_VERSION
        }
        .to_owned(),
        run_id: run_id.clone(),
        imported_at: imported_at.to_owned(),
        status: WsbPlanningImportStatus::PendingApproval,
        project_revision_sha256: held.artifacts.receipt.project_revision_sha256.clone(),
        workspace_root: held.artifacts.receipt.workspace.root.final_path.clone(),
        workspace_identity_sha256: held.artifacts.receipt.workspace_identity_sha256.clone(),
        preparation_receipt_sha256: canonical_hash(&held.artifacts.receipt)?,
        run_plan_sha256: held.artifacts.receipt.run_plan_sha256.clone(),
        windows_sandbox_plan_sha256: held.artifacts.receipt.wsb_plan_sha256.clone(),
        guest_agent_sha256: held.artifacts.receipt.guest_agent.sha256.clone(),
        provider_sha256: held.artifacts.receipt.provider.sha256.clone(),
        run_root: held.artifacts.receipt.workspace.root.final_path.clone(),
        journal_sequence: 1,
        approval_present: false,
        provider_acquired: false,
        provider_mutated: false,
    };
    receipt
        .validate_for_plan(&held.artifacts.run_plan)
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    let layout = RunLayout::new(held.workspace.root_path(), &run_id)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    let disposition = layout
        .create_or_verify_pending_wsb_import_bound(
            &held.workspace,
            &held.artifacts.run_plan,
            &receipt,
        )
        .map_err(|error| WsbPreparationError::Persistence(format!("{error}: {}", error.detail)))?;
    require_imported_runs_allowlist(held.workspace.root_path(), &run_id)?;
    held.revalidate(PreparationWorkspaceState::Imported)?;
    if layout
        .read_plan()
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
        != held.artifacts.run_plan
        || !matches!(
            layout
                .status()
                .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?,
            RecoveryStatus::PendingApproval {
                last_sequence: 1,
                ..
            }
        )
        || layout.approval_path().exists()
        || layout.cancellation_path().exists()
        || layout.result_path().exists()
        || layout.run_dir().join("wsb-session-transaction").exists()
    {
        return Err(WsbPreparationError::Contract(
            "imported run is not the pristine pending-approval state".to_owned(),
        ));
    }
    let result = WsbPlanningImportResult {
        schema_version: WSB_PLANNING_IMPORT_RESULT_SCHEMA_VERSION.to_owned(),
        run_id,
        disposition: match disposition {
            PendingRunDisposition::Created => WsbPlanningImportDisposition::Imported,
            PendingRunDisposition::AlreadyPresent => WsbPlanningImportDisposition::AlreadyImported,
        },
        receipt,
    };
    result.validate()?;
    held.revalidate(PreparationWorkspaceState::Imported)?;
    Ok(result)
}

#[cfg(windows)]
fn stage_guest_agent(
    source: &mut HeldGuestAgentSource,
    workspace: &aiw_windows_platform::HeldRunWorkspace,
) -> Result<(std::fs::File, BinaryIdentity), WsbPreparationError> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const MAX_GUEST_AGENT_BYTES: u64 = 128 * 1024 * 1024;

    let created = workspace
        .create_tools_file_new(GUEST_AGENT_FILE)
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    let destination_canonical = created.final_path().to_owned();
    let mut destination = created.into_file();
    let mut source_digest = Sha256::new();
    let mut copied = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = source
            .file
            .read(&mut buffer)
            .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
        if count == 0 {
            break;
        }
        copied = copied.saturating_add(count as u64);
        if copied > MAX_GUEST_AGENT_BYTES {
            return Err(WsbPreparationError::GuestAgent(
                "source exceeded the guest-agent size bound while copying".to_owned(),
            ));
        }
        source_digest.update(&buffer[..count]);
        destination
            .write_all(&buffer[..count])
            .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    }
    if copied == 0 || copied != source.size_bytes {
        return Err(WsbPreparationError::GuestAgent(
            "source size drifted while staging".to_owned(),
        ));
    }
    destination
        .sync_all()
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    destination
        .seek(SeekFrom::Start(0))
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    let mut staged_digest = Sha256::new();
    loop {
        let count = destination
            .read(&mut buffer)
            .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
        if count == 0 {
            break;
        }
        staged_digest.update(&buffer[..count]);
    }
    let source_sha256 = hex::encode(source_digest.finalize());
    let staged_sha256 = hex::encode(staged_digest.finalize());
    if source_sha256 != source.sha256 || source_sha256 != staged_sha256 {
        return Err(WsbPreparationError::GuestAgent(
            "staged guest agent differs from the held source bytes".to_owned(),
        ));
    }
    let destination_metadata = destination
        .metadata()
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    if !destination_metadata.is_file()
        || destination_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || destination_metadata.len() != copied
    {
        return Err(WsbPreparationError::GuestAgent(
            "staged guest agent identity is not an ordinary fixed file".to_owned(),
        ));
    }
    Ok((
        destination,
        BinaryIdentity {
            canonical_path: provider_path(&destination_canonical.to_string_lossy()),
            sha256: staged_sha256,
            size_bytes: copied,
            version: None,
            signature_status: ReadinessState::Unknown,
        },
    ))
}

#[cfg(windows)]
/// Check the enrolled source identity before a caller publishes preparation inputs.
/// Bundle preparation independently reopens and verifies the file it stages.
pub fn preflight_windows_sandbox_guest_agent(
    source: &Path,
    expected_sha256: &str,
) -> Result<(), WsbPreparationError> {
    open_guest_agent_source(source, expected_sha256).map(drop)
}

#[cfg(windows)]
struct HeldGuestAgentSource {
    file: std::fs::File,
    size_bytes: u64,
    sha256: String,
}

#[cfg(windows)]
fn open_guest_agent_source(
    source_path: &Path,
    expected_sha256: &str,
) -> Result<HeldGuestAgentSource, WsbPreparationError> {
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const MAX_GUEST_AGENT_BYTES: u64 = 128 * 1024 * 1024;
    require_hash(expected_sha256).map_err(|_| {
        WsbPreparationError::GuestAgent(
            "expected guest-agent identity is not lowercase SHA-256".to_owned(),
        )
    })?;
    if !source_path.is_absolute() {
        return Err(WsbPreparationError::GuestAgent(
            "source must be an absolute path".to_owned(),
        ));
    }
    let supplied_metadata = std::fs::symlink_metadata(source_path)
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    if !supplied_metadata.is_file()
        || supplied_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || supplied_metadata.len() == 0
        || supplied_metadata.len() > MAX_GUEST_AGENT_BYTES
    {
        return Err(WsbPreparationError::GuestAgent(
            "source must be a bounded non-empty ordinary non-reparse file".to_owned(),
        ));
    }
    let canonical = source_path
        .canonicalize()
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    if normalized_windows_path(&source_path.to_string_lossy())
        != normalized_windows_path(&canonical.to_string_lossy())
    {
        return Err(WsbPreparationError::GuestAgent(
            "source must be supplied by its canonical path".to_owned(),
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&canonical)
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    let metadata = file
        .metadata()
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() == 0
        || metadata.len() > MAX_GUEST_AGENT_BYTES
    {
        return Err(WsbPreparationError::GuestAgent(
            "held source is not a bounded non-empty ordinary non-reparse file".to_owned(),
        ));
    }
    let mut digest = Sha256::new();
    let mut copied = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
        if count == 0 {
            break;
        }
        copied = copied.saturating_add(count as u64);
        if copied > MAX_GUEST_AGENT_BYTES {
            return Err(WsbPreparationError::GuestAgent(
                "held source exceeded the guest-agent size bound".to_owned(),
            ));
        }
        digest.update(&buffer[..count]);
    }
    let sha256 = hex::encode(digest.finalize());
    if copied != metadata.len() || sha256 != expected_sha256 {
        return Err(WsbPreparationError::GuestAgent(
            "held source does not match the expected guest-agent identity".to_owned(),
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|error| WsbPreparationError::GuestAgent(error.to_string()))?;
    Ok(HeldGuestAgentSource {
        file,
        size_bytes: copied,
        sha256,
    })
}

#[cfg(windows)]
fn open_auxiliary_input(
    source_path: &Path,
    operator: bool,
) -> Result<aiw_windows_platform::HeldApplicationFile, WsbPreparationError> {
    if operator {
        let held_path = aiw_windows_platform::hold_existing_fixed_file(source_path)
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        let held = aiw_windows_platform::HeldApplicationFile::open_bounded(
            held_path.path(),
            aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
        )
        .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        held_path
            .revalidate()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        // The read-only ancestry guard makes the initial open local and
        // non-reparse. Release directory leases before creating the protected
        // workspace, which may share this parent. HeldApplicationFile copies
        // and revalidates the same open file handle, never reopening by path.
        drop(held_path);
        return Ok(held);
    }
    if !source_path.is_absolute() {
        return Err(WsbPreparationError::Contract(
            "interactive document input must be an absolute path".to_owned(),
        ));
    }
    let metadata = std::fs::symlink_metadata(source_path)
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(WsbPreparationError::Contract(
            "interactive document input must be an ordinary file".to_owned(),
        ));
    }
    let canonical = source_path
        .canonicalize()
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    if normalized_windows_path(&source_path.to_string_lossy())
        != normalized_windows_path(&canonical.to_string_lossy())
    {
        return Err(WsbPreparationError::Contract(
            "interactive document input must be supplied by its canonical path".to_owned(),
        ));
    }
    let held = aiw_windows_platform::HeldApplicationFile::open_bounded(
        &canonical,
        aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES,
    )
    .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    if held.observation().size_bytes > aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES {
        return Err(WsbPreparationError::Contract(
            "interactive document input exceeds its fixed size bound".to_owned(),
        ));
    }
    let bytes = held
        .read_bounded(aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES)
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    validate_interactive_document_bytes(&bytes)?;
    if hex::encode(Sha256::digest(&bytes)) != held.observation().sha256 {
        return Err(WsbPreparationError::Contract(
            "interactive document input hash changed while it was read".to_owned(),
        ));
    }
    Ok(held)
}

#[cfg(windows)]
fn stage_auxiliary_input(
    source: &aiw_windows_platform::HeldApplicationFile,
    workspace: &aiw_windows_platform::HeldRunWorkspace,
    leaf: &str,
    operator: bool,
) -> Result<WsbStagedAuxiliaryInput, WsbPreparationError> {
    let created = workspace
        .create_tools_file_new(leaf)
        .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
    let mut destination = created.into_file();
    source
        .copy_to(&mut destination)
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    drop(destination);
    let staged = workspace
        .reopen_tools_file_readonly(leaf)
        .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
    let observed = aiw_windows_platform::HeldApplicationFile::open(staged.final_path())
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    let bound = if operator {
        aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES
    } else {
        aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES
    };
    let bytes = observed
        .read_bounded(bound)
        .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
    if !operator {
        validate_interactive_document_bytes(&bytes)?;
    }
    if observed.observation().sha256 != source.observation().sha256
        || observed.observation().size_bytes != source.observation().size_bytes
        || hex::encode(Sha256::digest(&bytes)) != source.observation().sha256
    {
        return Err(WsbPreparationError::Contract(
            "staged interactive document differs from the held source".to_owned(),
        ));
    }
    Ok(WsbStagedAuxiliaryInput {
        staged_payload: BinaryIdentity {
            canonical_path: provider_path(&staged.final_path().to_string_lossy()),
            sha256: observed.observation().sha256.clone(),
            size_bytes: observed.observation().size_bytes,
            version: None,
            signature_status: ReadinessState::Unknown,
        },
        staged_identity: staged.identity().clone(),
    })
}

#[cfg(windows)]
fn validate_interactive_document_bytes(bytes: &[u8]) -> Result<(), WsbPreparationError> {
    if bytes.len() as u64 > aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES
        || std::str::from_utf8(bytes).is_err()
        || bytes.contains(&0)
    {
        return Err(WsbPreparationError::Contract(
            "interactive document input must be bounded UTF-8 text without NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn ensure_empty_directory(path: &Path) -> Result<(), WsbPreparationError> {
    let mut entries = std::fs::read_dir(path)
        .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?;
    if entries.next().is_some() {
        return Err(WsbPreparationError::Workspace(
            "workspace output directory is not empty".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn require_tools_allowlist(path: &Path) -> Result<(), WsbPreparationError> {
    require_profile_tools_allowlist(path, None, None)
}

#[cfg(windows)]
fn application_file_name(receipt: &WsbPreparationReceipt) -> Option<&'static str> {
    if receipt.msi.is_some() {
        Some(MSI_FILE)
    } else if receipt.bambu.is_some() {
        Some(BAMBU_FILE)
    } else {
        None
    }
}

#[cfg(windows)]
fn document_file_name(receipt: &WsbPreparationReceipt) -> Option<&'static str> {
    receipt
        .msi
        .as_ref()
        .and_then(|msi| {
            msi.staged_document
                .as_ref()
                .zip(msi.scenario.staged_auxiliary_input())
        })
        .map(|(_, contract)| contract.leaf)
}

#[cfg(windows)]
fn require_profile_tools_allowlist(
    path: &Path,
    application_file: Option<&str>,
    document_file: Option<&str>,
) -> Result<(), WsbPreparationError> {
    let mut observed = std::fs::read_dir(path)
        .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?
        .map(|entry| {
            entry
                .map_err(|error| WsbPreparationError::Workspace(error.to_string()))?
                .file_name()
                .into_string()
                .map_err(|_| {
                    WsbPreparationError::Workspace("tools entry name is not Unicode".to_owned())
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    observed.sort();
    let mut expected = Vec::new();
    if application_file.is_some() || document_file.is_some() {
        expected.push(GUEST_AGENT_FILE);
    }
    if let Some(application_file) = application_file {
        expected.push(application_file);
    }
    if let Some(document_file) = document_file {
        expected.push(document_file);
    }
    expected.sort_unstable();
    let valid = if application_file.is_none() && document_file.is_none() {
        observed.is_empty() || observed == [GUEST_AGENT_FILE]
    } else {
        observed == expected
    };
    if !valid {
        return Err(WsbPreparationError::Workspace(
            "tools directory contains entries outside the fixed preparation allowlist".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
struct StagedPreparationFiles {
    run_plan: std::fs::File,
    wsb_plan: std::fs::File,
}

#[cfg(windows)]
fn stage_bundle(
    workspace: &aiw_windows_platform::HeldRunWorkspace,
    artifacts: &PreparedWsbArtifacts,
) -> Result<StagedPreparationFiles, WsbPreparationError> {
    let mut run_plan = write_json_new(
        workspace.create_root_file_new(RUN_PLAN_FILE),
        &artifacts.run_plan,
    )?;
    let mut wsb_plan = write_json_new(
        workspace.create_root_file_new(WSB_PLAN_FILE),
        &artifacts.wsb_plan,
    )?;
    let observed_run_plan: RunPlan = read_json_bounded(&mut run_plan)?;
    let observed_wsb_plan: WindowsSandboxPlan = read_json_bounded(&mut wsb_plan)?;
    if observed_run_plan != artifacts.run_plan || observed_wsb_plan != artifacts.wsb_plan {
        return Err(WsbPreparationError::Persistence(
            "held preparation plans differ from their intended contents".to_owned(),
        ));
    }
    Ok(StagedPreparationFiles { run_plan, wsb_plan })
}

#[cfg(windows)]
fn complete_bundle(
    workspace: &aiw_windows_platform::HeldRunWorkspace,
    artifacts: &PreparedWsbArtifacts,
    staged: StagedPreparationFiles,
) -> Result<(), WsbPreparationError> {
    require_workspace_for_receipt(
        workspace.root_path(),
        PreparationWorkspaceState::Building,
        &artifacts.receipt,
    )?;
    let _held_plans = staged;
    // This create-new, synced receipt is the final fallible publication step.
    // Any earlier error leaves no completeness marker; an interrupted final
    // write leaves an invalid receipt rather than a successful preparation.
    let _held_receipt = write_preparation_receipt_new(
        || workspace.create_root_file_new(RECEIPT_FILE),
        &artifacts.receipt,
    )?;
    Ok(())
}

#[cfg(windows)]
fn read_json_bounded<T: for<'de> Deserialize<'de>>(
    file: &mut std::fs::File,
) -> Result<T, WsbPreparationError> {
    let bytes = read_bundle_bytes(
        file,
        "bundle artifact",
        MAX_FIXED_PREPARATION_ARTIFACT_BYTES,
    )?;
    serde_json::from_slice(&bytes)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))
}

/// Open the bounded typed preparation receipt for read-only report routing.
/// This does not verify execution evidence, the project, or the agent pin.
/// Keep the returned file held until the selected existing report verifier
/// completes; never use this receipt alone to authorize export or execution.
#[cfg(windows)]
pub fn open_preparation_receipt(
    root: &Path,
) -> Result<(std::fs::File, WsbPreparationReceipt), WsbPreparationError> {
    let file = open_bundle_file(&root.join(RECEIPT_FILE))?;
    let receipt = read_preparation_receipt(&file)?;
    Ok((file, receipt))
}

#[cfg(windows)]
pub(crate) fn hold_matching_preparation_receipt(
    workspace: &aiw_windows_platform::HeldRunWorkspace,
    expected: &WsbPreparationReceipt,
) -> Result<aiw_windows_platform::BoundWorkspaceFile, WsbPreparationError> {
    let file = workspace
        .reopen_root_file_readonly(RECEIPT_FILE)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    if read_preparation_receipt(file.as_file())? != *expected {
        return Err(WsbPreparationError::Persistence(
            "bound preparation receipt differs from the initial receipt".to_owned(),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn read_preparation_receipt(
    file: &std::fs::File,
) -> Result<WsbPreparationReceipt, WsbPreparationError> {
    let bytes = read_bundle_bytes(file, RECEIPT_FILE, MAX_GENERIC_PREPARATION_RECEIPT_BYTES)?;
    let receipt = serde_json::from_slice(&bytes)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    check_artifact_extent(
        RECEIPT_FILE,
        bytes.len() as u64,
        preparation_receipt_limit(&receipt),
    )?;
    Ok(receipt)
}

#[cfg(windows)]
fn preparation_receipt_limit(receipt: &WsbPreparationReceipt) -> u64 {
    if receipt.portable_operator_session.is_some()
        && receipt.schema_version == portable_operator::PORTABLE_OPERATOR_PREPARATION_SCHEMA
    {
        return MAX_GENERIC_PREPARATION_RECEIPT_BYTES;
    }
    if receipt.application_assessment.is_some()
        && receipt.msi.is_none()
        && receipt.bambu.is_none()
        && receipt.paired_controls.is_none()
        && receipt.seven_zip.is_none()
        && matches!(
            receipt.schema_version.as_str(),
            application_assessment::APPLICATION_ASSESSMENT_PREPARATION_SCHEMA
                | application_assessment::HISTORICAL_APPLICATION_PREPARATION_V1
                | application_assessment::HISTORICAL_APPLICATION_PREPARATION_V2
                | application_assessment::HISTORICAL_APPLICATION_PREPARATION_V3
        )
    {
        MAX_GENERIC_PREPARATION_RECEIPT_BYTES
    } else {
        MAX_FIXED_PREPARATION_ARTIFACT_BYTES
    }
}

#[cfg(windows)]
fn check_artifact_extent(
    artifact: &str,
    size_bytes: u64,
    maximum_bytes: u64,
) -> Result<(), WsbPreparationError> {
    if size_bytes > maximum_bytes {
        return Err(WsbPreparationError::Persistence(format!(
            "{artifact} is {size_bytes} bytes and exceeds its {maximum_bytes}-byte bound"
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn read_bundle_bytes(
    mut file: &std::fs::File,
    artifact: &str,
    maximum_bytes: u64,
) -> Result<Vec<u8>, WsbPreparationError> {
    use std::io::{Read, Seek, SeekFrom};
    let metadata = file
        .metadata()
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    if !metadata.is_file() {
        return Err(WsbPreparationError::Persistence(
            "held bundle artifact is not an ordinary file".to_owned(),
        ));
    }
    check_artifact_extent(artifact, metadata.len(), maximum_bytes)?;
    file.seek(SeekFrom::Start(0))
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    let mut bytes = Vec::with_capacity((metadata.len() + 1) as usize);
    file.take(maximum_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    check_artifact_extent(artifact, bytes.len() as u64, maximum_bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(WsbPreparationError::Persistence(
            "held bundle artifact extent changed while reading".to_owned(),
        ));
    }
    Ok(bytes)
}

#[cfg(windows)]
fn open_bundle_file(path: &Path) -> Result<std::fs::File, WsbPreparationError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    let file = OpenOptions::new()
        .read(true)
        .share_mode(0x0000_0001)
        .custom_flags(0x0020_0000)
        .open(path)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    let metadata = file
        .metadata()
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    if !metadata.is_file() || metadata.file_attributes() & 0x0400 != 0 {
        return Err(WsbPreparationError::Persistence(
            "preparation artifact is not an ordinary non-reparse file".to_owned(),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn write_json_new(
    created: Result<
        aiw_windows_platform::CreatedWorkspaceFile,
        aiw_windows_platform::WorkspaceError,
    >,
    value: &impl Serialize,
) -> Result<std::fs::File, WsbPreparationError> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    bytes.push(b'\n');
    check_artifact_extent(
        "bundle artifact",
        bytes.len() as u64,
        MAX_FIXED_PREPARATION_ARTIFACT_BYTES,
    )?;
    write_bundle_bytes_new(created, &bytes)
}

#[cfg(windows)]
fn write_preparation_receipt_new(
    create: impl FnOnce() -> Result<
        aiw_windows_platform::CreatedWorkspaceFile,
        aiw_windows_platform::WorkspaceError,
    >,
    receipt: &WsbPreparationReceipt,
) -> Result<std::fs::File, WsbPreparationError> {
    let limit = preparation_receipt_limit(receipt);
    let mut bytes = if limit == MAX_GENERIC_PREPARATION_RECEIPT_BYTES {
        serde_json::to_vec(receipt)
    } else {
        serde_json::to_vec_pretty(receipt)
    }
    .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    bytes.push(b'\n');
    check_artifact_extent(RECEIPT_FILE, bytes.len() as u64, limit)?;
    write_bundle_bytes_new(create(), &bytes)
}

#[cfg(windows)]
fn write_bundle_bytes_new(
    created: Result<
        aiw_windows_platform::CreatedWorkspaceFile,
        aiw_windows_platform::WorkspaceError,
    >,
    bytes: &[u8],
) -> Result<std::fs::File, WsbPreparationError> {
    use std::io::Write;
    use std::os::windows::fs::MetadataExt;

    let mut file = created
        .map(aiw_windows_platform::CreatedWorkspaceFile::into_file)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    let metadata = file
        .metadata()
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    if !metadata.is_file() || metadata.file_attributes() & 0x0400 != 0 {
        return Err(WsbPreparationError::Persistence(
            "created bundle artifact is not an ordinary file".to_owned(),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn require_workspace_for_receipt(
    root: &Path,
    state: PreparationWorkspaceState,
    receipt: &WsbPreparationReceipt,
) -> Result<(), WsbPreparationError> {
    if receipt.exe_install_capture.is_some() {
        portable_operator::require_operator_workspace(
            root,
            state,
            &[exe_capture_intake::EXE_CAPTURE_STAGED_DIRECTORY],
        )
    } else if receipt.portable_operator_session.is_some() {
        portable_operator::require_operator_workspace(root, state, &[])
    } else if receipt.application_assessment.is_some() {
        application_assessment::require_application_workspace(root, state)
    } else {
        require_workspace_allowlist(root, state)
    }
}

#[cfg(windows)]
fn require_workspace_allowlist(
    root: &Path,
    state: PreparationWorkspaceState,
) -> Result<(), WsbPreparationError> {
    let mut expected = vec!["output", "plan.json", "tools", "wsb-plan.json"];
    if matches!(
        state,
        PreparationWorkspaceState::Prepared
            | PreparationWorkspaceState::Imported
            | PreparationWorkspaceState::Revoking
    ) {
        expected.push("preparation.json");
    }
    if matches!(
        state,
        PreparationWorkspaceState::Imported | PreparationWorkspaceState::Revoking
    ) {
        expected.push("runs");
    }
    expected.sort();
    let mut observed = std::fs::read_dir(root)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
        .map(|entry| {
            entry
                .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
                .file_name()
                .into_string()
                .map_err(|_| {
                    WsbPreparationError::Persistence(
                        "workspace entry name is not Unicode".to_owned(),
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    observed.sort();
    if observed != expected {
        return Err(WsbPreparationError::Persistence(
            "workspace contains entries outside the fixed preparation allowlist".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn require_imported_runs_allowlist(root: &Path, run_id: &str) -> Result<(), WsbPreparationError> {
    let runs = root.join("runs");
    require_non_reparse_directory(&runs)?;
    let mut entries = std::fs::read_dir(&runs)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
        .map(|entry| {
            entry
                .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
                .file_name()
                .into_string()
                .map_err(|_| {
                    WsbPreparationError::Persistence(
                        "run storage entry name is not Unicode".to_owned(),
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    let mut expected = vec![".locks".to_owned(), run_id.to_owned()];
    expected.sort();
    if entries != expected {
        return Err(WsbPreparationError::Persistence(
            "run storage contains entries outside the exact imported-run allowlist".to_owned(),
        ));
    }
    require_non_reparse_directory(&runs.join(".locks"))?;
    require_non_reparse_directory(&runs.join(run_id))?;
    require_run_locks_allowlist(&runs, run_id)
}

#[cfg(windows)]
fn require_importable_runs_allowlist(
    root: &Path,
    run_id: &str,
    plan_sha256: &str,
) -> Result<(), WsbPreparationError> {
    let runs = root.join("runs");
    require_non_reparse_directory(&runs)?;
    let mut entries = std::fs::read_dir(&runs)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
        .map(|entry| {
            entry
                .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
                .file_name()
                .into_string()
                .map_err(|_| {
                    WsbPreparationError::Persistence(
                        "run storage entry name is not Unicode".to_owned(),
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    let stage = format!(".import-{run_id}-{plan_sha256}");
    let mut allowed = [
        vec![".locks".to_owned()],
        vec![".locks".to_owned(), run_id.to_owned()],
        vec![".locks".to_owned(), stage],
    ];
    for expected in &mut allowed {
        expected.sort();
    }
    if !allowed.iter().any(|expected| expected == &entries) {
        return Err(WsbPreparationError::Persistence(
            "run storage is neither pristine, exactly staged, nor exactly imported".to_owned(),
        ));
    }
    require_non_reparse_directory(&runs.join(".locks"))?;
    if let Some(entry) = entries.iter().find(|entry| entry.as_str() != ".locks") {
        require_non_reparse_directory(&runs.join(entry))?;
    }
    require_run_locks_allowlist(&runs, run_id)
}

#[cfg(windows)]
fn require_run_locks_allowlist(runs: &Path, run_id: &str) -> Result<(), WsbPreparationError> {
    let mut locks = std::fs::read_dir(runs.join(".locks"))
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
        .map(|entry| {
            entry
                .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?
                .file_name()
                .into_string()
                .map_err(|_| {
                    WsbPreparationError::Persistence(
                        "run lock entry name is not Unicode".to_owned(),
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    locks.sort();
    if locks != [format!("{run_id}.lock")] {
        return Err(WsbPreparationError::Persistence(
            "run lock storage differs from the exact imported-run allowlist".to_owned(),
        ));
    }
    require_non_reparse_file(&runs.join(".locks").join(format!("{run_id}.lock")))?;
    Ok(())
}

#[cfg(windows)]
fn require_non_reparse_directory(path: &Path) -> Result<(), WsbPreparationError> {
    use std::os::windows::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.file_attributes() & 0x0400 != 0
    {
        return Err(WsbPreparationError::Persistence(
            "run storage contains a non-directory or reparse entry".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn require_non_reparse_file(path: &Path) -> Result<(), WsbPreparationError> {
    use std::os::windows::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| WsbPreparationError::Persistence(error.to_string()))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.file_attributes() & 0x0400 != 0
    {
        return Err(WsbPreparationError::Persistence(
            "run lock storage contains a non-file or reparse entry".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(any(test, feature = "offline-rehearsal"))]
pub(crate) mod synthetic;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aiw_probe::{
        WINDOWS_SYSTEM_SID, WINDOWS_WORKSPACE_SCHEMA_VERSION, WINDOWS_WORKSPACE_SECURITY_POLICY,
        WindowsFileIdentity, workspace_policy_hash,
    };

    #[test]
    fn preparation_readiness_guidance_requires_a_measured_active_session() {
        use aiw_windows_platform::WindowsSandboxReadinessIssue;

        let mut ready = readiness();
        assert!(require_readiness(&ready).is_ok());
        ready
            .current_session_ids
            .push("93529d17-ee52-4417-84a7-2d41bbf28025".into());
        assert!(matches!(
            require_readiness(&ready),
            Err(WsbPreparationError::ReadinessBlocked(
                WindowsSandboxReadinessIssue::ActiveSessions
            ))
        ));
        ready.current_sessions = ReadinessState::Unknown;
        assert!(matches!(
            require_readiness(&ready),
            Err(WsbPreparationError::Readiness(_))
        ));
    }
    pub(super) fn project() -> Project {
        serde_yaml::from_str(include_str!("../../../examples/minimal.aiw.yaml")).unwrap()
    }

    pub(super) fn identity(path: &str, id: char) -> WindowsFileIdentity {
        WindowsFileIdentity {
            final_path: path.to_owned(),
            volume_serial_number: "1".repeat(16),
            file_id: id.to_string().repeat(32),
        }
    }

    pub(super) fn workspace() -> WorkspaceBindingEvidence {
        let owner = "S-1-5-21-1";
        WorkspaceBindingEvidence {
            schema_version: WINDOWS_WORKSPACE_SCHEMA_VERSION.to_owned(),
            policy: WINDOWS_WORKSPACE_SECURITY_POLICY.to_owned(),
            security_policy_sha256: workspace_policy_hash(owner),
            owner_sid: owner.to_owned(),
            dacl_protected: true,
            allowed_sids: vec![WINDOWS_SYSTEM_SID.to_owned(), owner.to_owned()],
            parent: identity(r"C:\AIW", '1'),
            root: identity(r"C:\AIW\run-one", '2'),
            tools: identity(r"C:\AIW\run-one\tools", '3'),
            output: identity(r"C:\AIW\run-one\output", '4'),
        }
    }

    fn readiness() -> WindowsSandboxReadiness {
        super::synthetic::readiness()
    }

    pub(super) fn guest() -> BinaryIdentity {
        BinaryIdentity {
            canonical_path: r"C:\AIW\run-one\tools\aiw-guest-agent.exe".to_owned(),
            sha256: "b".repeat(64),
            size_bytes: 200,
            version: None,
            signature_status: ReadinessState::Unknown,
        }
    }

    fn sevenzip_artifacts() -> PreparedWsbArtifacts {
        use aiw_probe::sevenzip::*;
        let workspace = workspace();
        let agent = guest();
        let mut ready = readiness();
        let windows = aiw_probe::paired_controls::parse_guest_windows("10.0.26100.2").unwrap();
        ready.os_version = Some(windows.clone());
        let mut import = fake_msi_application().import_receipt;
        import.source_kind = aiw_probe::ApplicationInspectionKind::Exe;
        import.sha256 = SEVENZIP_INSTALLER_SHA256.into();
        import.size_bytes = SEVENZIP_INSTALLER_SIZE_BYTES;
        import.source.sha256 = import.sha256.clone();
        import.source.size_bytes = import.size_bytes;
        let path = format!(
            "{}\\{}",
            workspace.tools.final_path,
            sevenzip::SEVENZIP_INSTALLER_FILE
        );
        let installer = sevenzip::WsbSevenZipInstaller {
            import_receipt_sha256: hex::encode(Sha256::digest(
                serde_json::to_vec(&import).unwrap(),
            )),
            import_receipt: import,
            staged_payload: BinaryIdentity {
                canonical_path: path.clone(),
                sha256: SEVENZIP_INSTALLER_SHA256.into(),
                size_bytes: SEVENZIP_INSTALLER_SIZE_BYTES,
                version: None,
                signature_status: ReadinessState::Unknown,
            },
            staged_identity: identity(&path, 'a'),
        };
        let path = format!(
            "{}\\{}",
            workspace.tools.final_path,
            sevenzip::SEVENZIP_LAUNCHER_FILE
        );
        let launcher = WsbMsiDocument {
            staged_payload: BinaryIdentity {
                canonical_path: path.clone(),
                ..agent.clone()
            },
            staged_identity: identity(&path, 'b'),
        };
        let profile = aiw_probe::SevenZipProfile {
            revision: SEVENZIP_PROFILE_REVISION.into(),
            source_sha256: seven_zip_source_sha256(),
            installer_sha256: SEVENZIP_INSTALLER_SHA256.into(),
            installer_size_bytes: SEVENZIP_INSTALLER_SIZE_BYTES,
            agent_sha256: agent.sha256.clone(),
            agent_size_bytes: agent.size_bytes,
            launcher_sha256: agent.sha256.clone(),
            launcher_size_bytes: agent.size_bytes,
            origin: aiw_probe::ControlEvidenceOrigin::SyntheticRehearsal,
            expected_windows: windows.clone(),
            expected_host_windows: windows,
            policy:
                aiw_probe::SevenZipPolicy::ClassicAppContainerNoCapabilitiesReadInputWriteOutput,
        };
        sevenzip::build_wsb_static_sevenzip_preparation(
            "run-one",
            &project(),
            &synthetic::static_identity(&ready),
            &workspace,
            &agent,
            "synthetic-time",
            sevenzip::WsbSevenZipAssessment {
                profile,
                installer,
                launcher,
            },
        )
        .unwrap()
    }
    #[test]
    fn sevenzip_static_preparation_binds_installer_import_roles_and_approval_without_execution() {
        let artifacts = sevenzip_artifacts();
        artifacts.validate().unwrap();
        assert_eq!(
            artifacts.receipt.schema_version,
            sevenzip::SEVENZIP_PREPARATION_SCHEMA
        );
        assert_eq!(
            artifacts.run_plan.schema,
            aiw_orchestrator::SEVENZIP_RUN_PLAN_SCHEMA
        );
        assert!(
            artifacts.receipt.approval_required
                && !artifacts.receipt.provider_acquired
                && !artifacts.receipt.provider_mutated
        );
        assert_eq!(
            artifacts.receipt.provider_protocol_observation,
            Some(ProviderProtocolObservation::RequiredAtStartNotObserved)
        );
        assert!(artifacts.receipt.provider.version.is_none());
        let assessment = artifacts.receipt.seven_zip.as_ref().unwrap();
        let PlannedAction::ExecuteWindowsSandboxSevenZipAssessment {
            import_receipt_sha256,
            application_sha256,
            profile,
            ..
        } = &artifacts.run_plan.actions[2]
        else {
            panic!("fixed action")
        };
        assert_eq!(
            import_receipt_sha256,
            &assessment.installer.import_receipt_sha256
        );
        assert_eq!(
            application_sha256,
            &assessment.installer.staged_payload.sha256
        );
        assert_eq!(profile.as_ref(), &assessment.profile);
        let mut legacy = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap();
        assert!(
            serde_json::to_value(&legacy.receipt)
                .unwrap()
                .get("sevenZip")
                .is_none()
        );
        legacy.receipt.seven_zip = artifacts.receipt.seven_zip.clone();
        assert!(legacy.validate().is_err());
    }
    #[test]
    fn sevenzip_preparation_rejects_role_import_environment_mismatch_and_preserves_historical_source()
     {
        let original = sevenzip_artifacts();
        for case in 0..6 {
            let mut changed = original.clone();
            let value = changed.receipt.seven_zip.as_mut().unwrap();
            match case {
                0 => value.installer.import_receipt_sha256 = "0".repeat(64),
                1 => {
                    value.installer.import_receipt.source_kind =
                        aiw_probe::ApplicationInspectionKind::Msi
                }
                2 => value
                    .launcher
                    .staged_payload
                    .canonical_path
                    .push_str(".other"),
                3 => value.profile.expected_host_windows.revision += 1,
                4 => value.installer.staged_identity.volume_serial_number = "0".repeat(16),
                _ => value.profile.installer_size_bytes += 1,
            }
            assert!(changed.validate().is_err(), "case{case}");
        }
        let mut historical = original;
        historical
            .receipt
            .seven_zip
            .as_mut()
            .unwrap()
            .profile
            .source_sha256 = "0".repeat(64);
        let PlannedAction::ExecuteWindowsSandboxSevenZipAssessment { profile, .. } =
            &mut historical.run_plan.actions[2]
        else {
            panic!("fixed action")
        };
        profile.source_sha256 = "0".repeat(64);
        historical.receipt.run_plan_sha256 = historical.run_plan.hash().unwrap();
        historical.validate_historical().unwrap();
        assert!(historical.validate().is_err());
    }

    #[cfg(windows)]
    pub(crate) fn protected_paired_fixture(
        parent: &Path,
        run_id: &str,
    ) -> (
        aiw_windows_platform::HeldRunWorkspace,
        Project,
        PreparedWsbArtifacts,
        WindowsSandboxReadiness,
    ) {
        super::synthetic::protected_paired_fixture(parent, run_id, |_| project())
    }
    #[cfg(windows)]
    fn provider_path_text(path: &Path) -> String {
        provider_path(&path.to_string_lossy())
    }

    #[test]
    fn paired_preparation_binds_immutable_roles_environment_and_separate_pending_approval() {
        let workspace = workspace();
        let agent = guest();
        let mut ready = readiness();
        let windows = aiw_probe::WindowsVersionObservation {
            major: 10,
            minor: 0,
            build: 26100,
            revision: 0,
            observer_architecture: "x86_64".into(),
        };
        ready.os_version = Some(windows.clone());
        let role = |name: &str| WsbMsiDocument {
            staged_payload: BinaryIdentity {
                canonical_path: format!("{}\\{name}", workspace.tools.final_path),
                ..agent.clone()
            },
            staged_identity: identity(&format!("{}\\{name}", workspace.tools.final_path), 'a'),
        };
        let controls=WsbPairedControls{profile:aiw_probe::PairedControlProfile{revision:aiw_probe::PAIRED_CONTROL_REVISION.into(),source_sha256:aiw_probe::paired_controls::paired_control_source_sha256(),fixture_sha256:agent.sha256.clone(),fixture_size_bytes:agent.size_bytes,launcher_sha256:agent.sha256.clone(),launcher_size_bytes:agent.size_bytes,origin:aiw_probe::ControlEvidenceOrigin::SyntheticRehearsal,expected_host_windows:Some(windows.clone()),expected_windows:windows,policy:aiw_probe::paired_controls::PairedControlPolicy::ClassicAppContainerNoCapabilitiesFixedChildOutputGrant},fixture:role("aiw-control-fixture.exe"),launcher:role("aiw-control-appcontainer.exe")};
        let base = build_wsb_preparation("run-one", &project(), &ready, &workspace, &agent, "now")
            .unwrap();
        let paired = build_wsb_paired_controls_preparation(base.clone(), controls.clone()).unwrap();
        assert_eq!(
            paired.run_plan.schema,
            aiw_probe::PAIRED_CONTROL_PLAN_SCHEMA
        );
        assert!(paired.receipt.approval_required);
        assert!(!paired.receipt.provider_acquired);
        assert!(!paired.receipt.provider_mutated);
        assert_eq!(
            paired.run_plan.hash().unwrap(),
            paired.receipt.run_plan_sha256
        );
        let mut historical = paired.clone();
        historical
            .receipt
            .paired_controls
            .as_mut()
            .unwrap()
            .profile
            .source_sha256 = "0".repeat(64);
        if let PlannedAction::ExecuteWindowsSandboxPairedControls { profile, .. } =
            &mut historical.run_plan.actions[2]
        {
            profile.source_sha256 = "0".repeat(64);
        } else {
            panic!("fixed paired action");
        }
        historical.receipt.run_plan_sha256 = historical.run_plan.hash().unwrap();
        historical.validate_historical().unwrap();
        assert!(historical.validate().is_err());
        let mut rejected = historical.clone();
        rejected
            .receipt
            .paired_controls
            .as_mut()
            .unwrap()
            .fixture
            .staged_payload
            .sha256 = "f".repeat(64);
        assert!(rejected.validate_historical().is_err());
        let mut drift = controls;
        drift.fixture.staged_payload.sha256 = "f".repeat(64);
        assert!(build_wsb_paired_controls_preparation(base, drift).is_err());
        let mut changed = paired.clone();
        changed
            .receipt
            .paired_controls
            .as_mut()
            .unwrap()
            .profile
            .expected_windows
            .revision = 1;
        assert!(changed.validate().is_err());
        assert_eq!(
            canonical_hash(&paired.receipt).unwrap(),
            canonical_hash(&paired.clone().receipt).unwrap()
        );
    }

    #[cfg(windows)]
    pub(super) struct TempDir(pub(super) std::path::PathBuf);

    #[cfg(windows)]
    impl TempDir {
        pub(super) fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};

            static NEXT: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "aiw-preparation-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }

    #[cfg(windows)]
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(windows)]
    #[test]
    fn fixed_preparation_receipt_read_keeps_the_fixed_artifact_bound() {
        let artifacts = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap();
        let temp = TempDir::new("fixed-receipt-bound");
        let mut bytes = serde_json::to_vec_pretty(&artifacts.receipt).unwrap();
        bytes.resize((MAX_FIXED_PREPARATION_ARTIFACT_BYTES + 1) as usize, b' ');
        std::fs::write(temp.0.join(RECEIPT_FILE), bytes).unwrap();
        let error = open_preparation_receipt(&temp.0).unwrap_err();
        assert!(matches!(error, WsbPreparationError::Persistence(detail)
            if detail.contains("preparation.json") && detail.contains("1048576-byte bound")));
    }

    #[test]
    fn builds_only_the_fixed_pending_approval_contract() {
        let artifacts = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "2026-08-29T00:00:00Z",
        )
        .unwrap();
        assert_eq!(
            artifacts.receipt.status,
            WsbPreparationStatus::PendingApproval
        );
        assert!(artifacts.receipt.approval_required);
        assert!(!artifacts.receipt.provider_acquired);
        assert!(!artifacts.receipt.provider_mutated);
        assert_eq!(artifacts.wsb_plan.mappings.len(), 2);
        assert_eq!(
            artifacts.wsb_plan.mappings[0].purpose,
            MappingPurpose::Tools
        );
        assert_eq!(
            artifacts.wsb_plan.mappings[1].purpose,
            MappingPurpose::Output
        );
        assert_eq!(artifacts.wsb_plan.probe.executable, GUEST_AGENT);
        assert_eq!(
            artifacts.wsb_plan.probe.request.as_deref(),
            Some(GUEST_REQUEST)
        );
        assert_eq!(artifacts.wsb_plan.probe.output, GUEST_TOKEN);
        assert!(matches!(
            artifacts.run_plan.actions.as_slice(),
            [
                PlannedAction::AssessHost,
                PlannedAction::PrepareWorkspace,
                PlannedAction::ExecuteWindowsSandboxGoldenProbe { .. },
                PlannedAction::CollectEvidence
            ]
        ));
        assert_eq!(
            artifacts.receipt.run_plan_sha256,
            artifacts.run_plan.hash().unwrap()
        );
        artifacts.receipt.validate().unwrap();
    }

    #[test]
    fn newer_golden_preparation_binds_exact_provider_in_approval() {
        let with_version = |version: &str| {
            let mut ready = readiness();
            let protocol = aiw_probe::WindowsSandboxCliAdapter::from_version(version)
                .unwrap()
                .protocol();
            ready.provider_binary.as_mut().unwrap().version = Some(protocol.cli_version.clone());
            ready.provider_package.as_mut().unwrap().version = protocol.cli_version.clone();
            ready.cli_protocol = Some(protocol);
            ready
        };
        let build = |ready: &WindowsSandboxReadiness| {
            build_wsb_preparation("run-one", &project(), ready, &workspace(), &guest(), "now")
                .unwrap()
        };
        let baseline = build(&readiness());
        let ready = with_version("0.8.115.0");
        let newer = build(&ready);
        newer.validate().unwrap();
        assert_eq!(baseline.run_plan.windows_sandbox_protocol(), None);
        assert_eq!(
            newer.run_plan.windows_sandbox_protocol(),
            Some(&newer.receipt.provider_protocol)
        );
        assert_ne!(
            baseline.run_plan.hash().unwrap(),
            newer.run_plan.hash().unwrap()
        );
        runtime_identity_matches_receipt(&newer.receipt, &ready).unwrap();
        assert!(
            runtime_identity_matches_receipt(&newer.receipt, &with_version("0.8.116.0")).is_err()
        );

        let mut unbound = newer;
        unbound.run_plan = baseline.run_plan;
        unbound.receipt.run_plan_sha256 = unbound.run_plan.hash().unwrap();
        assert!(unbound.validate().is_err());
    }

    #[test]
    fn strict_receipt_rejects_unknown_fields_and_mutation_claims() {
        let artifacts = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap();
        let mut value = serde_json::to_value(&artifacts.receipt).unwrap();
        value["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<WsbPreparationReceipt>(value).is_err());
        let mut receipt = artifacts.receipt;
        receipt.provider_acquired = true;
        assert!(receipt.validate().is_err());

        let mut false_agent = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap()
        .receipt;
        false_agent.guest_agent.canonical_path = r"C:\AIW\run-one\tools\other.exe".to_owned();
        assert!(false_agent.validate().is_err());
        let mut false_provenance = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap()
        .receipt;
        false_provenance.guest_agent.signature_status = ReadinessState::Available;
        assert!(false_provenance.validate().is_err());
        let mut false_run = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap()
        .receipt;
        false_run.run_id = "different-run".to_owned();
        assert!(false_run.validate().is_err());
    }

    #[test]
    fn prepared_artifacts_bind_lifecycle_time_and_fixed_trust_deltas() {
        let artifacts = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap();
        let mut invalid_os = artifacts.clone();
        invalid_os.receipt.host_os_version = Some(aiw_probe::WindowsVersionObservation {
            major: 10,
            minor: 0,
            build: 0,
            revision: 1,
            observer_architecture: "x86_64".into(),
        });
        assert!(invalid_os.validate().is_err());
        invalid_os.receipt.host_os_version.as_mut().unwrap().build = 28000;
        let recorded = invalid_os.receipt.host_os_version.clone().unwrap();
        assert!(artifacts.receipt.verify_host_os_version(None).is_ok());
        assert!(
            invalid_os
                .receipt
                .verify_host_os_version(Some(&recorded))
                .is_ok()
        );
        assert!(invalid_os.receipt.verify_host_os_version(None).is_err());
        let mut changed = recorded;
        changed.revision += 1;
        assert!(
            invalid_os
                .receipt
                .verify_host_os_version(Some(&changed))
                .is_err()
        );
        let mut lifecycle = artifacts.clone();
        lifecycle.run_plan.lifecycle = RunLifecycleKind::Launch;
        assert!(lifecycle.validate().is_err());
        let mut created_at = artifacts.clone();
        created_at.run_plan.created_at = "later".to_owned();
        assert!(created_at.validate().is_err());
        let mut trust = artifacts;
        trust.run_plan.trust_deltas = vec![TRUST_DELTA_START.to_owned()];
        assert!(trust.validate().is_err());
    }

    #[test]
    fn planning_import_result_is_strict_and_plan_bound() {
        let artifacts = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap();
        let receipt = WsbPlanningImportReceipt {
            schema_version: aiw_orchestrator::WSB_PLANNING_IMPORT_RECEIPT_SCHEMA_VERSION.to_owned(),
            run_id: artifacts.run_plan.run_id.clone(),
            imported_at: "later".to_owned(),
            status: aiw_orchestrator::WsbPlanningImportStatus::PendingApproval,
            project_revision_sha256: artifacts.run_plan.project_revision_hash.clone(),
            workspace_root: artifacts.receipt.workspace.root.final_path.clone(),
            workspace_identity_sha256: artifacts.receipt.workspace_identity_sha256.clone(),
            preparation_receipt_sha256: canonical_hash(&artifacts.receipt).unwrap(),
            run_plan_sha256: artifacts.receipt.run_plan_sha256.clone(),
            windows_sandbox_plan_sha256: artifacts.receipt.wsb_plan_sha256.clone(),
            guest_agent_sha256: artifacts.receipt.guest_agent.sha256.clone(),
            provider_sha256: artifacts.receipt.provider.sha256.clone(),
            run_root: artifacts.receipt.workspace.root.final_path.clone(),
            journal_sequence: 1,
            approval_present: false,
            provider_acquired: false,
            provider_mutated: false,
        };
        receipt.validate_for_plan(&artifacts.run_plan).unwrap();
        let result = WsbPlanningImportResult {
            schema_version: WSB_PLANNING_IMPORT_RESULT_SCHEMA_VERSION.to_owned(),
            run_id: artifacts.run_plan.run_id.clone(),
            disposition: WsbPlanningImportDisposition::Imported,
            receipt,
        };
        result.validate().unwrap();
        let mut value = serde_json::to_value(result).unwrap();
        value["providerStarted"] = serde_json::json!(true);
        assert!(serde_json::from_value::<WsbPlanningImportResult>(value).is_err());
    }

    #[test]
    fn rejects_provider_protocol_sessions_workspace_and_agent_drift() {
        let mut active = readiness();
        active.current_session_ids.push("foreign".to_owned());
        assert!(
            build_wsb_preparation(
                "run-one",
                &project(),
                &active,
                &workspace(),
                &guest(),
                "now"
            )
            .is_err()
        );

        let mut protocol = readiness();
        protocol.cli_protocol.as_mut().unwrap().cli_version = "changed".to_owned();
        assert!(
            build_wsb_preparation(
                "run-one",
                &project(),
                &protocol,
                &workspace(),
                &guest(),
                "now"
            )
            .is_err()
        );

        let mut moved = workspace();
        moved.output.final_path = r"C:\AIW\elsewhere".to_owned();
        assert!(
            build_wsb_preparation("run-one", &project(), &readiness(), &moved, &guest(), "now")
                .is_err()
        );

        let mut changed_agent = guest();
        changed_agent.canonical_path = r"C:\AIW\run-one\tools\other.exe".to_owned();
        assert!(
            build_wsb_preparation(
                "run-one",
                &project(),
                &readiness(),
                &workspace(),
                &changed_agent,
                "now"
            )
            .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn expected_hash_holds_the_exact_guest_agent_source() {
        use std::os::windows::fs::symlink_file;

        let temp = TempDir::new("agent");
        let source = temp.0.join("agent.exe");
        std::fs::write(&source, b"fixed guest agent").unwrap();
        let expected = hex::encode(Sha256::digest(b"fixed guest agent"));
        let held = open_guest_agent_source(&source, &expected).unwrap();
        assert_eq!(held.sha256, expected);
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&source)
                .is_err()
        );
        drop(held);
        assert!(open_guest_agent_source(&source, &"0".repeat(64)).is_err());
        std::fs::write(&source, b"changed guest agent").unwrap();
        assert!(open_guest_agent_source(&source, &expected).is_err());
        std::fs::write(&source, b"fixed guest agent").unwrap();

        let link = temp.0.join("agent-link.exe");
        if symlink_file(&source, &link).is_ok() {
            assert!(open_guest_agent_source(&link, &expected).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn bounded_operator_input_can_share_evidence_parent() {
        let temp = TempDir::new("operator-input-same-parent");
        let root = std::fs::canonicalize(&temp.0).unwrap();
        let text = root.to_str().unwrap();
        let root = std::path::PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text));
        let input = root.join("input.bin");
        std::fs::write(&input, b"input\0bytes").unwrap();
        let held = open_auxiliary_input(&input, true).unwrap();
        let workspace = aiw_windows_platform::HeldRunWorkspace::create(&root, "workspace").unwrap();
        let staged = stage_auxiliary_input(
            &held,
            &workspace,
            aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE,
            true,
        )
        .unwrap();
        assert_eq!(staged.staged_payload.sha256, held.observation().sha256);
        assert_eq!(
            std::fs::read(
                workspace
                    .tools_path()
                    .join(aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE)
            )
            .unwrap(),
            b"input\0bytes"
        );
        assert_eq!(std::fs::read(&input).unwrap(), b"input\0bytes");
        held.revalidate().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn receipt_is_absent_until_exact_bundle_completion() {
        let artifacts = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap();

        let rejected = TempDir::new("bundle-rejected");
        let rejected_workspace =
            aiw_windows_platform::HeldRunWorkspace::create(&rejected.0, "workspace").unwrap();
        let staged = stage_bundle(&rejected_workspace, &artifacts).unwrap();
        std::fs::write(
            rejected_workspace.root_path().join("unexpected.txt"),
            b"unexpected",
        )
        .unwrap();
        assert!(complete_bundle(&rejected_workspace, &artifacts, staged).is_err());
        assert!(!rejected_workspace.root_path().join(RECEIPT_FILE).exists());

        let accepted = TempDir::new("bundle-accepted");
        let accepted_workspace =
            aiw_windows_platform::HeldRunWorkspace::create(&accepted.0, "workspace").unwrap();
        let staged = stage_bundle(&accepted_workspace, &artifacts).unwrap();
        assert!(!accepted_workspace.root_path().join(RECEIPT_FILE).exists());
        complete_bundle(&accepted_workspace, &artifacts, staged).unwrap();
        assert!(accepted_workspace.root_path().join(RECEIPT_FILE).is_file());
        require_workspace_allowlist(
            accepted_workspace.root_path(),
            PreparationWorkspaceState::Prepared,
        )
        .unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn tools_allowlist_rejects_every_extra_entry() {
        let temp = TempDir::new("tools-allowlist");
        require_tools_allowlist(&temp.0).unwrap();
        std::fs::write(temp.0.join(GUEST_AGENT_FILE), b"agent").unwrap();
        require_tools_allowlist(&temp.0).unwrap();
        std::fs::write(temp.0.join("side-loaded.dll"), b"extra").unwrap();
        assert!(require_tools_allowlist(&temp.0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn tools_allowlist_tracks_document_and_installer_staging_phases() {
        for installer in [MSI_FILE, BAMBU_FILE] {
            for document in [false, true] {
                let temp = TempDir::new("staging-phases");
                std::fs::write(temp.0.join(GUEST_AGENT_FILE), b"agent").unwrap();
                if document {
                    std::fs::write(temp.0.join("document-input.txt"), b"text").unwrap();
                }
                require_profile_tools_allowlist(
                    &temp.0,
                    None,
                    document.then_some("document-input.txt"),
                )
                .unwrap();
                assert!(
                    require_profile_tools_allowlist(
                        &temp.0,
                        Some(installer),
                        document.then_some("document-input.txt")
                    )
                    .is_err()
                );
                std::fs::write(temp.0.join(installer), b"installer fixture").unwrap();
                require_profile_tools_allowlist(
                    &temp.0,
                    Some(installer),
                    document.then_some("document-input.txt"),
                )
                .unwrap();
                assert!(
                    require_profile_tools_allowlist(
                        &temp.0,
                        None,
                        document.then_some("document-input.txt")
                    )
                    .is_err()
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn importable_run_storage_accepts_only_exact_recovery_shapes() {
        let temp = TempDir::new("importable-runs");
        let runs = temp.0.join("runs");
        std::fs::create_dir(&runs).unwrap();
        std::fs::create_dir(runs.join(".locks")).unwrap();
        std::fs::write(runs.join(".locks/run-one.lock"), b"").unwrap();
        require_importable_runs_allowlist(&temp.0, "run-one", &"a".repeat(64)).unwrap();

        let stage = runs.join(format!(".import-run-one-{}", "a".repeat(64)));
        std::fs::create_dir(&stage).unwrap();
        require_importable_runs_allowlist(&temp.0, "run-one", &"a".repeat(64)).unwrap();
        std::fs::write(runs.join("unrelated"), b"preserve").unwrap();
        assert!(require_importable_runs_allowlist(&temp.0, "run-one", &"a".repeat(64)).is_err());
        assert_eq!(std::fs::read(runs.join("unrelated")).unwrap(), b"preserve");
        std::fs::remove_file(runs.join("unrelated")).unwrap();

        std::fs::create_dir(runs.join("run-two")).unwrap();
        assert!(require_importable_runs_allowlist(&temp.0, "run-one", &"a".repeat(64)).is_err());
        std::fs::remove_dir(runs.join("run-two")).unwrap();

        std::fs::write(runs.join(".locks/run-two.lock"), b"").unwrap();
        assert!(require_importable_runs_allowlist(&temp.0, "run-one", &"a".repeat(64)).is_err());
        assert_eq!(
            std::fs::read(runs.join(".locks/run-two.lock")).unwrap(),
            b""
        );
    }

    fn msi_project() -> Project {
        serde_yaml::from_str(include_str!(
            "../../../examples/notepad-plus-plus-msi.aiw.yaml"
        ))
        .unwrap()
    }

    fn fake_import_receipt(
        scenario: &aiw_provider_wsb::CompiledMsiScenario,
    ) -> aiw_probe::ApplicationFileImportReceipt {
        let size_bytes = 1024;
        let sha256 = scenario.application_sha256.clone();
        let intake_id = "intake-one";
        let intake_root = identity(r"C:\AIW\intake-one", '5');
        let source_directory = identity(r"C:\AIW\intake-one\source", '6');
        let payload = identity(r"C:\AIW\intake-one\source\payload.msi", '7');
        let receipt = identity(r"C:\AIW\intake-one\import-receipt.json", '8');
        let eas = aiw_probe::ApplicationFileEaAuthority {
            entries: vec![],
            canonical_sha256: "0".repeat(64),
        };
        aiw_probe::ApplicationFileImportReceipt {
            schema_version: aiw_probe::APPLICATION_FILE_IMPORT_RECEIPT_SCHEMA.to_owned(),
            intake_id: intake_id.to_owned(),
            source_kind: aiw_probe::ApplicationInspectionKind::Msi,
            download_metadata_archive: None,
            source: aiw_probe::ApplicationFileAuthority {
                schema_version: aiw_probe::APPLICATION_FILE_AUTHORITY_SCHEMA.to_owned(),
                identity: identity(r"C:\source\application.msi", '4'),
                size_bytes,
                sha256: sha256.clone(),
                link_count: 1,
                only_unnamed_data_stream: true,
                download_metadata: Vec::new(),
            },
            intake_root,
            intake_root_eas: eas.clone(),
            source_directory,
            source_directory_eas: eas.clone(),
            payload_relative_path: "source/payload.msi".to_owned(),
            payload,
            payload_eas: eas,
            receipt,
            size_bytes,
            sha256,
        }
    }

    pub(super) fn fake_msi_application() -> WsbMsiApplication {
        let project = msi_project();
        let scenario =
            aiw_provider_wsb::compile_imported_msi_scenario(&project, "install-launch-close")
                .unwrap();
        let import_receipt = fake_import_receipt(&scenario);
        let import_receipt_sha256 =
            hex::encode(Sha256::digest(serde_json::to_vec(&import_receipt).unwrap()));
        let staged_path = format!(r"C:\AIW\run-one\tools\{MSI_FILE}");
        WsbMsiApplication {
            launch_profile: None,
            required_observations: None,
            import_receipt,
            import_receipt_sha256,
            scenario_sha256: canonical_hash(&scenario).unwrap(),
            staged_payload: BinaryIdentity {
                canonical_path: staged_path.clone(),
                sha256: scenario.application_sha256.clone(),
                size_bytes: 1024,
                version: None,
                signature_status: ReadinessState::Unknown,
            },
            staged_identity: identity(&staged_path, '9'),
            scenario,
            staged_document: None,
        }
    }

    fn bambu_project() -> Project {
        let mut value: serde_json::Value =
            serde_json::from_str(include_str!("../../../examples/bambu-studio-info.json")).unwrap();
        value["scenarios"][0]["id"] = serde_json::json!("export-3mf");
        value["scenarios"][0]["description"] =
            serde_json::json!("Export the fixed local tetrahedron.");
        serde_json::from_value(value).unwrap()
    }

    fn fake_bambu_application() -> WsbBambuApplication {
        let project = bambu_project();
        let scenario =
            aiw_provider_wsb::compile_bambu_studio_export_scenario(&project, "export-3mf").unwrap();
        let mut import_receipt = fake_import_receipt(
            &aiw_provider_wsb::compile_imported_msi_scenario(
                &msi_project(),
                "install-launch-close",
            )
            .unwrap(),
        );
        import_receipt.source_kind = aiw_probe::ApplicationInspectionKind::Exe;
        import_receipt.sha256 = scenario.application_sha256.clone();
        import_receipt.source.sha256 = scenario.application_sha256.clone();
        let import_receipt_sha256 =
            hex::encode(Sha256::digest(serde_json::to_vec(&import_receipt).unwrap()));
        let staged_path = format!(r"C:\AIW\run-one\tools\{BAMBU_FILE}");
        WsbBambuApplication {
            import_receipt,
            import_receipt_sha256,
            scenario_sha256: canonical_hash(&scenario).unwrap(),
            staged_payload: BinaryIdentity {
                canonical_path: staged_path.clone(),
                sha256: scenario.application_sha256.clone(),
                size_bytes: 1024,
                version: None,
                signature_status: ReadinessState::Unknown,
            },
            staged_identity: identity(&staged_path, '9'),
            scenario,
        }
    }

    #[test]
    fn msi_approval_describes_the_exact_privilege_and_scope() {
        let mut project = msi_project();
        project.scenarios[0].steps = vec![aiw_schema::ScenarioStep::Install];
        let mut msi = fake_msi_application();
        msi.scenario =
            aiw_provider_wsb::compile_imported_msi_scenario(&project, "install-launch-close")
                .unwrap();
        let machine = msi_trust_delta(&msi);
        assert_eq!(
            machine,
            "installs the approved MSI elevated inside one offline disposable Windows Sandbox for up to 300 seconds, observes fresh machine registration, and reports executable component candidates for a separate operator choice; installation grants no host execution or trust and selects no executable",
        );
        project.scenarios[0].steps = vec![aiw_schema::ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        msi.scenario =
            aiw_provider_wsb::compile_imported_msi_scenario(&project, "install-launch-close")
                .unwrap();
        let ordinary_user = msi_trust_delta(&msi);
        assert!(ordinary_user.contains("as a fresh ordinary user"));
        assert!(ordinary_user.contains("same-user unmanaged registration"));
        assert!(ordinary_user.contains("machine registration to remain absent"));
        assert!(
            ordinary_user
                .contains("does not measure file placement, select or launch an executable")
        );
        assert!(!ordinary_user.contains("elevated"));
        assert!(!ordinary_user.contains("reports executable component candidates"));
        assert_ne!(ordinary_user, machine);
    }

    #[test]
    fn imported_bambu_preparation_binds_the_distinct_profile_and_excludes_msi() {
        let artifacts = build_wsb_bambu_preparation(
            "run-one",
            &bambu_project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            fake_bambu_application(),
        )
        .unwrap();
        assert_eq!(
            artifacts.receipt.schema_version,
            WSB_BAMBU_PREPARATION_RECEIPT_SCHEMA_VERSION
        );
        assert_eq!(
            artifacts.run_plan.schema,
            aiw_orchestrator::IMPORTED_BAMBU_RUN_PLAN_SCHEMA_VERSION
        );
        assert!(artifacts.receipt.msi.is_none());
        assert!(artifacts.receipt.bambu.is_some());
        assert!(artifacts.run_plan.trust_deltas[0].contains("elevated token"));
        assert!(artifacts.run_plan.trust_deltas[0].contains("AiwStandardUser"));
        assert!(matches!(
            artifacts.run_plan.actions[2],
            PlannedAction::ExecuteWindowsSandboxImportedBambuScenario { .. }
        ));
        let mut conflicting = artifacts.receipt.clone();
        conflicting.msi = Some(fake_msi_application());
        assert!(conflicting.validate().is_err());
    }

    #[test]
    fn launch_profile_is_bound_to_approval_and_cannot_be_stripped_or_substituted() {
        let mut project = msi_project();
        let aiw_schema::ScenarioStep::Launch { arguments, .. } = &mut project.scenarios[0].steps[1]
        else {
            panic!("launch")
        };
        arguments.push(aiw_provider_wsb::NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.into());
        let mut ready = readiness();
        ready.os_version = Some(aiw_probe::WindowsVersionObservation {
            major: 10,
            minor: 0,
            build: 28000,
            revision: 1,
            observer_architecture: "x86_64".into(),
        });
        let mut msi = fake_msi_application();
        msi.required_observations =
            Some(aiw_provider_wsb::MsiRequiredObservations::StandardUserAclV1);
        msi.scenario =
            aiw_provider_wsb::compile_imported_msi_scenario(&project, "install-launch-close")
                .unwrap();
        msi.scenario_sha256 = msi.scenario.canonical_sha256().unwrap();
        let build = |msi| {
            build_wsb_msi_preparation(
                "run-one",
                &project,
                &ready,
                &workspace(),
                &guest(),
                "now",
                msi,
            )
            .unwrap()
        };
        let unbound = build(msi.clone());
        let profile = crate::WsbLaunchProfile {
            schema_version: "aiw.dev/wsb-local-settings-launch-profile/v0alpha1".into(),
            evidence: crate::WsbMsiReportSetInput {
                schema_version: crate::WSB_MSI_REPORT_SET_INPUT_SCHEMA.into(),
                entries: ["baseline", "candidate", "replay"]
                    .into_iter()
                    .map(|id| crate::WsbMsiReportSetEntry {
                        id: id.into(),
                        run_id: id.into(),
                        workspace_root: std::env::temp_dir().join(id),
                        project_path: std::env::temp_dir().join(format!("{id}.json")),
                        guest_agent_sha256: guest().sha256,
                    })
                    .collect(),
            },
            comparison_sha256: "a".repeat(64),
            application_sha256: msi.staged_payload.sha256.clone(),
            project_revision_sha256: project_revision_hash(&project).unwrap(),
            scenario_sha256: msi.scenario_sha256.clone(),
            guest_agent_sha256: guest().sha256,
        };
        let export = crate::WsbLaunchProfileExport {
            profile_sha256: canonical_hash(&profile).unwrap(),
            profile,
        };
        msi.launch_profile = Some(export.clone());
        let bound = build(msi);
        crate::launch_profile::verify_bound_profile(&unbound).unwrap();
        assert!(
            crate::launch_profile::verify_bound_profile(&bound).is_err(),
            "synthetic missing source evidence cannot authorize execution"
        );
        assert_eq!(
            bound.receipt.schema_version,
            WSB_MSI_PROFILE_PREPARATION_RECEIPT_SCHEMA_VERSION
        );
        assert!(bound.run_plan.trust_deltas[0].contains(&export.profile_sha256));
        assert_ne!(
            unbound.run_plan.hash().unwrap(),
            bound.run_plan.hash().unwrap()
        );
        let approval =
            aiw_orchestrator::ApprovalRecord::for_plan(&bound.run_plan, "reviewer", "now").unwrap();
        assert_eq!(approval.plan_hash, bound.run_plan.hash().unwrap());

        let mut stripped = bound.clone();
        stripped.receipt.msi.as_mut().unwrap().launch_profile = None;
        assert!(stripped.validate().is_err());
        stripped.receipt.schema_version =
            WSB_MSI_OBSERVATION_PREPARATION_RECEIPT_SCHEMA_VERSION.into();
        assert!(stripped.validate().is_err());
        stripped.run_plan = unbound.run_plan.clone();
        stripped.receipt.run_plan_sha256 = stripped.run_plan.hash().unwrap();
        stripped.validate().unwrap();
        assert_ne!(approval.plan_hash, stripped.run_plan.hash().unwrap());

        let mut substituted = bound.clone();
        let profile = substituted
            .receipt
            .msi
            .as_mut()
            .unwrap()
            .launch_profile
            .as_mut()
            .unwrap();
        profile.profile.comparison_sha256 = "b".repeat(64);
        profile.profile_sha256 = canonical_hash(&profile.profile).unwrap();
        assert!(substituted.validate().is_err());
        let mut downgraded = bound.clone();
        downgraded
            .receipt
            .msi
            .as_mut()
            .unwrap()
            .required_observations = None;
        assert!(downgraded.validate().is_err());
        let mut missing_os = bound;
        missing_os.receipt.host_os_version = None;
        assert!(missing_os.validate().is_err());
    }

    #[test]
    fn required_acl_changes_approval_and_cannot_be_downgraded_in_preparation() {
        let build = |msi| {
            build_wsb_msi_preparation(
                "run-one",
                &msi_project(),
                &readiness(),
                &workspace(),
                &guest(),
                "now",
                msi,
            )
            .unwrap()
        };
        let legacy = build(fake_msi_application());
        let mut msi = fake_msi_application();
        msi.required_observations =
            Some(aiw_provider_wsb::MsiRequiredObservations::StandardUserAclV1);
        let required = build(msi);
        assert_eq!(
            required.receipt.schema_version,
            WSB_MSI_OBSERVATION_PREPARATION_RECEIPT_SCHEMA_VERSION
        );
        assert_ne!(
            required.receipt.run_plan_sha256,
            legacy.receipt.run_plan_sha256
        );
        assert!(required.run_plan.trust_deltas[0].contains("application's token"));
        let mut downgraded = required.clone();
        downgraded
            .receipt
            .msi
            .as_mut()
            .unwrap()
            .required_observations = None;
        assert!(downgraded.validate().is_err());
        downgraded.receipt.schema_version = WSB_MSI_PREPARATION_RECEIPT_SCHEMA_VERSION.into();
        assert!(downgraded.validate().is_err());
        let mut forged = required;
        forged.run_plan = legacy.run_plan;
        forged.receipt.run_plan_sha256 = forged.run_plan.hash().unwrap();
        assert!(forged.validate().is_err());
    }

    #[test]
    fn current_user_msi_installed_operator_approval_binds_prior_selection_and_task() {
        use aiw_provider_wsb::{
            CurrentUserMsiInstalledOperatorContract, InstalledExeCandidate,
            InstalledExeOperatorContract,
        };
        let mut prior_project = msi_project();
        prior_project.scenarios[0].steps =
            vec![aiw_schema::ScenarioStep::InstallMsiForCurrentUser {
                timeout_seconds: 300,
            }];
        let id = prior_project.scenarios[0].id.clone();
        let mut binding = fake_msi_application();
        binding.scenario = aiw_provider_wsb::compile_current_user_msi_capture(
            &prior_project,
            &id,
            r"Vendor\Product",
        )
        .unwrap();
        binding.scenario_sha256 = canonical_hash(&binding.scenario).unwrap();
        let old = build_wsb_msi_preparation(
            "run-one",
            &prior_project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            binding.clone(),
        )
        .unwrap();
        assert!(
            serde_json::to_value(&binding.scenario)
                .unwrap()
                .get("currentUserInstalledOperator")
                .is_none()
        );
        let task = "Open the installed program and close it normally.";
        let project =
            crate::installed_current_user_msi_operator_project(&prior_project, task).unwrap();
        let contract = CurrentUserMsiInstalledOperatorContract {
            intel_capture: None,
            root_relative_path: r"Vendor\Product".into(),
            source_product_code: "{AAA6B4DB-7254-4D4D-AF72-4576195E8824}".into(),
            source_project_revision_sha256: aiw_orchestrator::project_revision_hash(&prior_project)
                .unwrap(),
            source_installer_sha256: binding.scenario.application_sha256.clone(),
            operator: InstalledExeOperatorContract {
                source_run_id: "prior-run".into(),
                source_receipt_sha256: "b".repeat(64),
                source_evidence_root_hash: "c".repeat(64),
                source_guest_agent_sha256: "d".repeat(64),
                selected: InstalledExeCandidate {
                    relative_path: "control.exe".into(),
                    sha256: "e".repeat(64),
                    size_bytes: 1024,
                    architecture: aiw_schema::ApplicationArchitecture::X64,
                },
                task: task.into(),
                arguments: vec![],
                window_wait_seconds: 30,
                operator_session_seconds: 120,
            },
        };
        let compile = |contract: &CurrentUserMsiInstalledOperatorContract| {
            aiw_provider_wsb::compile_current_user_msi_installed_operator(
                &project, &id, "run-one", contract,
            )
            .unwrap()
        };
        binding.scenario = compile(&contract);
        binding.scenario_sha256 = canonical_hash(&binding.scenario).unwrap();
        let next = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            binding,
        )
        .unwrap();
        next.validate().unwrap();
        assert_eq!(next.wsb_plan, old.wsb_plan);
        assert_ne!(next.run_plan.hash().unwrap(), old.run_plan.hash().unwrap());
        let scenario = &next.receipt.msi.as_ref().unwrap().scenario;
        assert!(scenario.is_current_user_installed_operator());
        assert!(!scenario.is_capture());
        assert!(!scenario.is_reviewed_launch());
        assert!(!scenario.is_generic_install_only());
        assert!(crate::installed_current_user_msi_operator_project(&project, task).is_err());
        assert!(next.run_plan.trust_deltas.iter().any(
            |delta| delta.contains("same ordinary logon")
                && delta.contains("control.exe")
                && delta.contains(&contract.source_product_code)
        ));
        for change in 0..3 {
            let mut changed = contract.clone();
            // Each tampered contract must require a separate approval.
            match change {
                0 => changed.operator.source_receipt_sha256 = "f".repeat(64),
                1 => changed.root_relative_path = "Other".into(),
                _ => changed.operator.selected.sha256 = "f".repeat(64),
            }
            let mut forged = next.clone();
            let msi = forged.receipt.msi.as_mut().unwrap();
            msi.scenario = compile(&changed);
            msi.scenario_sha256 = canonical_hash(&msi.scenario).unwrap();
            assert!(forged.validate().is_err());
        }
        let mut forged = next;
        forged.run_plan.trust_deltas = old.run_plan.trust_deltas;
        forged.receipt.run_plan_sha256 = forged.run_plan.hash().unwrap();
        assert!(forged.validate().is_err());
    }

    #[test]
    fn machine_x86_msi_capture_preparation_binds_distinct_action_and_template() {
        let mut project = msi_project();
        project.scenarios[0].steps = vec![aiw_schema::ScenarioStep::Install];
        let id = project.scenarios[0].id.clone();
        let mut binding = fake_msi_application();
        binding.scenario =
            aiw_provider_wsb::compile_generic_msi_install(&project, &id, None, true).unwrap();
        binding.scenario_sha256 = canonical_hash(&binding.scenario).unwrap();
        let old = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            binding.clone(),
        )
        .unwrap();
        let aiw_schema::ApplicationSource::Msi(source) = &mut project.application else {
            unreachable!()
        };
        source.architecture = aiw_schema::ApplicationArchitecture::X86;
        let contract = aiw_provider_wsb::MachineX86MsiCaptureContract {
            root_relative_path: r"Vendor\Product".into(),
            installer_architecture: aiw_schema::ApplicationArchitecture::X86,
            package_template: "Intel;1033".into(),
        };
        let compile = |value| {
            aiw_provider_wsb::compile_machine_x86_msi_capture(&project, &id, value).unwrap()
        };
        binding.scenario = compile(&contract);
        binding.scenario_sha256 = canonical_hash(&binding.scenario).unwrap();
        let next = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            binding,
        )
        .unwrap();
        next.validate().unwrap();
        assert_eq!(
            next.receipt.schema_version,
            MACHINE_X86_MSI_CAPTURE_PREPARATION
        );
        assert_eq!(
            next.run_plan.schema,
            aiw_orchestrator::MACHINE_X86_MSI_CAPTURE_RUN_PLAN_SCHEMA
        );
        assert_ne!(next.run_plan.hash().unwrap(), old.run_plan.hash().unwrap());
        let wire = serde_json::to_value(&next.run_plan).unwrap();
        assert_eq!(wire["actions"][2]["machineX86Capture"], true);
        assert!(
            serde_json::to_value(&old.run_plan).unwrap()["actions"][2]
                .get("machineX86Capture")
                .is_none()
        );
        assert!(
            next.run_plan
                .trust_deltas
                .iter()
                .any(|delta| delta.contains("Intel;1033") && delta.contains("Program Files (x86)"))
        );
        let mut forged = next.clone();
        let mut changed = contract.clone();
        changed.package_template = ";1033".into();
        let msi = forged.receipt.msi.as_mut().unwrap();
        msi.scenario = compile(&changed);
        msi.scenario_sha256 = canonical_hash(&msi.scenario).unwrap();
        assert!(forged.validate().is_err());
        let mut user_project = project.clone();
        user_project.scenarios[0].steps =
            vec![aiw_schema::ScenarioStep::InstallMsiForCurrentUser {
                timeout_seconds: 300,
            }];
        let mut user_binding = next.receipt.msi.clone().unwrap();
        user_binding.scenario =
            aiw_provider_wsb::compile_current_user_x86_msi_capture(&user_project, &id, &contract)
                .unwrap();
        user_binding.scenario_sha256 = canonical_hash(&user_binding.scenario).unwrap();
        let user = build_wsb_msi_preparation(
            "run-one",
            &user_project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            user_binding,
        )
        .unwrap();
        user.validate().unwrap();
        assert_eq!(user.receipt.schema_version, next.receipt.schema_version);
        assert_eq!(user.run_plan.schema, next.run_plan.schema);
        assert_ne!(user.run_plan.hash().unwrap(), next.run_plan.hash().unwrap());
        let wire = serde_json::to_value(&user.run_plan).unwrap();
        assert_eq!(wire["actions"][2]["currentUserX86Capture"], true);
        assert!(wire["actions"][2].get("machineX86Capture").is_none());
        assert!(user.run_plan.trust_deltas.iter().any(
            |delta| delta.contains("ordinary user") && delta.contains("LocalAppData Programs")
        ));
        let mut wrong = user.clone();
        wrong.run_plan = next.run_plan.clone();
        wrong.receipt.run_plan_sha256 = wrong.run_plan.hash().unwrap();
        assert!(wrong.validate().is_err());
        let mut forged = next;
        forged.receipt.schema_version = INSTALL_DISCOVERY_PREPARATION.into();
        assert!(forged.validate().is_err());
    }

    #[test]
    fn current_user_msi_capture_approval_binds_explicit_new_subtree_without_discovery() {
        let mut project = msi_project();
        project.scenarios[0].steps = vec![aiw_schema::ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        let id = project.scenarios[0].id.clone();
        let mut binding = fake_msi_application();
        binding.scenario =
            aiw_provider_wsb::compile_current_user_msi_install(&project, &id).unwrap();
        binding.scenario_sha256 = canonical_hash(&binding.scenario).unwrap();
        let install_only = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            binding.clone(),
        )
        .unwrap();
        let install_wire = serde_json::to_value(&binding.scenario).unwrap();
        assert!(install_wire.get("captureRootRelativePath").is_none());
        assert!(install_wire.get("reviewedEntryPoint").is_none());
        assert!(
            !install_only
                .receipt
                .msi
                .as_ref()
                .unwrap()
                .scenario
                .is_capture()
        );

        binding.scenario =
            aiw_provider_wsb::compile_current_user_msi_capture(&project, &id, r"Vendor\Product")
                .unwrap();
        binding.scenario_sha256 = canonical_hash(&binding.scenario).unwrap();
        let capture = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            binding,
        )
        .unwrap();
        capture.validate().unwrap();
        assert_eq!(capture.wsb_plan, install_only.wsb_plan);
        assert_ne!(
            capture.run_plan.hash().unwrap(),
            install_only.run_plan.hash().unwrap()
        );
        assert!(capture.receipt.approval_required);
        assert!(!capture.receipt.provider_acquired);
        let msi = capture.receipt.msi.as_ref().unwrap();
        assert!(msi.scenario.is_current_user_capture());
        assert!(msi.scenario.reviewed_entry_point.is_none());
        assert!(msi.scenario.launch_path.is_empty());
        assert!(msi_trust_delta(msi).contains(r"Vendor\Product"));
        assert!(msi_trust_delta(msi).contains("fresh ordinary user"));
        assert!(msi_trust_delta(msi).contains("unmanaged registration"));
        assert!(msi_trust_delta(msi).contains("verified same-user account/profile cleanup"));

        let mut changed = capture.clone();
        let changed_msi = changed.receipt.msi.as_mut().unwrap();
        changed_msi.scenario =
            aiw_provider_wsb::compile_current_user_msi_capture(&project, &id, "Other").unwrap();
        changed_msi.scenario_sha256 = canonical_hash(&changed_msi.scenario).unwrap();
        assert!(
            changed.validate().is_err(),
            "a changed root must not reuse the prior approved plan"
        );
        let mut forged = capture.clone();
        forged.run_plan.trust_deltas = install_only.run_plan.trust_deltas;
        forged.receipt.run_plan_sha256 = forged.run_plan.hash().unwrap();
        assert!(
            forged.validate().is_err(),
            "install-only disclosure must not authorize capture"
        );
    }

    #[test]
    fn reviewed_msi_preparation_binds_observed_protocol_and_prior_selection_in_the_approval() {
        let mut project = msi_project();
        let aiw_schema::ApplicationSource::Msi(source) = &mut project.application else {
            unreachable!()
        };
        source.entry_points[0].path = r"Vendor\Tool.exe".into();
        let aiw_schema::ScenarioStep::WaitForProcess { image, .. } =
            &mut project.scenarios[0].steps[2]
        else {
            unreachable!()
        };
        *image = "Tool.exe".into();
        let mut ready = readiness();
        let protocol = aiw_probe::WindowsSandboxCliAdapter::from_version("0.8.115.0")
            .unwrap()
            .protocol();
        ready.provider_package.as_mut().unwrap().version = protocol.cli_version.clone();
        ready.provider_binary.as_mut().unwrap().version = Some(protocol.cli_version.clone());
        ready.cli_protocol = Some(protocol.clone());
        let mut binding = fake_msi_application();
        let code = "{A1234567-89AB-CDEF-0123-456789ABCDEF}".to_owned();
        let reviewed = aiw_provider_wsb::MsiReviewedEntryPoint {
            schema_version: aiw_provider_wsb::MSI_ENTRY_POINT_SELECTION_VERSION.into(),
            source_run_id: "prior-run".into(),
            source_receipt_sha256: "a".repeat(64),
            source_evidence_root_hash: "b".repeat(64),
            source_project_revision_sha256: "c".repeat(64),
            installer_sha256: binding.staged_payload.sha256.clone(),
            product_code: code.clone(),
            candidate: aiw_provider_wsb::MsiLaunchCandidate {
                component_code: code,
                relative_path: r"Vendor\Tool.exe".into(),
                size_bytes: 987,
                sha256: "d".repeat(64),
            },
        };
        binding.scenario = aiw_provider_wsb::compile_reviewed_msi_launch(
            &project,
            "install-launch-close",
            "run-one",
            &reviewed,
        )
        .unwrap();
        binding.scenario_sha256 = canonical_hash(&binding.scenario).unwrap();
        let artifacts = build_wsb_msi_preparation(
            "run-one",
            &project,
            &ready,
            &workspace(),
            &guest(),
            "now",
            binding,
        )
        .unwrap();
        assert!(artifacts.receipt.approval_required);
        assert!(!artifacts.receipt.provider_acquired);
        assert_eq!(artifacts.receipt.provider_protocol, protocol);
        assert!(
            artifacts
                .run_plan
                .trust_deltas
                .iter()
                .any(|delta| delta.contains("prior-run")
                    && delta.contains(r"Vendor\Tool.exe")
                    && delta.contains(&reviewed.candidate.sha256))
        );
        let mut changed = artifacts.clone();
        let scenario = &mut changed.receipt.msi.as_mut().unwrap().scenario;
        scenario
            .reviewed_entry_point
            .as_mut()
            .unwrap()
            .source_receipt_sha256 = "e".repeat(64);
        assert!(changed.validate().is_err());

        // A reviewed generic operator artifact may stage exactly its typed
        // input. It is not the legacy document-transfer mode.
        let mut artifact_project = project.clone();
        artifact_project.scenarios[0].steps[3] = aiw_schema::ScenarioStep::WaitForUserClose {
            timeout_seconds: 60,
        };
        let contract = aiw_schema::OperatorArtifactContract {
            input: Some(aiw_schema::OperatorArtifactFile {
                leaf: "source.bin".into(),
                sha256: "e".repeat(64),
                size_bytes: 7,
            }),
            output: aiw_schema::OperatorArtifactFile {
                leaf: "result.bin".into(),
                sha256: "f".repeat(64),
                size_bytes: 8,
            },
        };
        artifact_project.scenarios[0].steps.insert(
            4,
            aiw_schema::ScenarioStep::VerifyOperatorArtifact { contract },
        );
        let mut artifact_binding = fake_msi_application();
        artifact_binding.scenario = aiw_provider_wsb::compile_reviewed_msi_launch(
            &artifact_project,
            "install-launch-close",
            "run-one",
            &reviewed,
        )
        .unwrap();
        artifact_binding.scenario_sha256 = canonical_hash(&artifact_binding.scenario).unwrap();
        let path = r"C:\AIW\run-one\tools\operator-input.bin";
        artifact_binding.staged_document = Some(WsbMsiDocument {
            staged_payload: BinaryIdentity {
                canonical_path: path.into(),
                sha256: "e".repeat(64),
                size_bytes: 7,
                version: None,
                signature_status: ReadinessState::Unknown,
            },
            staged_identity: identity(path, 'a'),
        });
        let prepared = build_wsb_msi_preparation(
            "run-one",
            &artifact_project,
            &ready,
            &workspace(),
            &guest(),
            "now",
            artifact_binding.clone(),
        )
        .unwrap();
        assert!(prepared.receipt.approval_required);
        assert!(!prepared.receipt.provider_acquired);
        assert!(prepared.validate().is_ok());
        assert!(
            prepared
                .run_plan
                .trust_deltas
                .join("\n")
                .contains(&"e".repeat(64))
        );
        let mut missing = artifact_binding.clone();
        missing.staged_document = None;
        assert!(missing.validate(&workspace()).is_err());
        let mut wrong = artifact_binding.clone();
        wrong
            .staged_document
            .as_mut()
            .unwrap()
            .staged_payload
            .sha256 = "a".repeat(64);
        assert!(wrong.validate(&workspace()).is_err());
        let mut unexpected = artifacts.receipt.msi.as_ref().unwrap().clone();
        unexpected.staged_document = artifact_binding.staged_document;
        assert!(unexpected.validate(&workspace()).is_err());

        let aiw_schema::ScenarioStep::Launch { arguments, .. } = &mut project.scenarios[0].steps[1]
        else {
            unreachable!()
        };
        arguments.push(aiw_provider_wsb::STANDARD_USER_DOCUMENT_EXERCISE_PATH.into());
        project.scenarios[0].steps[3] = aiw_schema::ScenarioStep::WaitForUserClose {
            timeout_seconds: 60,
        };
        let mut msi = fake_msi_application();
        msi.scenario = aiw_provider_wsb::compile_reviewed_msi_launch(
            &project,
            "install-launch-close",
            "run-one",
            &reviewed,
        )
        .unwrap();
        msi.scenario_sha256 = msi.scenario.canonical_sha256().unwrap();
        let edit = msi.scenario.document_exercise.clone().unwrap();
        let document = build_wsb_msi_preparation(
            "run-one",
            &project,
            &ready,
            &workspace(),
            &guest(),
            "now",
            msi,
        )
        .unwrap();
        let trust = document.run_plan.trust_deltas.join("\n");
        for field in [
            &edit.document_path,
            &edit.initial_sha256,
            &edit.expected_sha256,
        ] {
            assert!(trust.contains(field));
        }
        assert_ne!(
            artifacts.run_plan.hash().unwrap(),
            document.run_plan.hash().unwrap()
        );
        let recipe = crate::packaging_recipe::inspect_artifacts(&document)
            .unwrap()
            .recipe;
        assert_eq!(recipe.data.mode, "reviewedGuestDocumentEdit");
        assert_eq!(recipe.effective_launch_arguments, [edit.document_path]);
        assert!(
            recipe.data.staged_input_path.is_none() && recipe.data.retained_output_path.is_none()
        );
    }

    #[test]
    fn imported_msi_preparation_binds_the_distinct_profile_and_all_hashes() {
        let project = msi_project();
        let msi = fake_msi_application();
        let artifacts = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            msi,
        )
        .unwrap();
        assert_eq!(
            artifacts.receipt.schema_version,
            WSB_MSI_PREPARATION_RECEIPT_SCHEMA_VERSION
        );
        assert_eq!(
            artifacts.run_plan.schema,
            aiw_orchestrator::IMPORTED_MSI_RUN_PLAN_SCHEMA_VERSION
        );
        assert_eq!(artifacts.wsb_plan.probe.output, GUEST_MSI_RESULT);
        let receipt_msi = artifacts.receipt.msi.as_ref().unwrap();
        let [
            PlannedAction::AssessHost,
            PlannedAction::PrepareWorkspace,
            PlannedAction::ExecuteWindowsSandboxImportedMsiScenario {
                sandbox_plan_sha256,
                provider_sha256,
                guest_agent_sha256,
                workspace_identity_sha256,
                import_receipt_sha256,
                application_sha256,
                scenario_sha256,
                ..
            },
            PlannedAction::CollectEvidence,
        ] = artifacts.run_plan.actions.as_slice()
        else {
            panic!("MSI preparation did not produce the exact imported profile");
        };
        assert_eq!(sandbox_plan_sha256, &artifacts.receipt.wsb_plan_sha256);
        assert_eq!(provider_sha256, &artifacts.receipt.provider.sha256);
        assert_eq!(guest_agent_sha256, &artifacts.receipt.guest_agent.sha256);
        assert_eq!(
            workspace_identity_sha256,
            &artifacts.receipt.workspace_identity_sha256
        );
        assert_eq!(import_receipt_sha256, &receipt_msi.import_receipt_sha256);
        assert_eq!(application_sha256, &receipt_msi.staged_payload.sha256);
        assert_eq!(scenario_sha256, &receipt_msi.scenario_sha256);
        assert_eq!(
            artifacts.receipt.run_plan_sha256,
            artifacts.run_plan.hash().unwrap()
        );
        artifacts.validate().unwrap();
    }

    #[test]
    fn recipe_inspection_binds_settings_and_rejects_inconsistent_preparation() {
        let artifacts = build_wsb_msi_preparation(
            "run-one",
            &msi_project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            fake_msi_application(),
        )
        .unwrap();
        let inspect = crate::packaging_recipe::inspect_artifacts;
        let recipe = inspect(&artifacts).unwrap();
        assert_eq!(
            recipe.recipe_sha256,
            inspect(&artifacts).unwrap().recipe_sha256
        );
        assert_eq!(
            recipe.recipe.working_directory,
            r"C:\Program Files\Notepad++"
        );
        assert_eq!(recipe.recipe.data.mode, "fixedDocumentAssessment");
        assert!(
            recipe
                .recipe
                .sandbox_config
                .xml
                .contains("<Networking>Disable</Networking>")
        );
        assert!(
            recipe
                .recipe
                .sandbox_config
                .xml
                .contains("<ReadOnly>false</ReadOnly>")
        );
        assert_eq!(
            recipe.recipe.preparation.run_plan_sha256,
            artifacts.run_plan.hash().unwrap()
        );
        for field in ["source", "scenario", "grant", "approval"] {
            let mut changed = artifacts.clone();
            match field {
                "source" => {
                    changed.receipt.msi.as_mut().unwrap().staged_payload.sha256 = "f".repeat(64)
                }
                "scenario" => changed
                    .receipt
                    .msi
                    .as_mut()
                    .unwrap()
                    .scenario
                    .launch_arguments
                    .push("-plugin".into()),
                "grant" => changed.wsb_plan.mappings[0].host_folder = r"C:\Users".into(),
                "approval" => changed.run_plan.trust_deltas.clear(),
                _ => unreachable!(),
            }
            assert!(inspect(&changed).is_err(), "{field}");
        }
    }

    #[test]
    fn recipe_scratch_lifetime_change_changes_inspection_hash() {
        let inspect = |seconds| {
            let mut project = msi_project();
            project.scenarios[0].steps[3] = aiw_schema::ScenarioStep::WaitForUserClose {
                timeout_seconds: seconds,
            };
            let mut msi = fake_msi_application();
            msi.scenario =
                aiw_provider_wsb::compile_imported_msi_scenario(&project, "install-launch-close")
                    .unwrap();
            msi.scenario_sha256 = msi.scenario.canonical_sha256().unwrap();
            let artifacts = build_wsb_msi_preparation(
                "run-one",
                &project,
                &readiness(),
                &workspace(),
                &guest(),
                "now",
                msi,
            )
            .unwrap();
            crate::packaging_recipe::inspect_artifacts(&artifacts).unwrap()
        };
        let short = inspect(30);
        let long = inspect(60);
        assert_ne!(short.recipe_sha256, long.recipe_sha256);
        assert_eq!(short.recipe.data.mode, "ephemeralInteractiveScratch");
        assert!(short.recipe.data.retained_output_path.is_none());
        assert!(short.recipe.effective_launch_arguments.is_empty());
    }

    #[test]
    fn local_settings_preparation_discloses_the_fixed_adaptation() {
        let mut project = msi_project();
        let aiw_schema::ScenarioStep::Launch { arguments, .. } = &mut project.scenarios[0].steps[1]
        else {
            panic!("launch")
        };
        arguments.push(aiw_provider_wsb::NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.into());
        let mut msi = fake_msi_application();
        msi.scenario =
            aiw_provider_wsb::compile_imported_msi_scenario(&project, "install-launch-close")
                .unwrap();
        msi.scenario_sha256 = msi.scenario.canonical_sha256().unwrap();
        let artifacts = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            msi,
        )
        .unwrap();
        let inspection = crate::packaging_recipe::inspect_artifacts(&artifacts).unwrap();
        assert_eq!(
            inspection.recipe.settings_directory.as_deref(),
            Some(aiw_provider_wsb::NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_DIRECTORY)
        );
        assert_eq!(
            inspection.recipe.effective_launch_arguments[0],
            aiw_provider_wsb::NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT
        );
        assert!(artifacts.run_plan.trust_deltas[0].contains("no additional host mappings"));
        assert!(
            artifacts.run_plan.trust_deltas[0]
                .contains(aiw_provider_wsb::NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_DIRECTORY)
        );
        let profile = crate::WsbLaunchProfile {
            schema_version: "aiw.dev/wsb-local-settings-launch-profile/v0alpha1".into(),
            evidence: crate::WsbMsiReportSetInput {
                schema_version: crate::WSB_MSI_REPORT_SET_INPUT_SCHEMA.into(),
                entries: vec![],
            },
            comparison_sha256: "a".repeat(64),
            application_sha256: artifacts
                .receipt
                .msi
                .as_ref()
                .unwrap()
                .staged_payload
                .sha256
                .clone(),
            project_revision_sha256: artifacts.receipt.project_revision_sha256.clone(),
            scenario_sha256: artifacts
                .receipt
                .msi
                .as_ref()
                .unwrap()
                .scenario_sha256
                .clone(),
            guest_agent_sha256: artifacts.receipt.guest_agent.sha256.clone(),
        };
        // This exercises only the preparation matcher. Production re-verifies
        // the profile's evidence and independent hash before reaching it.
        let recorded = crate::assessment_report::recorded_execution(&artifacts).unwrap();
        let check = crate::launch_profile::match_preparation;
        check(&profile, &recorded, &artifacts).unwrap();
        for field in [
            "applicationSha256",
            "projectRevisionSha256",
            "scenarioSha256",
            "guestAgentSha256",
        ] {
            let mut changed = serde_json::to_value(&profile).unwrap();
            changed[field] = serde_json::json!("f".repeat(64));
            let changed = serde_json::from_value(changed).unwrap();
            assert!(check(&changed, &recorded, &artifacts).is_err(), "{field}");
        }
        let mut changed = recorded.clone();
        changed.provider.sha256 = "f".repeat(64);
        assert!(check(&profile, &changed, &artifacts).is_err());
        let mut changed = recorded.clone();
        changed.provider_package.version = "different".into();
        assert!(check(&profile, &changed, &artifacts).is_err());
        let mut changed = recorded.clone();
        changed.normalized_sandbox_config_sha256 = "f".repeat(64);
        assert!(check(&profile, &changed, &artifacts).is_err());
        let mut changed = recorded.clone();
        changed.host_os_version = Some(aiw_probe::WindowsVersionObservation {
            major: 10,
            minor: 0,
            build: 28000,
            revision: 1,
            observer_architecture: "x86_64".into(),
        });
        assert!(check(&profile, &changed, &artifacts).is_err());
    }

    #[test]
    fn transfer_preparation_approval_discloses_retained_input_and_output() {
        let mut project = msi_project();
        project.scenarios[0].steps[3] = aiw_schema::ScenarioStep::WaitForUserClose {
            timeout_seconds: 60,
        };
        let mut msi = fake_msi_application();
        msi.scenario = aiw_provider_wsb::compile_notepad_plus_plus_msi_scenario_with_document(
            &project,
            "install-launch-close",
            &"e".repeat(64),
            7,
        )
        .unwrap();
        msi.scenario_sha256 = msi.scenario.canonical_sha256().unwrap();
        let path = r"C:\AIW\run-one\tools\document-input.txt";
        msi.staged_document = Some(WsbMsiDocument {
            staged_payload: BinaryIdentity {
                canonical_path: path.into(),
                sha256: "e".repeat(64),
                size_bytes: 7,
                version: None,
                signature_status: ReadinessState::Unknown,
            },
            staged_identity: identity(path, 'a'),
        });
        let artifacts = build_wsb_msi_preparation(
            "run-one",
            &project,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            msi,
        )
        .unwrap();
        let warnings = artifacts.run_plan.trust_deltas.join("\n");
        assert!(warnings.contains("retains the staged input and receipt-bound output"));
        assert!(warnings.contains("export requires a separate explicit command"));
        assert!(warnings.contains(&"e".repeat(64)));
        assert!(!warnings.contains("all user data is discarded"));
        assert_eq!(
            artifacts.receipt.schema_version,
            WSB_MSI_DOCUMENT_PREPARATION_RECEIPT_SCHEMA_VERSION
        );
        let recipe = crate::packaging_recipe::inspect_artifacts(&artifacts).unwrap();
        assert_eq!(recipe.recipe.data.mode, "boundedUtf8DocumentTransfer");
        assert_eq!(recipe.recipe.data.maximum_document_bytes, Some(1024 * 1024));
        assert!(recipe.recipe.data.retained_output_path.is_some());
        assert_eq!(
            recipe.recipe.effective_launch_arguments,
            [aiw_provider_wsb::STANDARD_USER_DOCUMENT_EXERCISE_PATH]
        );
        assert_eq!(
            recipe
                .recipe
                .scenario
                .interactive_document
                .unwrap()
                .input_sha256,
            "e".repeat(64)
        );
    }

    #[test]
    fn prepared_msi_installer_extent_follows_the_compiled_profile() {
        let mut install_only = msi_project();
        install_only.scenarios[0].steps.truncate(1);
        let workspace = workspace();
        for (project, limit) in [
            (install_only, 512 * 1024 * 1024),
            (msi_project(), 128 * 1024 * 1024),
        ] {
            let mut application = fake_msi_application();
            application.scenario = aiw_provider_wsb::compile_imported_msi_scenario(
                &project,
                &application.scenario.scenario_id,
            )
            .unwrap();
            application.scenario_sha256 = canonical_hash(&application.scenario).unwrap();
            let prepare = |size_bytes| {
                let mut application = application.clone();
                application.staged_payload.size_bytes = size_bytes;
                application.import_receipt.size_bytes = size_bytes;
                application.import_receipt.source.size_bytes = size_bytes;
                application.import_receipt_sha256 = hex::encode(Sha256::digest(
                    serde_json::to_vec(&application.import_receipt).unwrap(),
                ));
                build_wsb_msi_preparation(
                    "run-one",
                    &project,
                    &readiness(),
                    &workspace,
                    &guest(),
                    "now",
                    application,
                )
            };
            prepare(limit).unwrap().validate().unwrap();
            let size = limit + 1;
            let error = prepare(size).unwrap_err().to_string();
            assert!(error.contains(&format!("{size} bytes")), "{error}");
            assert!(error.contains(&format!("1 to {limit} bytes")), "{error}");
        }
    }

    #[test]
    fn imported_msi_preparation_rejects_source_project_scenario_and_staged_hash_drift() {
        let readiness = readiness();
        let workspace = workspace();
        let guest = guest();

        let mut source_kind = fake_msi_application();
        source_kind.import_receipt.source_kind = aiw_probe::ApplicationInspectionKind::Exe;
        assert!(
            build_wsb_msi_preparation(
                "run-one",
                &msi_project(),
                &readiness,
                &workspace,
                &guest,
                "now",
                source_kind,
            )
            .is_err()
        );

        let mut changed_project = msi_project();
        if let aiw_schema::ApplicationSource::Msi(source) = &mut changed_project.application {
            source.sha256 = "0".repeat(64);
        } else {
            panic!("MSI fixture did not contain an MSI application source");
        }
        assert!(
            build_wsb_msi_preparation(
                "run-one",
                &changed_project,
                &readiness,
                &workspace,
                &guest,
                "now",
                fake_msi_application(),
            )
            .is_err()
        );

        let mut changed_scenario = fake_msi_application();
        changed_scenario.scenario.scenario_id = "changed-scenario".to_owned();
        assert!(
            build_wsb_msi_preparation(
                "run-one",
                &msi_project(),
                &readiness,
                &workspace,
                &guest,
                "now",
                changed_scenario,
            )
            .is_err()
        );

        let mut changed_staged_hash = fake_msi_application();
        changed_staged_hash.staged_payload.sha256 = "0".repeat(64);
        assert!(
            build_wsb_msi_preparation(
                "run-one",
                &msi_project(),
                &readiness,
                &workspace,
                &guest,
                "now",
                changed_staged_hash,
            )
            .is_err()
        );
    }

    #[test]
    fn msi_preparation_rejects_v1_receipt_and_golden_preparation_stays_v1_without_msi() {
        let msi_project_value = msi_project();
        let mut msi = build_wsb_msi_preparation(
            "run-one",
            &msi_project_value,
            &readiness(),
            &workspace(),
            &guest(),
            "now",
            fake_msi_application(),
        )
        .unwrap();
        msi.receipt.schema_version = WSB_PREPARATION_RECEIPT_SCHEMA_VERSION.to_owned();
        assert!(msi.receipt.validate().is_err());

        let golden = build_wsb_preparation(
            "run-one",
            &project(),
            &readiness(),
            &workspace(),
            &guest(),
            "now",
        )
        .unwrap();
        assert_eq!(
            golden.receipt.schema_version,
            WSB_PREPARATION_RECEIPT_SCHEMA_VERSION
        );
        assert!(golden.receipt.msi.is_none());
        assert_eq!(
            golden.run_plan.schema,
            aiw_orchestrator::RUN_PLAN_SCHEMA_VERSION
        );
        assert!(matches!(
            golden.run_plan.actions.as_slice(),
            [
                PlannedAction::AssessHost,
                PlannedAction::PrepareWorkspace,
                PlannedAction::ExecuteWindowsSandboxGoldenProbe { .. },
                PlannedAction::CollectEvidence
            ]
        ));
    }
}

#[cfg(all(test, windows))]
#[path = "preparation/static_provider_tests.rs"]
mod static_provider_tests;
