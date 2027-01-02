//! Strict request and result contracts for the fixed imported-MSI guest profile.

use aiw_evidence::canonical_json_bytes;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::CompiledMsiScenario;

pub const IMPORTED_MSI_GUEST_REQUEST_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha1";
pub const IMPORTED_MSI_OBSERVATION_REQUEST_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha2";
pub const IMPORTED_MSI_SCENARIO_RESULT_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha1";
pub const IMPORTED_MSI_DOCUMENT_SCENARIO_RESULT_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha3";

pub const GENERIC_INSTALL_REQUEST_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha3";
const GENERIC_INSTALL_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha4";
pub const REVIEWED_MSI_LAUNCH_REQUEST_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha4";
const REVIEWED_MSI_LAUNCH_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha5";
const REVIEWED_MSI_OPERATOR_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha6";
const REVIEWED_MSI_DOCUMENT_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha7";
pub const REVIEWED_MSI_CAPTURE_REQUEST_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha5";
pub const REVIEWED_MSI_CAPTURE_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha9";
pub const CURRENT_USER_MSI_CAPTURE_REQUEST_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha6";
pub const CURRENT_USER_MSI_CAPTURE_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha10";
pub const CURRENT_USER_MSI_INSTALLED_OPERATOR_REQUEST_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha7";
pub const CURRENT_USER_MSI_INSTALLED_OPERATOR_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha11";
pub const CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_REQUEST_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha9";
pub const CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha13";
pub const MACHINE_X86_MSI_CAPTURE_REQUEST_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-guest-request/v0alpha8";
pub const MACHINE_X86_MSI_CAPTURE_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha12";
pub const CURRENT_USER_MSI_CLIENT_IMAGE_PATH: &str = r"C:\Windows\System32\msiexec.exe";
const REVIEWED_MSI_ARTIFACT_RESULT_VERSION: &str =
    "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha8";
pub const MAX_MSI_LAUNCH_CANDIDATES: usize = 32;
pub const MAX_MSI_CANDIDATE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiLaunchCandidate {
    pub component_code: String,
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

impl MsiLaunchCandidate {
    fn structurally_valid(&self) -> bool {
        let path = &self.relative_path;
        crate::validate_msi_product_code(&self.component_code).is_ok()
            && (1..=MAX_MSI_CANDIDATE_BYTES).contains(&self.size_bytes)
            && lower_hex_sha256(&self.sha256)
            && path.len() <= 240
            && path.to_ascii_lowercase().ends_with(".exe")
            && !path.contains(['/', ':', '<', '>', '"', '|', '?', '*'])
            && !path.chars().any(char::is_control)
            && path
                .split('\\')
                .all(|part| !part.is_empty() && !part.ends_with(['.', ' ']))
    }
}

pub const MSI_ENTRY_POINT_SELECTION_VERSION: &str =
    "aiw.dev/wsb-msi-entry-point-selection/v0alpha1";

/// Prior installation evidence for one executable. The shape is validatable
/// on both host and guest; neither a valid record nor its hash grants launch.
#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiReviewedEntryPoint {
    pub schema_version: String,
    pub source_run_id: String,
    pub source_receipt_sha256: String,
    pub source_evidence_root_hash: String,
    pub source_project_revision_sha256: String,
    pub installer_sha256: String,
    pub product_code: String,
    pub candidate: MsiLaunchCandidate,
}

impl MsiReviewedEntryPoint {
    /// Bind selection evidence to the exact approved installer in a different
    /// run. The runner must also independently reopen the source evidence when
    /// preparing a fresh approval; this guard alone cannot verify provenance.
    pub fn validate_for_fresh_run(
        &self,
        run_id: &str,
        installer_sha256: &str,
    ) -> Result<(), ImportedMsiRequestError> {
        if !valid_id(run_id) || self.source_run_id == run_id {
            return Err(ImportedMsiRequestError::ScenarioBindingMismatch);
        }
        self.validate_for_installer(installer_sha256)
    }

    pub(crate) fn validate_for_installer(
        &self,
        installer_sha256: &str,
    ) -> Result<(), ImportedMsiRequestError> {
        if self.schema_version != MSI_ENTRY_POINT_SELECTION_VERSION
            || !valid_id(&self.source_run_id)
            || !lower_hex_sha256(&self.source_receipt_sha256)
            || !lower_hex_sha256(&self.source_evidence_root_hash)
            || !lower_hex_sha256(&self.source_project_revision_sha256)
            || !lower_hex_sha256(&self.installer_sha256)
            || self.installer_sha256 != installer_sha256
            || crate::validate_msi_product_code(&self.product_code).is_err()
            || !self.candidate.structurally_valid()
        {
            return Err(ImportedMsiRequestError::ScenarioBindingMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiCurrentUserRegistration {
    pub context: crate::StandardUserRuntimeContext,
    pub installer_token: aiw_token::TokenEvidence,
    pub before: crate::MsiMachineProductState,
    pub after: crate::MsiMachineProductState,
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiInstallDiscovery {
    pub product_code: String,
    pub before_install: crate::MsiMachineProductState,
    pub after_install: crate::MsiMachineProductState,
    pub candidates: Vec<MsiLaunchCandidate>,
    pub candidate_scan_complete: bool,
    /// Windows Installer reported a local executable key path outside Program
    /// Files. No path, file identity, or launch authority is exported.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reported_executable_outside_launch_root: bool,
    /// Independently measured registration under the exact ordinary installer token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user: Option<MsiCurrentUserRegistration>,
}

/// Check that receipt-bound evidence contains exactly the discovery reported by
/// the matching install-only scenario. These are worker observations.
pub fn verify_msi_install_discovery(
    bytes: &[u8],
    evidence_root: &str,
    request: &ImportedMsiGuestRequest,
    result: &ImportedMsiScenarioResult,
) -> Result<(), String> {
    result
        .validate_for_request(request)
        .map_err(|error| error.to_string())?;
    if !(request.scenario.is_generic_install_only()
        || request.scenario.is_reviewed_launch()
        || request.scenario.is_capture()
        || request.scenario.is_current_user_installed_operator())
    {
        return Ok(());
    }
    let records = crate::application_token::verified_application_records(bytes, evidence_root)?;
    let mut reports = records
        .iter()
        .filter(|record| record.kind == "importedMsiScenario");
    let report = reports.next().ok_or("missing MSI discovery evidence")?;
    if reports.next().is_some() || report.source != "aiw-guest-agent" {
        return Err("duplicate or foreign MSI discovery evidence".into());
    }
    let recorded: ImportedMsiScenarioResult =
        serde_json::from_value(report.payload.clone()).map_err(|error| error.to_string())?;
    if recorded != *result {
        return Err("MSI discovery evidence contradicts the scenario result".into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn install_discovery_requires_registration_and_bounded_candidate_paths() {
    use crate::MsiMachineProductState::{Installed, NotRegistered};

    let code = "{A1234567-89AB-CDEF-0123-456789ABCDEF}".to_owned();
    let candidate = MsiLaunchCandidate {
        component_code: code.clone(),
        relative_path: r"Vendor\Tool.exe".into(),
        size_bytes: 1024,
        sha256: "a".repeat(64),
    };
    let mut discovery = MsiInstallDiscovery {
        product_code: code,
        before_install: NotRegistered,
        after_install: Installed,
        candidates: vec![candidate.clone()],
        candidate_scan_complete: true,
        reported_executable_outside_launch_root: false,
        current_user: None,
    };
    assert!(discovery.validate().is_ok());
    let legacy = serde_json::to_value(&discovery).unwrap();
    assert!(legacy.get("reportedExecutableOutsideLaunchRoot").is_none());
    assert_eq!(
        serde_json::from_value::<MsiInstallDiscovery>(legacy.clone()).unwrap(),
        discovery
    );
    discovery.reported_executable_outside_launch_root = true;
    let observed = serde_json::to_value(&discovery).unwrap();
    assert_eq!(observed["reportedExecutableOutsideLaunchRoot"], true);
    assert_eq!(observed["candidates"], legacy["candidates"]);
    assert_eq!(
        serde_json::from_value::<MsiInstallDiscovery>(observed).unwrap(),
        discovery
    );
    assert_eq!(
        discovery.select_candidate(r"Vendor\Tool.exe"),
        Some(&candidate)
    );
    assert!(discovery.select_candidate(r"vendor\Tool.exe").is_none());
    assert!(discovery.select_candidate(r"Vendor\.\Tool.exe").is_none());
    assert_eq!(
        discovery.match_reviewed_candidate(&discovery.product_code, &candidate),
        Some(&candidate)
    );
    assert!(
        discovery
            .match_reviewed_candidate("{B1234567-89AB-CDEF-0123-456789ABCDEF}", &candidate)
            .is_none()
    );
    for change in 0..4 {
        let mut mismatched = candidate.clone();
        match change {
            0 => mismatched.component_code = "{B1234567-89AB-CDEF-0123-456789ABCDEF}".into(),
            1 => mismatched.relative_path = r"vendor\Tool.exe".into(),
            2 => mismatched.size_bytes += 1,
            3 => mismatched.sha256 = "b".repeat(64),
            _ => unreachable!(),
        }
        assert!(
            discovery
                .match_reviewed_candidate(&discovery.product_code, &mismatched)
                .is_none()
        );
    }
    let selection = MsiReviewedEntryPoint {
        schema_version: MSI_ENTRY_POINT_SELECTION_VERSION.into(),
        source_run_id: "prior-run".into(),
        source_receipt_sha256: "b".repeat(64),
        source_evidence_root_hash: "c".repeat(64),
        source_project_revision_sha256: "d".repeat(64),
        installer_sha256: "e".repeat(64),
        product_code: discovery.product_code.clone(),
        candidate: candidate.clone(),
    };
    assert!(
        selection
            .validate_for_fresh_run("new-run", &"e".repeat(64))
            .is_ok()
    );
    assert!(
        selection
            .validate_for_fresh_run("prior-run", &"e".repeat(64))
            .is_err()
    );
    assert!(
        selection
            .validate_for_fresh_run("new-run", &"f".repeat(64))
            .is_err()
    );
    for field in 0..4 {
        let mut tampered = selection.clone();
        match field {
            0 => tampered.source_receipt_sha256.clear(),
            1 => tampered.source_project_revision_sha256.clear(),
            2 => tampered.source_evidence_root_hash.clear(),
            3 => tampered.candidate.relative_path = r"Vendor\..\Tool.exe".into(),
            _ => unreachable!(),
        }
        assert!(
            tampered
                .validate_for_fresh_run("new-run", &"e".repeat(64))
                .is_err()
        );
    }
    discovery.after_install = NotRegistered;
    assert!(discovery.select_candidate(r"Vendor\Tool.exe").is_none());
    assert!(discovery.validate().is_err());
    discovery.after_install = Installed;
    discovery.candidates[0].relative_path = r"Vendor\..\Tool.exe".into();
    assert!(discovery.validate().is_err());
    discovery.candidates = vec![candidate.clone(), candidate];
    assert!(discovery.validate().is_err());
}

impl MsiInstallDiscovery {
    /// Resolve one exact path from a valid discovery. No case or path aliases
    /// are interpreted as an operator's choice.
    pub fn select_candidate(&self, relative_path: &str) -> Option<&MsiLaunchCandidate> {
        self.validate().ok()?;
        self.candidates
            .iter()
            .find(|candidate| candidate.relative_path == relative_path)
    }

    /// Match a previously reviewed discovery against this worker's fresh
    /// observation. The exact product, component, path, size and digest must
    /// agree. This is evidence matching only: callers still need to hold and
    /// revalidate the executable that they actually launch.
    pub fn match_reviewed_candidate(
        &self,
        product_code: &str,
        reviewed: &MsiLaunchCandidate,
    ) -> Option<&MsiLaunchCandidate> {
        if self.product_code != product_code {
            return None;
        }
        self.select_candidate(&reviewed.relative_path)
            .filter(|observed| *observed == reviewed)
    }

    fn validate(&self) -> Result<(), ImportedMsiRequestError> {
        use crate::MsiMachineProductState::{Installed, NotRegistered};

        let scope_valid = if let Some(user) = &self.current_user {
            self.after_install == NotRegistered
                && user.before == NotRegistered
                && user.after == Installed
                && user.installer_token.process_id != 0
                && user.context.validate_token(&user.installer_token).is_ok()
                && self.candidates.is_empty()
                && !self.candidate_scan_complete
                && !self.reported_executable_outside_launch_root
        } else {
            self.after_install == Installed
        };
        let mut paths = std::collections::BTreeSet::new();
        if crate::validate_msi_product_code(&self.product_code).is_err()
            || self.before_install != NotRegistered
            || !scope_valid
            || self.candidates.len() > MAX_MSI_LAUNCH_CANDIDATES
            || self.candidates.iter().any(|candidate| {
                !candidate.structurally_valid()
                    || !paths.insert(candidate.relative_path.to_lowercase())
            })
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        Ok(())
    }
}

const STAGED_INSTALLER_PATH: &str = r"C:\AIW\Tools\application.msi";
const OUTPUT_ROOT: &str = r"C:\AIW\Output";
const SCENARIO_RESULT_PATH: &str = "scenario-result.json";
const EVIDENCE_LOG_PATH: &str = "evidence.jsonl";
const RECEIPT_PATH: &str = "completion.json";

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedMsiGuestRequest {
    pub schema_version: String,
    pub run_id: String,
    pub sandbox_id: String,
    pub config_sha256: String,
    pub request_sha256: String,
    pub agent_sha256: String,
    pub scenario: CompiledMsiScenario,
    pub scenario_sha256: String,
    pub installer_path: String,
    pub installer_sha256: String,
    pub installer_size_bytes: u64,
    pub import_receipt_sha256: String,
    pub output_root: String,
    pub scenario_result_path: String,
    pub evidence_log_path: String,
    pub receipt_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_observations: Option<crate::MsiRequiredObservations>,
}

impl ImportedMsiGuestRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: impl Into<String>,
        sandbox_id: impl Into<String>,
        config_sha256: impl Into<String>,
        agent_sha256: impl Into<String>,
        scenario: CompiledMsiScenario,
        installer_sha256: impl Into<String>,
        installer_size_bytes: u64,
        import_receipt_sha256: impl Into<String>,
    ) -> Result<Self, ImportedMsiRequestError> {
        let scenario_sha256 = scenario
            .canonical_sha256()
            .map_err(ImportedMsiRequestError::Scenario)?;
        let mut value = Self {
            schema_version: if scenario.is_intel_capture() {
                MACHINE_X86_MSI_CAPTURE_REQUEST_VERSION
            } else if scenario.is_current_user_intel_installed_operator() {
                CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
            } else if scenario.is_current_user_installed_operator() {
                CURRENT_USER_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
            } else if scenario.is_current_user_capture() {
                CURRENT_USER_MSI_CAPTURE_REQUEST_VERSION
            } else if scenario.is_reviewed_capture() {
                REVIEWED_MSI_CAPTURE_REQUEST_VERSION
            } else if scenario.is_reviewed_launch() {
                REVIEWED_MSI_LAUNCH_REQUEST_VERSION
            } else if scenario.is_generic_install_only() {
                GENERIC_INSTALL_REQUEST_VERSION
            } else {
                IMPORTED_MSI_GUEST_REQUEST_SCHEMA_VERSION
            }
            .to_owned(),
            run_id: run_id.into(),
            sandbox_id: sandbox_id.into(),
            config_sha256: config_sha256.into(),
            request_sha256: String::new(),
            agent_sha256: agent_sha256.into(),
            scenario,
            scenario_sha256,
            installer_path: STAGED_INSTALLER_PATH.to_owned(),
            installer_sha256: installer_sha256.into(),
            installer_size_bytes,
            import_receipt_sha256: import_receipt_sha256.into(),
            output_root: OUTPUT_ROOT.to_owned(),
            scenario_result_path: SCENARIO_RESULT_PATH.to_owned(),
            evidence_log_path: EVIDENCE_LOG_PATH.to_owned(),
            receipt_path: RECEIPT_PATH.to_owned(),
            required_observations: None,
        };
        value.validate_unbound()?;
        value.request_sha256 = value.recompute_request_sha256()?;
        value.validate()?;
        Ok(value)
    }

    pub fn with_required_observations(
        mut self,
        required: Option<crate::MsiRequiredObservations>,
    ) -> Result<Self, ImportedMsiRequestError> {
        self.validate()?;
        self.required_observations = required;
        self.schema_version = if self.scenario.is_intel_capture() {
            MACHINE_X86_MSI_CAPTURE_REQUEST_VERSION
        } else if self.scenario.is_current_user_intel_installed_operator() {
            CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
        } else if self.scenario.is_current_user_installed_operator() {
            CURRENT_USER_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
        } else if self.scenario.is_current_user_capture() {
            CURRENT_USER_MSI_CAPTURE_REQUEST_VERSION
        } else if self.scenario.is_reviewed_capture() {
            REVIEWED_MSI_CAPTURE_REQUEST_VERSION
        } else if self.scenario.is_reviewed_launch() {
            REVIEWED_MSI_LAUNCH_REQUEST_VERSION
        } else if self.scenario.is_generic_install_only() {
            GENERIC_INSTALL_REQUEST_VERSION
        } else if required.is_some() {
            IMPORTED_MSI_OBSERVATION_REQUEST_SCHEMA_VERSION
        } else {
            IMPORTED_MSI_GUEST_REQUEST_SCHEMA_VERSION
        }
        .into();
        self.request_sha256 = self.recompute_request_sha256()?;
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), ImportedMsiRequestError> {
        self.validate_unbound()?;
        if self.request_sha256 != self.recompute_request_sha256()? {
            return Err(ImportedMsiRequestError::RequestHashMismatch);
        }
        Ok(())
    }

    pub fn recompute_request_sha256(&self) -> Result<String, ImportedMsiRequestError> {
        self.validate_unbound()?;
        let mut value = serde_json::to_value(self)
            .map_err(|error| ImportedMsiRequestError::Canonicalization(error.to_string()))?;
        value["requestSha256"] = serde_json::Value::String(String::new());
        let bytes = canonical_json_bytes(&value)
            .map_err(|error| ImportedMsiRequestError::Canonicalization(error.to_string()))?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    /// Recomputes the canonical request binding with `requestSha256` blank.
    pub fn request_sha256(&self) -> Result<String, ImportedMsiRequestError> {
        self.recompute_request_sha256()
    }

    fn validate_unbound(&self) -> Result<(), ImportedMsiRequestError> {
        let expected_schema = if self.scenario.is_intel_capture() {
            if self.required_observations.is_some() {
                return Err(ImportedMsiRequestError::InvalidRequest);
            }
            MACHINE_X86_MSI_CAPTURE_REQUEST_VERSION
        } else if self.scenario.is_current_user_installed_operator() {
            if self.required_observations.is_some()
                || self
                    .scenario
                    .current_user_installed_operator
                    .as_ref()
                    .is_none_or(|contract| {
                        contract.operator.source_run_id == self.run_id
                            || !contract.valid_for_installer(&self.installer_sha256)
                    })
            {
                return Err(ImportedMsiRequestError::InvalidRequest);
            }
            if self.scenario.is_current_user_intel_installed_operator() {
                CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
            } else {
                CURRENT_USER_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
            }
        } else if self.scenario.is_current_user_capture() {
            if self.required_observations.is_some() {
                return Err(ImportedMsiRequestError::InvalidRequest);
            }
            CURRENT_USER_MSI_CAPTURE_REQUEST_VERSION
        } else if self.scenario.is_reviewed_capture() || self.scenario.is_reviewed_launch() {
            if self.required_observations.is_some() {
                return Err(ImportedMsiRequestError::InvalidRequest);
            }
            self.scenario
                .reviewed_entry_point
                .as_ref()
                .ok_or(ImportedMsiRequestError::InvalidRequest)?
                .validate_for_fresh_run(&self.run_id, &self.installer_sha256)?;
            if self.scenario.is_reviewed_capture() {
                REVIEWED_MSI_CAPTURE_REQUEST_VERSION
            } else {
                REVIEWED_MSI_LAUNCH_REQUEST_VERSION
            }
        } else if self.scenario.is_generic_install_only() {
            if self.required_observations.is_some() {
                return Err(ImportedMsiRequestError::InvalidRequest);
            }
            GENERIC_INSTALL_REQUEST_VERSION
        } else if let Some(required) = self.required_observations {
            required
                .validate_for(&self.scenario)
                .map_err(|_| ImportedMsiRequestError::InvalidRequest)?;
            IMPORTED_MSI_OBSERVATION_REQUEST_SCHEMA_VERSION
        } else {
            IMPORTED_MSI_GUEST_REQUEST_SCHEMA_VERSION
        };
        if self.schema_version != expected_schema
            || !valid_id(&self.run_id)
            || !canonical_sandbox_id(&self.sandbox_id)
            || !lower_hex_sha256(&self.config_sha256)
            || !lower_hex_sha256(&self.agent_sha256)
            || !lower_hex_sha256(&self.scenario_sha256)
            || !lower_hex_sha256(&self.installer_sha256)
            || !lower_hex_sha256(&self.import_receipt_sha256)
            || !(1..=self.scenario.max_installer_bytes()).contains(&self.installer_size_bytes)
            || self.installer_path != STAGED_INSTALLER_PATH
            || self.output_root != OUTPUT_ROOT
            || self.scenario_result_path != SCENARIO_RESULT_PATH
            || self.evidence_log_path != EVIDENCE_LOG_PATH
            || self.receipt_path != RECEIPT_PATH
        {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        self.scenario
            .validate()
            .map_err(ImportedMsiRequestError::Scenario)?;
        if self.scenario_sha256
            != self
                .scenario
                .canonical_sha256()
                .map_err(ImportedMsiRequestError::Scenario)?
            || self.scenario.application_sha256 != self.installer_sha256
        {
            return Err(ImportedMsiRequestError::ScenarioBindingMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportedMsiScenarioStatus {
    Succeeded,
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedMsiScenarioResult {
    pub schema_version: String,
    pub run_id: String,
    pub sandbox_id: String,
    pub config_sha256: String,
    pub request_sha256: String,
    pub agent_sha256: String,
    pub scenario_id: String,
    pub scenario_sha256: String,
    pub installer_sha256: String,
    pub status: ImportedMsiScenarioStatus,
    pub install_exit_code: i32,
    pub launch_process_id: u32,
    pub launch_exit_code: i32,
    pub process_observed: bool,
    pub graceful_close_requested: bool,
    pub process_closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_transfer: Option<ImportedMsiDocumentTransferResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_edit: Option<ReviewedMsiDocumentEdit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_artifact: Option<aiw_schema::OperatorArtifactContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_discovery: Option<MsiInstallDiscovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_payload: Option<MsiCapturedPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_capture: Option<CurrentUserMsiCaptureObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_installed_operator: Option<crate::CurrentUserMsiInstalledOperatorObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_x86_capture: Option<crate::MachineX86MsiCaptureObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_x86_capture: Option<crate::CurrentUserX86MsiCaptureObservation>,
}

/// New-profile facts only. The exact ordinary-user context and installer
/// token remain in the existing discovery.current_user, independent from
/// the captured file roster (which is not an MSI component key-path scan).
#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CurrentUserMsiCaptureObservation {
    pub job_empty: bool,
    pub process_session_id: u32,
    pub token_session_id: u32,
    pub agent_session_id: u32,
    pub installer_image_path: String,
    pub root_absent_before: bool,
    pub candidate_scan_complete: bool,
    pub candidates: Vec<crate::InstalledExeCandidate>,
    pub account_cleanup: crate::assessment_observation::AssessmentAccountCleanup,
}
impl CurrentUserMsiCaptureObservation {
    fn validate(&self, payload: &MsiCapturedPayload) -> Result<(), ImportedMsiRequestError> {
        if !self.job_empty
            || self.agent_session_id == 0
            || self.process_session_id != self.agent_session_id
            || self.token_session_id != self.agent_session_id
            || !self
                .installer_image_path
                .eq_ignore_ascii_case(CURRENT_USER_MSI_CLIENT_IMAGE_PATH)
            || !self.root_absent_before
            || !self.candidate_scan_complete
            || self.account_cleanup.environment_destroyed != Some(true)
            || self.account_cleanup.profile_unloaded != Some(true)
            || self.account_cleanup.account_deleted != Some(true)
            || !self.account_cleanup.errors.is_empty()
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        crate::validate_installed_exe_candidates(payload, &self.candidates)
            .map_err(|_| ImportedMsiRequestError::InvalidResult)
    }
}

pub const MSI_CAPTURE_ARCHIVE_LEAF: &str = "captured-payload.zip";
pub const MAX_MSI_CAPTURE_ENTRIES: usize = 2048;
pub const MAX_MSI_CAPTURE_RESULT_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_MSI_CAPTURE_EVIDENCE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_MSI_CAPTURE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_MSI_CAPTURE_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Source-neutral names for the exact existing captured-payload wire contract.
pub type InstalledCapturedPayload = MsiCapturedPayload;
pub const INSTALLED_CAPTURE_ARCHIVE_LEAF: &str = MSI_CAPTURE_ARCHIVE_LEAF;
pub const MAX_INSTALLED_CAPTURE_ENTRIES: usize = MAX_MSI_CAPTURE_ENTRIES;
pub const MAX_INSTALLED_CAPTURE_RESULT_BYTES: u64 = MAX_MSI_CAPTURE_RESULT_BYTES;
pub const MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES: u64 = MAX_MSI_CAPTURE_EVIDENCE_BYTES;
pub const MAX_INSTALLED_CAPTURE_BYTES: u64 = MAX_MSI_CAPTURE_BYTES;
pub const MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES: u64 = MAX_MSI_CAPTURE_ARCHIVE_BYTES;
/// A metadata commitment to one separately retained archive. The actual ZIP
/// roster and bytes require independent guest/host validation.
#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiCapturedPayload {
    pub root_relative_path: String,
    pub manifest: aiw_probe::PortableContentManifest,
    pub archive_sha256: String,
    pub archive_size_bytes: u64,
}

impl MsiCapturedPayload {
    pub fn validate(&self) -> Result<(), ImportedMsiRequestError> {
        if self.root_relative_path.contains('/')
            || !crate::assessment::safe_assessment_relative_path(
                &self.root_relative_path.replace('\\', "/"),
            )
            || !self.manifest.root_path.is_empty()
            || self.manifest.entries.len() > MAX_MSI_CAPTURE_ENTRIES
            || self.manifest.total_size_bytes > MAX_MSI_CAPTURE_BYTES
            || !lower_hex_sha256(&self.archive_sha256)
            || !(1..=MAX_MSI_CAPTURE_ARCHIVE_BYTES).contains(&self.archive_size_bytes)
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        crate::assessment::validate_manifest(&self.manifest)
            .map_err(|_| ImportedMsiRequestError::InvalidResult)
    }

    pub fn validate_for_scenario(
        &self,
        scenario: &CompiledMsiScenario,
    ) -> Result<(), ImportedMsiRequestError> {
        self.validate()?;
        scenario
            .validate()
            .map_err(ImportedMsiRequestError::Scenario)?;
        if scenario.is_intel_capture() {
            return if scenario
                .intel_capture_contract()
                .is_some_and(|contract| contract.root_relative_path == self.root_relative_path)
            {
                Ok(())
            } else {
                Err(ImportedMsiRequestError::ResultBindingMismatch)
            };
        }
        if scenario.is_current_user_capture() {
            return if scenario.capture_root_relative_path.as_deref()
                == Some(self.root_relative_path.as_str())
            {
                Ok(())
            } else {
                Err(ImportedMsiRequestError::ResultBindingMismatch)
            };
        }
        let reviewed = scenario
            .reviewed_entry_point
            .as_ref()
            .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?;
        if !scenario.is_reviewed_capture()
            || scenario.capture_root_relative_path.as_deref()
                != Some(self.root_relative_path.as_str())
        {
            return Err(ImportedMsiRequestError::ResultBindingMismatch);
        }
        let relative = crate::scenario::capture_entry_relative(
            &self.root_relative_path,
            &reviewed.candidate.relative_path,
        )
        .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?;
        if !self.manifest.entries.iter().any(|entry| {
            entry.relative_path == relative
                && entry.kind == aiw_probe::PortableContentEntryKind::File
                && entry.size_bytes == reviewed.candidate.size_bytes
                && entry.sha256.as_deref() == Some(reviewed.candidate.sha256.as_str())
        }) {
            return Err(ImportedMsiRequestError::ResultBindingMismatch);
        }
        Ok(())
    }
}

/// Digests measured in the guest before resume and after natural exit and job cleanup.
#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewedMsiDocumentEdit {
    pub initial_sha256: String,
    pub saved_sha256: String,
}

/// Receipt-bound measurements for the interactive text transfer profile.
/// The bytes themselves are published as a separate completion artifact so a
/// host can choose whether and where to export them.
#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedMsiDocumentTransferResult {
    pub input_sha256: String,
    pub input_size_bytes: u64,
    pub output_sha256: String,
    pub output_size_bytes: u64,
}

impl ImportedMsiDocumentTransferResult {
    pub fn validate(&self) -> Result<(), ImportedMsiRequestError> {
        if !lower_hex_sha256(&self.input_sha256)
            || !lower_hex_sha256(&self.output_sha256)
            || self.input_size_bytes > crate::MAX_INTERACTIVE_DOCUMENT_BYTES
            || self.output_size_bytes > crate::MAX_INTERACTIVE_DOCUMENT_BYTES
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        Ok(())
    }
}

impl ImportedMsiScenarioResult {
    pub fn succeeded(
        request: &ImportedMsiGuestRequest,
        install_exit_code: i32,
        launch_process_id: u32,
        launch_exit_code: i32,
    ) -> Result<Self, ImportedMsiRequestError> {
        Self::succeeded_with_document_transfer(
            request,
            install_exit_code,
            launch_process_id,
            launch_exit_code,
            None,
        )
    }

    pub fn succeeded_with_document_transfer(
        request: &ImportedMsiGuestRequest,
        install_exit_code: i32,
        launch_process_id: u32,
        launch_exit_code: i32,
        document_transfer: Option<ImportedMsiDocumentTransferResult>,
    ) -> Result<Self, ImportedMsiRequestError> {
        if request.scenario.is_reviewed_launch() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        Self::complete(
            request,
            install_exit_code,
            (launch_process_id, launch_exit_code),
            request.scenario.interactive_session_seconds.is_none(),
            None,
            document_transfer,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub fn discovered(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
    ) -> Result<Self, ImportedMsiRequestError> {
        Self::complete(
            request,
            0,
            (0, 0),
            false,
            None,
            None,
            None,
            Some(discovery),
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub fn captured(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        payload: MsiCapturedPayload,
    ) -> Result<Self, ImportedMsiRequestError> {
        if !request.scenario.is_reviewed_capture() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        let result = Self::complete(
            request,
            0,
            (0, 0),
            false,
            None,
            None,
            None,
            Some(discovery),
            Some(payload),
            None,
            None,
            None,
            None,
        )?;
        result.validate_for_request(request)?;
        Ok(result)
    }

    pub fn current_user_captured(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        payload: MsiCapturedPayload,
        observation: CurrentUserMsiCaptureObservation,
    ) -> Result<Self, ImportedMsiRequestError> {
        if !request.scenario.is_current_user_capture() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        let result = Self::complete(
            request,
            0,
            (0, 0),
            false,
            None,
            None,
            None,
            Some(discovery),
            Some(payload),
            Some(observation),
            None,
            None,
            None,
        )?;
        result.validate_for_request(request)?;
        Ok(result)
    }
    pub fn current_user_x86_captured(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        payload: MsiCapturedPayload,
        observation: crate::CurrentUserX86MsiCaptureObservation,
    ) -> Result<Self, ImportedMsiRequestError> {
        if !request.scenario.is_current_user_x86_capture() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        let result = Self::complete(
            request,
            0,
            (0, 0),
            false,
            None,
            None,
            None,
            Some(discovery),
            Some(payload),
            None,
            None,
            None,
            Some(observation),
        )?;
        result.validate_for_request(request)?;
        Ok(result)
    }
    pub fn machine_x86_captured(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        payload: MsiCapturedPayload,
        observation: crate::MachineX86MsiCaptureObservation,
    ) -> Result<Self, ImportedMsiRequestError> {
        if !request.scenario.is_machine_x86_capture() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        let result = Self::complete(
            request,
            0,
            (0, 0),
            false,
            None,
            None,
            None,
            Some(discovery),
            Some(payload),
            None,
            None,
            Some(observation),
            None,
        )?;
        result.validate_for_request(request)?;
        Ok(result)
    }
    pub fn current_user_installed_operator(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        observation: crate::CurrentUserMsiInstalledOperatorObservation,
    ) -> Result<Self, ImportedMsiRequestError> {
        if !request.scenario.is_current_user_installed_operator() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        let process_id = observation
            .operator
            .process
            .as_ref()
            .ok_or(ImportedMsiRequestError::InvalidResult)?
            .process_id;
        let result = Self::complete(
            request,
            0,
            (process_id, 0),
            false,
            None,
            None,
            None,
            Some(discovery),
            None,
            None,
            Some(observation),
            None,
            None,
        )?;
        result.validate_for_request(request)?;
        Ok(result)
    }
    pub fn reviewed_launch(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        process_id: u32,
        exit_code: i32,
        graceful_close_requested: bool,
    ) -> Result<Self, ImportedMsiRequestError> {
        Self::reviewed_launch_with_edit(
            request,
            discovery,
            process_id,
            exit_code,
            graceful_close_requested,
            None,
        )
    }

    pub fn reviewed_launch_with_edit(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        process_id: u32,
        exit_code: i32,
        graceful_close_requested: bool,
        document_edit: Option<ReviewedMsiDocumentEdit>,
    ) -> Result<Self, ImportedMsiRequestError> {
        if !request.scenario.is_reviewed_launch() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        let result = Self::complete(
            request,
            0,
            (process_id, exit_code),
            graceful_close_requested,
            document_edit,
            None,
            None,
            Some(discovery),
            None,
            None,
            None,
            None,
            None,
        )?;
        result.validate_for_request(request)?;
        Ok(result)
    }

    /// The caller supplies only the actually observed, matched artifact contract.
    pub fn reviewed_launch_with_artifact(
        request: &ImportedMsiGuestRequest,
        discovery: MsiInstallDiscovery,
        process_id: u32,
        exit_code: i32,
        observed: aiw_schema::OperatorArtifactContract,
    ) -> Result<Self, ImportedMsiRequestError> {
        if !request.scenario.is_reviewed_operator_artifact() {
            return Err(ImportedMsiRequestError::InvalidRequest);
        }
        let result = Self::complete(
            request,
            0,
            (process_id, exit_code),
            false,
            None,
            None,
            Some(observed),
            Some(discovery),
            None,
            None,
            None,
            None,
            None,
        )?;
        result.validate_for_request(request)?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn complete(
        request: &ImportedMsiGuestRequest,
        install_exit_code: i32,
        launch: (u32, i32),
        graceful_close_requested: bool,
        document_edit: Option<ReviewedMsiDocumentEdit>,
        document_transfer: Option<ImportedMsiDocumentTransferResult>,
        operator_artifact: Option<aiw_schema::OperatorArtifactContract>,
        install_discovery: Option<MsiInstallDiscovery>,
        captured_payload: Option<MsiCapturedPayload>,
        current_user_capture: Option<CurrentUserMsiCaptureObservation>,
        current_user_installed_operator: Option<crate::CurrentUserMsiInstalledOperatorObservation>,
        machine_x86_capture: Option<crate::MachineX86MsiCaptureObservation>,
        current_user_x86_capture: Option<crate::CurrentUserX86MsiCaptureObservation>,
    ) -> Result<Self, ImportedMsiRequestError> {
        let install_only =
            request.scenario.is_generic_install_only() || request.scenario.is_capture();
        let value = Self {
            schema_version: if request.scenario.is_intel_capture() {
                MACHINE_X86_MSI_CAPTURE_RESULT_VERSION.to_owned()
            } else if request.scenario.is_current_user_intel_installed_operator() {
                CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_RESULT_VERSION.to_owned()
            } else if request.scenario.is_current_user_installed_operator() {
                CURRENT_USER_MSI_INSTALLED_OPERATOR_RESULT_VERSION.to_owned()
            } else if request.scenario.is_current_user_capture() {
                CURRENT_USER_MSI_CAPTURE_RESULT_VERSION.to_owned()
            } else if request.scenario.is_reviewed_capture() {
                REVIEWED_MSI_CAPTURE_RESULT_VERSION.to_owned()
            } else if request.scenario.is_reviewed_operator_artifact() {
                REVIEWED_MSI_ARTIFACT_RESULT_VERSION.to_owned()
            } else if request.scenario.is_reviewed_document_edit() {
                REVIEWED_MSI_DOCUMENT_RESULT_VERSION.to_owned()
            } else if request.scenario.is_reviewed_operator_session() {
                REVIEWED_MSI_OPERATOR_RESULT_VERSION.to_owned()
            } else if request.scenario.is_reviewed_launch() {
                REVIEWED_MSI_LAUNCH_RESULT_VERSION.to_owned()
            } else if install_only {
                GENERIC_INSTALL_RESULT_VERSION.to_owned()
            } else if request.scenario.requires_document_transfer() {
                IMPORTED_MSI_DOCUMENT_SCENARIO_RESULT_SCHEMA_VERSION.to_owned()
            } else if request.scenario.interactive_session_seconds.is_some() {
                "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha2".to_owned()
            } else {
                IMPORTED_MSI_SCENARIO_RESULT_SCHEMA_VERSION.to_owned()
            },
            run_id: request.run_id.clone(),
            sandbox_id: request.sandbox_id.clone(),
            config_sha256: request.config_sha256.clone(),
            request_sha256: request.request_sha256.clone(),
            agent_sha256: request.agent_sha256.clone(),
            scenario_id: request.scenario.scenario_id.clone(),
            scenario_sha256: request.scenario_sha256.clone(),
            installer_sha256: request.installer_sha256.clone(),
            status: ImportedMsiScenarioStatus::Succeeded,
            install_exit_code,
            launch_process_id: launch.0,
            launch_exit_code: launch.1,
            document_edit,
            process_observed: !install_only,
            graceful_close_requested,
            process_closed: !install_only,
            document_transfer,
            operator_artifact,
            install_discovery,
            captured_payload,
            current_user_capture,
            current_user_installed_operator,
            machine_x86_capture,
            current_user_x86_capture,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ImportedMsiRequestError> {
        let interactive =
            self.schema_version == "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha2";
        let interactive_document =
            self.schema_version == IMPORTED_MSI_DOCUMENT_SCENARIO_RESULT_SCHEMA_VERSION;
        let current_user_capture = self.schema_version == CURRENT_USER_MSI_CAPTURE_RESULT_VERSION;
        let intel_installed_operator =
            self.schema_version == CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_RESULT_VERSION;
        let current_user_operator = self.schema_version
            == CURRENT_USER_MSI_INSTALLED_OPERATOR_RESULT_VERSION
            || intel_installed_operator;
        let intel_capture = self.schema_version == MACHINE_X86_MSI_CAPTURE_RESULT_VERSION;
        let machine_x86_capture = self.machine_x86_capture.is_some();
        let current_user_x86_capture = self.current_user_x86_capture.is_some();
        let capture = self.schema_version == REVIEWED_MSI_CAPTURE_RESULT_VERSION
            || current_user_capture
            || intel_capture;
        let install_only = self.schema_version == GENERIC_INSTALL_RESULT_VERSION || capture;
        if capture != self.captured_payload.is_some()
            || current_user_capture != self.current_user_capture.is_some()
            || current_user_operator != self.current_user_installed_operator.is_some()
            || intel_capture != (machine_x86_capture || current_user_x86_capture)
            || (machine_x86_capture && current_user_x86_capture)
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        if let Some(payload) = &self.captured_payload {
            payload.validate()?;
            if let Some(observed) = &self.current_user_capture {
                observed.validate(payload)?;
            }
        }
        let reviewed_launch = self.schema_version == REVIEWED_MSI_LAUNCH_RESULT_VERSION;
        let reviewed_document = self.schema_version == REVIEWED_MSI_DOCUMENT_RESULT_VERSION;
        let reviewed_artifact = self.schema_version == REVIEWED_MSI_ARTIFACT_RESULT_VERSION;
        let reviewed_operator = self.schema_version == REVIEWED_MSI_OPERATOR_RESULT_VERSION
            || reviewed_document
            || reviewed_artifact
            || current_user_operator;
        if reviewed_artifact != self.operator_artifact.is_some()
            || self
                .operator_artifact
                .as_ref()
                .is_some_and(|observed| !observed.valid())
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        if reviewed_document != self.document_edit.is_some() {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        if let Some(edit) = &self.document_edit
            && (edit.initial_sha256 != hex::encode(Sha256::digest(crate::DOCUMENT_INITIAL_TEXT))
                || edit.saved_sha256 != hex::encode(Sha256::digest(crate::DOCUMENT_EXPECTED_TEXT)))
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        if (self.schema_version != IMPORTED_MSI_SCENARIO_RESULT_SCHEMA_VERSION
            && !interactive
            && !interactive_document
            && !install_only
            && !reviewed_launch
            && !reviewed_operator)
            || !valid_id(&self.run_id)
            || !canonical_sandbox_id(&self.sandbox_id)
            || !lower_hex_sha256(&self.config_sha256)
            || !lower_hex_sha256(&self.request_sha256)
            || !lower_hex_sha256(&self.agent_sha256)
            || !valid_id(&self.scenario_id)
            || !lower_hex_sha256(&self.scenario_sha256)
            || !lower_hex_sha256(&self.installer_sha256)
            || self.status != ImportedMsiScenarioStatus::Succeeded
            || self.install_exit_code != 0
            || self.launch_exit_code != 0
            || (self.launch_process_id == 0) != install_only
            || self.process_observed == install_only
            || self.process_closed == install_only
            || self.graceful_close_requested
                == (interactive || interactive_document || install_only || reviewed_operator)
            || self.install_discovery.is_some()
                != (install_only || reviewed_launch || reviewed_operator)
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        if let Some(discovery) = &self.install_discovery {
            discovery.validate()?;
            if (current_user_capture || current_user_operator) && discovery.current_user.is_none() {
                return Err(ImportedMsiRequestError::InvalidResult);
            }
        }
        if let Some(observed) = &self.current_user_x86_capture {
            observed.validate(
                self.captured_payload
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::InvalidResult)?,
                self.install_discovery
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::InvalidResult)?,
                None,
            )?;
        }
        if let Some(observed) = &self.machine_x86_capture {
            observed.validate(
                self.captured_payload
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::InvalidResult)?,
                self.install_discovery
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::InvalidResult)?,
                None,
            )?;
        }
        if let Some(observed) = &self.current_user_installed_operator {
            observed.validate(
                self.install_discovery
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::InvalidResult)?,
                None,
                self.launch_process_id,
                intel_installed_operator,
            )?;
        }
        if interactive_document {
            self.document_transfer
                .as_ref()
                .ok_or(ImportedMsiRequestError::InvalidResult)?
                .validate()?;
        } else if self.document_transfer.is_some() {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        Ok(())
    }

    /// Verifies the result is a successful completion of this exact request.
    pub fn validate_for_request(
        &self,
        request: &ImportedMsiGuestRequest,
    ) -> Result<(), ImportedMsiRequestError> {
        request.validate()?;
        self.validate()?;
        let result_interactive = self.schema_version
            == "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha2"
            || self.schema_version == IMPORTED_MSI_DOCUMENT_SCENARIO_RESULT_SCHEMA_VERSION
            || self.schema_version == REVIEWED_MSI_OPERATOR_RESULT_VERSION
            || self.schema_version == REVIEWED_MSI_DOCUMENT_RESULT_VERSION
            || self.schema_version == REVIEWED_MSI_ARTIFACT_RESULT_VERSION;
        if self.run_id != request.run_id
            || (self.schema_version == MACHINE_X86_MSI_CAPTURE_RESULT_VERSION)
                != request.scenario.is_intel_capture()
            || self.machine_x86_capture.is_some() != request.scenario.is_machine_x86_capture()
            || self.current_user_x86_capture.is_some()
                != request.scenario.is_current_user_x86_capture()
            || (self.schema_version == CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_RESULT_VERSION)
                != request.scenario.is_current_user_intel_installed_operator()
            || (self.schema_version == CURRENT_USER_MSI_INSTALLED_OPERATOR_RESULT_VERSION)
                != (request.scenario.is_current_user_installed_operator()
                    && !request.scenario.is_current_user_intel_installed_operator())
            || (self.schema_version == CURRENT_USER_MSI_CAPTURE_RESULT_VERSION)
                != request.scenario.is_current_user_capture()
            || (self.schema_version == REVIEWED_MSI_CAPTURE_RESULT_VERSION)
                != request.scenario.is_reviewed_capture()
            || (self.schema_version == GENERIC_INSTALL_RESULT_VERSION)
                != request.scenario.is_generic_install_only()
            || (self.schema_version == REVIEWED_MSI_LAUNCH_RESULT_VERSION)
                != (request.scenario.is_reviewed_launch()
                    && !request.scenario.is_reviewed_operator_session())
            || (self.schema_version == REVIEWED_MSI_OPERATOR_RESULT_VERSION)
                != (request.scenario.is_reviewed_operator_session()
                    && !request.scenario.is_reviewed_document_edit()
                    && !request.scenario.is_reviewed_operator_artifact())
            || (self.schema_version == REVIEWED_MSI_ARTIFACT_RESULT_VERSION)
                != request.scenario.is_reviewed_operator_artifact()
            || self.operator_artifact != request.scenario.operator_artifact
            || (self.schema_version == REVIEWED_MSI_DOCUMENT_RESULT_VERSION)
                != request.scenario.is_reviewed_document_edit()
            || result_interactive != request.scenario.interactive_session_seconds.is_some()
            || (self.schema_version == IMPORTED_MSI_DOCUMENT_SCENARIO_RESULT_SCHEMA_VERSION)
                != request.scenario.requires_document_transfer()
            || self.sandbox_id != request.sandbox_id
            || self.config_sha256 != request.config_sha256
            || self.request_sha256 != request.request_sha256
            || self.agent_sha256 != request.agent_sha256
            || self.scenario_id != request.scenario.scenario_id
            || self.scenario_sha256 != request.scenario_sha256
            || self.installer_sha256 != request.installer_sha256
            || self.launch_exit_code != request.scenario.expected_exit_code
        {
            return Err(ImportedMsiRequestError::ResultBindingMismatch);
        }
        if self
            .install_discovery
            .as_ref()
            .is_some_and(|item| item.current_user.is_some())
            != request.scenario.uses_current_user_install()
        {
            return Err(ImportedMsiRequestError::ResultBindingMismatch);
        }
        if let Some(observed) = &self.current_user_x86_capture {
            observed.validate(
                self.captured_payload
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?,
                self.install_discovery
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?,
                Some(
                    request
                        .scenario
                        .current_user_x86_capture
                        .as_ref()
                        .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?,
                ),
            )?;
        }
        if let Some(observed) = &self.machine_x86_capture {
            observed.validate(
                self.captured_payload
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::InvalidResult)?,
                self.install_discovery
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::InvalidResult)?,
                Some(
                    request
                        .scenario
                        .machine_x86_capture
                        .as_ref()
                        .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?,
                ),
            )?;
        }
        if let Some(observed) = &self.current_user_installed_operator {
            observed.validate(
                self.install_discovery
                    .as_ref()
                    .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?,
                Some(
                    request
                        .scenario
                        .current_user_installed_operator
                        .as_ref()
                        .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?,
                ),
                self.launch_process_id,
                request.scenario.is_current_user_intel_installed_operator(),
            )?;
        }
        if let Some(payload) = &self.captured_payload {
            payload.validate_for_scenario(&request.scenario)?;
        }
        if request.scenario.is_reviewed_capture() || request.scenario.is_reviewed_launch() {
            let reviewed = request
                .scenario
                .reviewed_entry_point
                .as_ref()
                .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?;
            self.install_discovery
                .as_ref()
                .and_then(|discovery| {
                    discovery.match_reviewed_candidate(&reviewed.product_code, &reviewed.candidate)
                })
                .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?;
        }
        if request.scenario.requires_document_transfer() {
            let transfer = self
                .document_transfer
                .as_ref()
                .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?;
            let contract = request
                .scenario
                .interactive_document
                .as_ref()
                .ok_or(ImportedMsiRequestError::ResultBindingMismatch)?;
            if transfer.input_sha256 != contract.input_sha256
                || transfer.input_size_bytes != contract.input_size_bytes
            {
                return Err(ImportedMsiRequestError::ResultBindingMismatch);
            }
        }
        Ok(())
    }

    pub fn successful(&self) -> bool {
        if matches!(
            self.schema_version.as_str(),
            REVIEWED_MSI_DOCUMENT_RESULT_VERSION
                | REVIEWED_MSI_ARTIFACT_RESULT_VERSION
                | CURRENT_USER_MSI_INSTALLED_OPERATOR_RESULT_VERSION
                | CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_RESULT_VERSION
        ) {
            return self.validate().is_ok();
        }
        matches!(self.status, ImportedMsiScenarioStatus::Succeeded)
            && self.install_exit_code == 0
            && self.launch_process_id != 0
            && self.launch_exit_code == 0
            && self.process_observed
            && (self.graceful_close_requested
                || self.schema_version
                    == "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha2"
                || self.schema_version == IMPORTED_MSI_DOCUMENT_SCENARIO_RESULT_SCHEMA_VERSION)
            && self.process_closed
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ImportedMsiRequestError {
    #[error("imported MSI request is outside the fixed profile")]
    InvalidRequest,
    #[error("imported MSI request hash does not match the canonical request")]
    RequestHashMismatch,
    #[error("imported MSI request scenario binding is inconsistent")]
    ScenarioBindingMismatch,
    #[error("imported MSI scenario is invalid: {0}")]
    Scenario(crate::ScenarioCompileError),
    #[error("imported MSI scenario result is invalid")]
    InvalidResult,
    #[error("imported MSI scenario result is not bound to the approved request")]
    ResultBindingMismatch,
    #[error("could not canonicalize imported MSI request: {0}")]
    Canonicalization(String),
}

fn lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn canonical_sandbox_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scenario() -> CompiledMsiScenario {
        CompiledMsiScenario {
            schema_version: "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha1".to_owned(),
            profile: "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha1".to_owned(),
            scenario_id: "first-run".to_owned(),
            application_sha256: "a".repeat(64),
            installer_path: STAGED_INSTALLER_PATH.to_owned(),
            install_arguments: vec![
                "/i".to_owned(),
                STAGED_INSTALLER_PATH.to_owned(),
                "/qn".to_owned(),
                "/norestart".to_owned(),
            ],
            install_timeout_seconds: 120,
            launch_path: r"C:\Program Files\Notepad++\notepad++.exe".to_owned(),
            launch_arguments: Vec::new(),
            process_image: "notepad++.exe".to_owned(),
            process_wait_timeout_seconds: 30,
            graceful_close_timeout_seconds: 15,
            expected_exit_code: 0,
            interactive_session_seconds: None,
            document_exercise: None,
            interactive_document: None,
            operator_artifact: None,
            reviewed_entry_point: None,
            capture_root_relative_path: None,
            current_user_installed_operator: None,
            machine_x86_capture: None,
            current_user_x86_capture: None,
        }
    }

    fn request() -> ImportedMsiGuestRequest {
        ImportedMsiGuestRequest::new(
            "run-1",
            "11111111-1111-1111-1111-111111111111",
            "b".repeat(64),
            "c".repeat(64),
            scenario(),
            "a".repeat(64),
            1024,
            "d".repeat(64),
        )
        .unwrap()
    }

    #[test]
    fn request_is_canonically_bound_to_scenario_and_installer() {
        let request = request();
        request.validate().unwrap();
        assert_eq!(
            request.request_sha256,
            request.recompute_request_sha256().unwrap()
        );
        ImportedMsiScenarioResult::succeeded(&request, 0, 42, 0).unwrap();
    }

    #[test]
    fn rejects_tampered_request_and_result_values() {
        let mut tampered_request = request();
        tampered_request.installer_path = r"C:\other.msi".to_owned();
        assert_eq!(
            tampered_request.validate(),
            Err(ImportedMsiRequestError::InvalidRequest)
        );

        let request = request();
        let mut result = ImportedMsiScenarioResult::succeeded(&request, 0, 42, 0).unwrap();
        result.process_closed = false;
        assert_eq!(
            result.validate(),
            Err(ImportedMsiRequestError::InvalidResult)
        );

        let mut result = ImportedMsiScenarioResult::succeeded(&request, 0, 42, 0).unwrap();
        result.run_id = "other-run".to_owned();
        assert_eq!(
            result.validate_for_request(&request),
            Err(ImportedMsiRequestError::ResultBindingMismatch)
        );
    }

    #[test]
    fn transfer_result_is_bound_to_the_typed_input_contract() {
        let mut request = request();
        request.scenario.schema_version =
            crate::COMPILED_MSI_INTERACTIVE_DOCUMENT_SCENARIO_SCHEMA_VERSION.to_owned();
        request.scenario.profile = crate::NOTEPAD_PLUS_PLUS_INTERACTIVE_DOCUMENT_PROFILE.to_owned();
        request.scenario.interactive_session_seconds = Some(60);
        request.scenario.install_timeout_seconds = 300;
        request.scenario.install_arguments.extend([
            "/L*V".into(),
            crate::INTERACTIVE_MSI_INSTALL_LOG_PATH.into(),
        ]);
        request.scenario.interactive_document = Some(crate::InteractiveDocumentTransfer {
            input_sha256: "e".repeat(64),
            input_size_bytes: 7,
        });
        request.scenario_sha256 = request.scenario.canonical_sha256().unwrap();
        request.request_sha256 = request.request_sha256().unwrap();
        request.validate().unwrap();

        let result = ImportedMsiScenarioResult::succeeded_with_document_transfer(
            &request,
            0,
            42,
            0,
            Some(ImportedMsiDocumentTransferResult {
                input_sha256: "e".repeat(64),
                input_size_bytes: 7,
                output_sha256: "f".repeat(64),
                output_size_bytes: 9,
            }),
        )
        .unwrap();
        result.validate_for_request(&request).unwrap();

        let mut tampered = result.clone();
        tampered
            .document_transfer
            .as_mut()
            .unwrap()
            .input_size_bytes = 8;
        assert_eq!(
            tampered.validate_for_request(&request),
            Err(ImportedMsiRequestError::ResultBindingMismatch)
        );
        let missing = ImportedMsiScenarioResult::succeeded(&request, 0, 42, 0);
        assert_eq!(missing, Err(ImportedMsiRequestError::InvalidResult));
    }
}
