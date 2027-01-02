//! Direct MSI capture with an explicitly bound Intel package template.
//! The measured native system MSI client and mixed PE payload are independent.
use crate::{
    CURRENT_USER_MSI_CLIENT_IMAGE_PATH, ImportedMsiRequestError, InstalledExeCandidate,
    MsiCapturedPayload, MsiInstallDiscovery, MsiMachineProductState,
    assessment_observation::{AssessmentAccountCleanup, canonical_token_sid},
    exe_install_capture::account_cleanup_passed,
    exe_install_capture::{ExeInstallCaptureScope, validate_installed_exe_candidates_for_scope},
};
use aiw_schema::ApplicationArchitecture;
use aiw_token::{ElevationType, IntegrityLevel, TokenEvidence, TokenType};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// MSI Intel is the declared/default package platform, not process bitness.
/// A present well-formed omitted platform defaults Intel; absent/malformed or unsupported declarations fail.
pub fn validate_machine_x86_msi_template(template: &str) -> Result<(), String> {
    let Some((platform, languages)) = template.split_once(';') else {
        return Err("MSI template lacks expected platform and language fields".into());
    };
    if !(platform.is_empty() || platform.trim_end_matches(' ') == "Intel")
        || !valid_msi_template_languages(template, languages)
    {
        return Err(
            "MSI template must declare or default to Intel with bounded canonical language IDs"
                .into(),
        );
    }
    Ok(())
}

/// The x64 declaration uses the same bounded canonical language grammar as Intel.
/// This does not establish the actual process or install scope.
pub fn validate_x64_msi_template(template: &str) -> Result<(), String> {
    let Some((platform, languages)) = template.split_once(';') else {
        return Err("MSI template lacks expected platform and language fields".into());
    };
    if platform.trim_end_matches(' ') != "x64" || !valid_msi_template_languages(template, languages)
    {
        return Err("MSI template must declare x64 with bounded canonical language IDs".into());
    }
    Ok(())
}

fn valid_msi_template_languages(template: &str, languages: &str) -> bool {
    template.len() <= 256
        && template.is_ascii()
        && (languages.is_empty()
            || languages.split(',').all(|lang| {
                lang.parse::<u16>()
                    .ok()
                    .is_some_and(|value| value.to_string() == lang)
            }))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schemars(rename = "MachineX86MsiCaptureContract")]
pub struct IntelMsiCaptureContract {
    pub root_relative_path: String,
    pub installer_architecture: ApplicationArchitecture,
    pub package_template: String,
}
pub type MachineX86MsiCaptureContract = IntelMsiCaptureContract;
impl IntelMsiCaptureContract {
    pub fn valid(&self) -> bool {
        self.installer_architecture == ApplicationArchitecture::X86
            && validate_machine_x86_msi_template(&self.package_template).is_ok()
            && !self.root_relative_path.contains('/')
            && crate::assessment::safe_assessment_relative_path(
                &self.root_relative_path.replace('\\', "/"),
            )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schemars(rename = "MachineX86MsiCaptureObservation")]
pub struct IntelMsiCaptureObservation {
    pub package_template: String,
    pub installer_image_path: String,
    pub installer_process_id: u32,
    pub installer_lifetime_id: String,
    pub installer_token: TokenEvidence,
    pub process_session_id: u32,
    pub token_session_id: u32,
    pub agent_session_id: u32,
    pub agent_user_sid: String,
    pub client_architecture: ApplicationArchitecture,
    pub job_empty: bool,
    pub root_absent_before: bool,
    pub candidate_scan_complete: bool,
    pub candidates: Vec<InstalledExeCandidate>,
}

pub type MachineX86MsiCaptureObservation = IntelMsiCaptureObservation;

impl IntelMsiCaptureObservation {
    fn validate_common(
        &self,
        payload: &MsiCapturedPayload,
        discovery: &MsiInstallDiscovery,
        contract: Option<&IntelMsiCaptureContract>,
        scope: ExeInstallCaptureScope,
    ) -> Result<(), ImportedMsiRequestError> {
        let token = &self.installer_token;
        if validate_machine_x86_msi_template(&self.package_template).is_err()
            || !self
                .installer_image_path
                .eq_ignore_ascii_case(CURRENT_USER_MSI_CLIENT_IMAGE_PATH)
            || self.installer_process_id == 0
            || token.process_id != self.installer_process_id
            || !self
                .installer_lifetime_id
                .parse::<u64>()
                .ok()
                .filter(|v| *v > 0)
                .is_some_and(|v| v.to_string() == self.installer_lifetime_id)
            || self.agent_session_id == 0
            || self.process_session_id != self.agent_session_id
            || self.token_session_id != self.agent_session_id
            || !canonical_token_sid(&self.agent_user_sid)
            || token.schema_version != aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION
            || token.token_type != TokenType::Primary
            || token.impersonation_level.is_some()
            || token.is_app_container
            || token.app_container_sid.is_some()
            || !token.capabilities.is_empty()
            || self.client_architecture != ApplicationArchitecture::X64
            || !self.job_empty
            || !self.root_absent_before
            || !self.candidate_scan_complete
            || !discovery.candidates.is_empty()
            || discovery.candidate_scan_complete
            || discovery.reported_executable_outside_launch_root
            || discovery.before_install != MsiMachineProductState::NotRegistered
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        if contract.is_some_and(|bound| {
            bound.package_template != self.package_template
                || bound.root_relative_path != payload.root_relative_path
        }) {
            return Err(ImportedMsiRequestError::ResultBindingMismatch);
        }
        validate_installed_exe_candidates_for_scope(payload, &self.candidates, scope)
            .map_err(|_| ImportedMsiRequestError::InvalidResult)
    }

    /// Existing machine V8 profile, same evidence and strict elevated root policy.
    pub(crate) fn validate(
        &self,
        payload: &MsiCapturedPayload,
        discovery: &MsiInstallDiscovery,
        contract: Option<&IntelMsiCaptureContract>,
    ) -> Result<(), ImportedMsiRequestError> {
        let token = &self.installer_token;
        let genuine_high = match token.integrity.level {
            IntegrityLevel::High => {
                token.integrity.rid == 12288 && token.integrity.sid == "S-1-16-12288"
            }
            IntegrityLevel::System => {
                token.integrity.rid == 16384 && token.integrity.sid == "S-1-16-16384"
            }
            _ => false,
        };
        if self.agent_user_sid != token.user_sid
            || !token.is_elevated
            || token.elevation_type == ElevationType::Limited
            || !genuine_high
            || discovery.current_user.is_some()
            || discovery.after_install != MsiMachineProductState::Installed
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        self.validate_common(
            payload,
            discovery,
            contract,
            ExeInstallCaptureScope::MachineProgramFilesX86,
        )
    }
}

/// Direct ordinary-user V8 capture, not the elevated machine profile. The
/// shared measurement is identical; scope/registration and sole account cleanup
/// are independently verified against the actual ordinary context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CurrentUserX86MsiCaptureObservation {
    pub capture: IntelMsiCaptureObservation,
    pub account_cleanup: AssessmentAccountCleanup,
}
impl CurrentUserX86MsiCaptureObservation {
    pub(crate) fn validate(
        &self,
        payload: &MsiCapturedPayload,
        discovery: &MsiInstallDiscovery,
        contract: Option<&IntelMsiCaptureContract>,
    ) -> Result<(), ImportedMsiRequestError> {
        let ordinary = discovery
            .current_user
            .as_ref()
            .ok_or(ImportedMsiRequestError::InvalidResult)?;
        if self.capture.agent_user_sid == ordinary.context.user_sid
            || self.capture.installer_token != ordinary.installer_token
            || ordinary
                .context
                .validate_token(&self.capture.installer_token)
                .is_err()
            || discovery.after_install != MsiMachineProductState::NotRegistered
            || ordinary.before != MsiMachineProductState::NotRegistered
            || ordinary.after != MsiMachineProductState::Installed
            || !account_cleanup_passed(&self.account_cleanup)
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        self.capture.validate_common(
            payload,
            discovery,
            contract,
            ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
        )
    }
}
