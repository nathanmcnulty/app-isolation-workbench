//! Current-user installed MSI scope and actual ordinary same-logon lifecycle.
//! Reuse the source-neutral installed app contract; this is never ZIP replay.
use aiw_schema::ApplicationArchitecture;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    CURRENT_USER_MSI_CLIENT_IMAGE_PATH, ImportedMsiRequestError, InstalledExeOperatorContract,
    InstalledExeOperatorObservation, MsiInstallDiscovery,
    assessment_observation::{AssessmentAccountCleanup, canonical_token_sid},
    exe_install_capture::{ExeInstallCaptureScope, account_cleanup_passed, authentication_id_ok},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CurrentUserMsiInstalledOperatorContract {
    pub root_relative_path: String,
    pub source_product_code: String,
    pub source_project_revision_sha256: String,
    pub source_installer_sha256: String,
    pub operator: InstalledExeOperatorContract,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel_capture: Option<crate::IntelMsiCaptureContract>,
}

impl CurrentUserMsiInstalledOperatorContract {
    pub(crate) fn valid_for_installer(&self, installer_sha256: &str) -> bool {
        self.source_installer_sha256 == installer_sha256
            && [
                self.source_installer_sha256.as_str(),
                self.source_project_revision_sha256.as_str(),
            ]
            .into_iter()
            .all(|value| {
                value.len() == 64 && value.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
            })
            && crate::validate_msi_product_code(&self.source_product_code).is_ok()
            && self.intel_capture.as_ref().is_none_or(|intel| {
                intel.valid() && intel.root_relative_path == self.root_relative_path
            })
            && self.operator.valid_for_scope(
                &self.root_relative_path,
                if self.intel_capture.is_some() {
                    ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe
                } else {
                    ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms
                },
            )
    }
}

fn lifetime_ok(value: &str) -> bool {
    value
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0)
        .is_some_and(|v| v.to_string() == value)
}

/// Separate actual Intel-package/native-client facts for the explicit mixed
/// PE installed-context profile; the client is not the package or app PE.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IntelMsiInstalledClientObservation {
    pub package_template: String,
    pub client_architecture: ApplicationArchitecture,
}

/// Success-only measured facts. The installer's ordinary user token and PID,
/// fresh registration and account context are retained once in discovery.
/// Do not duplicate these or claim arbitrary descendant/service coverage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CurrentUserMsiInstalledOperatorObservation {
    pub installer_creation_time_100ns: String,
    pub installer_authentication_id: String,
    pub installer_image_path: String,
    pub process_session_id: u32,
    pub token_session_id: u32,
    pub agent_session_id: u32,
    pub agent_user_sid: String,
    pub job_empty: bool,
    pub root_absent_before: bool,
    pub candidate_scan_complete: bool,
    pub operator: InstalledExeOperatorObservation,
    pub account_cleanup: AssessmentAccountCleanup,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel_client: Option<IntelMsiInstalledClientObservation>,
}

impl CurrentUserMsiInstalledOperatorObservation {
    /// Actual same admitted ordinary account, LUID and session. No claim
    /// that the target task succeeded or every descendant used this context.
    pub fn same_logon_verified(&self, discovery: &MsiInstallDiscovery) -> bool {
        let Some(user) = &discovery.current_user else {
            return false;
        };
        let Some(process) = &self.operator.process else {
            return false;
        };
        authentication_id_ok(&self.installer_authentication_id)
            && self.operator.authentication_id.as_ref() == Some(&self.installer_authentication_id)
            && user.context.validate_token(&user.installer_token).is_ok()
            && user.context.validate_token(&process.token).is_ok()
            && canonical_token_sid(&self.agent_user_sid)
            && self.agent_user_sid != user.context.user_sid
            && self.agent_session_id != 0
            && self.process_session_id == self.agent_session_id
            && self.token_session_id == self.agent_session_id
            && process.process_session_id == self.agent_session_id
            && process.token_session_id == self.agent_session_id
    }

    pub(crate) fn validate(
        &self,
        discovery: &MsiInstallDiscovery,
        expected: Option<&CurrentUserMsiInstalledOperatorContract>,
        launch_process_id: u32,
        intel_profile: bool,
    ) -> Result<(), ImportedMsiRequestError> {
        let user = discovery
            .current_user
            .as_ref()
            .ok_or(ImportedMsiRequestError::InvalidResult)?;
        let selected = self
            .operator
            .selected
            .as_ref()
            .ok_or(ImportedMsiRequestError::InvalidResult)?;
        let process = self
            .operator
            .process
            .as_ref()
            .ok_or(ImportedMsiRequestError::InvalidResult)?;
        if !self.same_logon_verified(discovery)
            || !self
                .installer_image_path
                .eq_ignore_ascii_case(CURRENT_USER_MSI_CLIENT_IMAGE_PATH)
            || !lifetime_ok(&self.installer_creation_time_100ns)
            || !lifetime_ok(&process.creation_time_100ns)
            || process.process_id == 0
            || process.process_id != launch_process_id
            || process.token.process_id != process.process_id
            || process.process_id == user.installer_token.process_id
            || process.creation_time_100ns == self.installer_creation_time_100ns
            || !self.root_absent_before
            || !self.candidate_scan_complete
            || !self.job_empty
            || !self.operator.complete_app()
            || self.operator.standard_context.is_some()
            || self.operator.account_cleanup != AssessmentAccountCleanup::default()
            || !account_cleanup_passed(&self.account_cleanup)
            || !crate::assessment::safe_assessment_relative_path(&selected.relative_path)
            || !selected
                .relative_path
                .to_ascii_lowercase()
                .ends_with(".exe")
            || if intel_profile {
                self.intel_client.as_ref().is_none_or(|client| {
                    crate::validate_machine_x86_msi_template(&client.package_template).is_err()
                        || client.client_architecture != ApplicationArchitecture::X64
                }) || !matches!(
                    selected.architecture,
                    ApplicationArchitecture::X86 | ApplicationArchitecture::X64
                )
            } else {
                self.intel_client.is_some() || selected.architecture != ApplicationArchitecture::X64
            }
            || selected.size_bytes == 0
            || selected.size_bytes > crate::MAX_INSTALLED_CAPTURE_BYTES
            || selected.sha256.len() != 64
            || !selected
                .sha256
                .bytes()
                .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
            || process.image_size_bytes != selected.size_bytes
            || process.image_sha256 != selected.sha256
            || process.administrator_group_present.is_some()
            || (selected.architecture == ApplicationArchitecture::X64
                && process.wow64_architecture.is_some())
        {
            return Err(ImportedMsiRequestError::InvalidResult);
        }
        if expected.is_some_and(|contract| {
            contract.source_product_code != discovery.product_code
                || contract.operator.selected != *selected
                || contract
                    .intel_capture
                    .as_ref()
                    .map(|intel| &intel.package_template)
                    != self
                        .intel_client
                        .as_ref()
                        .map(|client| &client.package_template)
        }) {
            return Err(ImportedMsiRequestError::ResultBindingMismatch);
        }
        Ok(())
    }
}
