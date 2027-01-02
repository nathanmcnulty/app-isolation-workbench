#![deny(unsafe_op_in_unsafe_fn)]

use aiw_probe::WindowsSandboxReadiness;

/// Narrow cryptographic primitives for the application-assessment channel.
/// These primitives alone grant no execution or evidence authority.
#[cfg(windows)]
#[doc(hidden)]
pub mod assessment_channel_crypto;

#[cfg(windows)]
mod guest_assessment;
#[cfg(windows)]
pub use guest_assessment::{
    bootstrap_system_assessment, execute_assessment, execute_authenticated_assessment,
    execute_fixed_installed_msi_operator_launcher, execute_fixed_installed_operator_launcher,
    execute_fixed_restricted_operator_launcher, execute_portable_operator_session,
    execution_architecture, publish_assessment_completion,
};

#[cfg(all(windows, feature = "research-sevenzip"))]
pub use control_appcontainer::research_sevenzip::run as run_sevenzip_research;

#[cfg(windows)]
mod virtualization;

#[cfg(windows)]
mod guest_paired_controls;
#[cfg(windows)]
mod guest_sevenzip;
#[cfg(windows)]
pub use guest_paired_controls::{PairedGuestOutcome, execute_fixed_paired_controls};
#[cfg(windows)]
pub use guest_sevenzip::{execute_fixed_sevenzip, run_fixed_sevenzip_role};

#[cfg(windows)]
mod powershell;
#[cfg(windows)]
pub use powershell::{
    HeldPowerShell, PackagePowerShellOperation, observe_machine_powershell, observe_msix_worker_id,
};

#[cfg(windows)]
mod desktop_distribution;
#[cfg(windows)]
pub use desktop_distribution::{VerifiedBundledGuestAgent, verify_current_desktop_bundled_agent};

#[cfg(windows)]
mod msix_vm_worker;
#[cfg(windows)]
mod signed_msix_lifecycle;
#[cfg(windows)]
pub use msix_vm_worker::run as run_msix_vm_worker;

#[cfg(all(windows, feature = "research-msix-control"))]
mod research_msix_control;
#[cfg(all(windows, feature = "research-msix-control"))]
pub use research_msix_control::run as run_msix_standard_user_research_control;

#[cfg(windows)]
mod primary_interactive_user;
#[cfg(all(windows, feature = "research-msix-lifecycle"))]
mod research_msix_lifecycle;
#[cfg(all(windows, feature = "research-msix-lifecycle"))]
pub use research_msix_lifecycle::run as run_msix_standard_user_research_lifecycle;

#[cfg(windows)]
pub use windows_platform::{
    CanonicalSandboxId, WindowsSandboxExecutionLease, WindowsSandboxInvocationError,
    WsbConnectObservation, WsbListObservation, WsbStartObservation, WsbStopObservation,
    observe_windows_version,
};

#[cfg(windows)]
pub use guest_msi::{
    GuestMsiAttempt, GuestMsiExecutionError, GuestMsiExecutionObservation,
    GuestMsiFilesystemObservation, GuestMsiProductRegistrationObservation,
    GuestMsiRegistryObservation, GuestMsiRetainedSnapshots, GuestMsiStage, GuestMsiStageStatus,
    execute_fixed_notepad_plus_plus_msi, execute_fixed_notepad_plus_plus_msi_attempt,
    execute_fixed_notepad_plus_plus_msi_attempt_with_observations,
};

#[cfg(windows)]
pub use guest_bambu::{
    GuestBambuAttempt, GuestBambuExecutionObservation, execute_fixed_bambu_export_attempt,
};

#[cfg(windows)]
pub use control_appcontainer::{
    ControlAppContainerError, ControlAppContainerObservation, PairedLauncherAttempt,
    PairedLauncherObservation, execute_fixed_control_appcontainer,
    execute_fixed_paired_control_launcher, validate_fixed_paired_fixture_role,
};

#[cfg(windows)]
pub use control_registry::{
    ControlRegistryReadOutcome, ControlRegistryReadProbe, ControlRegistryReadStage,
    ControlRegistryScope, read_fixed_control_registry_canary,
};
#[cfg(windows)]
pub use guest_filesystem::snapshot_fixed_notepad_files;

#[cfg(windows)]
pub(crate) use guest_document::FixedGuestDocument;

#[cfg(windows)]
#[doc(hidden)]
pub use windows_platform::{
    WindowsSandboxRecoveryLease, WsbRecoveryDisposition, WsbRecoveryObservation,
};

#[cfg(windows)]
pub use workspace::{
    AssessmentChannelFile, BoundWorkspaceDirectory, BoundWorkspaceFile, CreatedWorkspaceDirectory,
    CreatedWorkspaceFile, HeldAssessmentChannelFile, HeldAssessmentChannelOutput,
    HeldExistingFixedFile, HeldFixedOutputParent, HeldRunWorkspace, WorkspaceAclPolicy,
    WorkspaceError, create_new_file_relative, held_file_final_path, hold_existing_fixed_file,
    hold_fixed_output_parent, publish_replay_preparation_receipt, read_replay_preparation_receipt,
};

#[cfg(windows)]
pub use portable_import::{
    HeldVerifiedPortableDirectoryImport, PortableImportError, import_portable_directory,
    open_verified_portable_directory_import, verify_portable_directory_import,
};
#[cfg(windows)]
pub use source_import::{
    HeldVerifiedApplicationFileImport, SourceImportError, import_application_file,
    import_application_file_with_metadata, open_verified_application_file_import,
    verify_application_file_import,
};
#[cfg(windows)]
pub use source_inspection::{
    HeldApplicationFile, HeldEvidenceDirectory, HeldPortableDirectory, SourceFileObservation,
    SourceInspectionError,
};

#[cfg(windows)]
pub use coordination::{
    RunCoordinationError, RunCoordinationKey, RunCoordinationLease, RunCoordinationMode,
    try_acquire_run_coordination,
};

#[cfg(windows)]
pub use discard_intent::{
    DISCARD_INTENT_BINDING_POLICY_VERSION, DISCARD_INTENT_BINDING_SCHEMA_VERSION,
    DiscardIntentBindingEvidence, DiscardIntentEaBinding, DiscardIntentEaEntry, DiscardIntentError,
    DiscardIntentStableId, HeldDiscardIntentPublication, PublishableDiscardIntent,
    ReopenedDiscardIntent, StagedDiscardIntent, reopen_prepared_discard_intent,
    reopen_published_discard_intent, stage_discard_intent,
};

#[cfg(windows)]
pub use discard_checkpoint::{
    DISCARD_CHECKPOINT_BINDING_POLICY_VERSION, DISCARD_CHECKPOINT_BINDING_SCHEMA_VERSION,
    DiscardCheckpointBindingEvidence, DiscardCheckpointError, ExistingDiscardCheckpoint,
    HeldDiscardCheckpointPublication, PublishableDiscardCheckpoint, ReopenedDiscardCheckpoint,
    ReservedDiscardCheckpoint, StagedDiscardCheckpoint, reopen_existing_discard_checkpoint,
    reopen_prepared_discard_checkpoint, reserve_discard_checkpoint,
};

#[cfg(windows)]
pub use depublish_commit::{
    DEPUBLISH_COMMIT_BINDING_POLICY_VERSION, DEPUBLISH_COMMIT_BINDING_SCHEMA_VERSION,
    DepublishCommitBindingEvidence, DepublishCommitError, ExistingDepublishCommit,
    HeldDepublishCommitPublication, LocatedDepublishCommit, PublishableDepublishCommit,
    ReopenedDepublishCommit, ReservedDepublishCommit, StagedDepublishCommit,
    locate_depublish_commit_from_persisted_root, reopen_existing_depublish_commit,
    reopen_prepared_depublish_commit, reserve_depublish_commit, stage_depublish_commit,
};

#[cfg(windows)]
pub use disposition_progress::{
    DISPOSITION_PROGRESS_BINDING_POLICY_VERSION, DISPOSITION_PROGRESS_BINDING_SCHEMA_VERSION,
    DISPOSITION_PROGRESS_RECORD_COUNT, DispositionProgressBindingEvidence,
    DispositionProgressError, DispositionProgressSlotState, ExistingDispositionProgress,
    HeldDispositionProgressPublication, PublishableDispositionProgress,
    ReopenedDispositionProgress, ReservedDispositionProgress, StagedDispositionProgress,
    classify_disposition_progress_slot, reopen_existing_disposition_progress,
    reopen_prepared_disposition_progress, reserve_disposition_progress, stage_disposition_progress,
};

#[cfg(windows)]
pub use cleanup_receipt::{
    CLEANUP_RECEIPT_BINDING_POLICY_VERSION, CLEANUP_RECEIPT_BINDING_SCHEMA_VERSION,
    CleanupReceiptBindingEvidence, CleanupReceiptError, CleanupReceiptSlotState,
    ExistingCleanupReceipt, HeldCleanupReceiptPublication, PublishableCleanupReceipt,
    ReopenedCleanupReceipt, ReservedCleanupReceipt, StagedCleanupReceipt,
    classify_cleanup_receipt_slot, reopen_existing_cleanup_receipt,
    reopen_prepared_cleanup_receipt, reserve_cleanup_receipt, stage_cleanup_receipt,
};

#[cfg(windows)]
#[doc(hidden)]
pub use exact_dispose::{
    ExactDisposeError, HeldCheckpointBoundWsbDisposition, HeldCheckpointBoundWsbRoot,
    HeldFixedWsbCheckpointSnapshot, WsbDispositionStep, WsbRootDepublishObservation,
    WsbRootNamespaceState, classify_checkpoint_bound_wsb_namespace,
    classify_checkpoint_bound_wsb_root, hold_fixed_wsb_tree_for_checkpoint,
    observe_fixed_wsb_tree_for_checkpoint, reopen_checkpoint_bound_wsb_disposition,
    reopen_checkpoint_bound_wsb_root, verify_fixed_wsb_tree_inventory,
};

pub use aiw_probe::WindowsFileIdentity as WorkspaceDirectoryIdentity;
pub use aiw_probe::WorkspaceBindingEvidence;

#[cfg(windows)]
mod coordination;

#[cfg(windows)]
mod discard_intent;

#[cfg(windows)]
mod discard_checkpoint;

#[cfg(windows)]
mod depublish_commit;

#[cfg(windows)]
mod disposition_progress;

#[cfg(windows)]
mod cleanup_receipt;

#[cfg(windows)]
#[allow(dead_code)]
// Private issue #30 benchmark; issue #28 will add the first authority-bearing
// in-crate consumer after its durable intent/checkpoint contract is reviewed.
mod exact_dispose;

#[cfg(windows)]
mod windows_platform;

#[cfg(windows)]
mod guest_msi;

#[cfg(windows)]
mod guest_bambu;

#[cfg(windows)]
mod control_appcontainer;
#[cfg(windows)]
mod control_registry;

#[cfg(windows)]
mod guest_desktop;
#[cfg(windows)]
mod guest_document;

#[cfg(windows)]
mod guest_filesystem;

#[cfg(windows)]
mod guest_exe_install_capture;
#[cfg(windows)]
mod guest_installed_operator;
#[cfg(windows)]
mod guest_installer_discovery;
#[cfg(windows)]
mod guest_msi_capture;
#[cfg(windows)]
pub use guest_exe_install_capture::execute_exe_install_capture;
#[cfg(windows)]
mod guest_msi_product;
#[cfg(windows)]
pub use guest_msi_capture::{ReviewedMsiCaptureOutcome, execute_reviewed_msi_capture};
#[cfg(windows)]
pub use guest_msi_product::{
    CurrentUserMsiCaptureOutcome, CurrentUserMsiInstalledOperatorOutcome,
    CurrentUserX86MsiCaptureOutcome, MachineX86MsiCaptureOutcome, ReviewedMsiNativeOutcome,
    execute_current_user_msi_capture, execute_current_user_msi_installed_operator,
    execute_current_user_x86_msi_capture, execute_generic_msi_install,
    execute_machine_x86_msi_capture, execute_reviewed_msi_launch, read_msi_template,
};
#[cfg(windows)]
mod guest_registry;

#[cfg(windows)]
mod guest_standard_user;

#[cfg(windows)]
mod workspace;

#[cfg(windows)]
mod portable_import;
#[cfg(windows)]
mod source_import;
#[cfg(windows)]
mod source_inspection;

#[cfg(windows)]
pub fn inspect_windows_sandbox_static() -> Result<aiw_probe::WindowsSandboxStaticIdentity, String> {
    windows_platform::inspect_windows_sandbox_static()
}

/// Opt-in, fixed read-only protocol research. Never establishes execution readiness.
#[cfg(all(windows, feature = "research-sandbox-protocol"))]
pub fn capture_windows_sandbox_protocol() -> Result<serde_json::Value, String> {
    windows_platform::capture_windows_sandbox_protocol()
}

#[must_use]
pub fn assess_windows_sandbox() -> WindowsSandboxReadiness {
    platform::assess_windows_sandbox()
}

/// Measured reasons or context from the same read-only provider assessment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsSandboxReadinessIssue {
    ActiveSessions,
    PackageMissingForCurrentUser,
    PackageQueryUnavailable,
    ProviderCheckFailedInSessionZero,
}

#[cfg(windows)]
#[must_use]
pub fn assess_windows_sandbox_with_issue() -> (
    WindowsSandboxReadiness,
    Option<WindowsSandboxReadinessIssue>,
) {
    windows_platform::assess_windows_sandbox_with_issue()
}

#[cfg(windows)]
pub fn acquire_windows_sandbox(
    expected_provider_sha256: &str,
) -> Result<WindowsSandboxExecutionLease, WindowsSandboxInvocationError> {
    windows_platform::acquire_windows_sandbox(expected_provider_sha256)
}

#[cfg(windows)]
#[doc(hidden)]
pub fn acquire_windows_sandbox_recovery(
    start_provider_sha256: &str,
    persisted_session: CanonicalSandboxId,
) -> Result<WindowsSandboxRecoveryLease, WindowsSandboxInvocationError> {
    windows_platform::acquire_windows_sandbox_recovery(start_provider_sha256, persisted_session)
}

#[cfg(windows)]
mod platform {
    pub(super) use super::windows_platform::assess_windows_sandbox;
}

#[cfg(not(windows))]
mod platform {
    use aiw_probe::{ReadinessState, WindowsSandboxReadiness};

    pub(super) fn assess_windows_sandbox() -> WindowsSandboxReadiness {
        WindowsSandboxReadiness {
            schema_version: "aiw.dev/windows-sandbox-readiness/v0alpha2".to_owned(),
            supported: false,
            os_build: None,
            os_version: None,
            process_architecture: std::env::consts::ARCH.to_owned(),
            virtualization: ReadinessState::Unknown,
            sandbox_feature: ReadinessState::Missing,
            provider_binary: None,
            provider_package: None,
            catalog_trust: None,
            provider_file_identity: None,
            cli_protocol: None,
            app_execution_alias: None,
            current_sessions: ReadinessState::Unknown,
            current_session_ids: Vec::new(),
            blockers: vec![
                "AIW_WINDOWS_REQUIRED: Windows Sandbox assessment is only available on Windows."
                    .to_owned(),
            ],
            warnings: vec![
                "Assessment never enables Windows features or installs providers.".to_owned(),
            ],
        }
    }
}

#[cfg(windows)]
pub fn acquire_windows_sandbox_for_protocol(
    expected_provider_sha256: &str,
    expected_protocol: &aiw_probe::WindowsSandboxCliProtocol,
) -> Result<WindowsSandboxExecutionLease, WindowsSandboxInvocationError> {
    windows_platform::acquire_windows_sandbox_for_protocol(
        expected_provider_sha256,
        expected_protocol,
    )
}
#[cfg(windows)]
pub fn acquire_windows_sandbox_recovery_for_protocol(
    start_provider_sha256: &str,
    persisted_session: CanonicalSandboxId,
    expected_protocol: &aiw_probe::WindowsSandboxCliProtocol,
) -> Result<WindowsSandboxRecoveryLease, WindowsSandboxInvocationError> {
    windows_platform::acquire_windows_sandbox_recovery_for_protocol(
        start_provider_sha256,
        persisted_session,
        expected_protocol,
    )
}
