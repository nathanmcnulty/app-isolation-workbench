//! Narrow native execution primitive used only by the Windows Sandbox guest
//! agent's fixed imported-MSI profile.  This is deliberately not a general
//! process-launch API.

use std::ffi::OsStr;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use aiw_provider_wsb::{
    CompiledMsiScenario, DOCUMENT_EXERCISE_PATH, DOCUMENT_EXPECTED_TEXT, DOCUMENT_INITIAL_TEXT,
    FixedDocumentExercise, FunctionalExercise, StandardUserRuntimeContext,
};
use aiw_token::{TokenEvidence, collect_process_token};
use sha2::{Digest, Sha256};
use thiserror::Error;
use windows::Win32::Foundation::{
    ERROR_SUCCESS, GetLastError, HANDLE, HWND, LPARAM, SetLastError, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT, WPARAM,
};
use windows::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};
use windows::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetCurrentThreadId,
    GetExitCodeProcess, GetExitCodeThread, OpenProcess, OpenProcessToken, PROCESS_INFORMATION,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetWindowThreadProcessId, IsWindowVisible,
    PostMessageW, SMTO_ABORTIFHUNG, SMTO_BLOCK, SMTO_ERRORONEXIT, SendMessageTimeoutW, WM_CHAR,
    WM_CLOSE, WM_COMMAND, WM_GETTEXT, WM_KEYDOWN, WM_KEYUP,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::guest_standard_user::StandardUserSession;

mod job_observation;
pub(crate) use job_observation::JobMemberSampler;

#[link(name = "Advapi32")]
unsafe extern "system" {
    fn CreateProcessWithLogonW(
        user_name: PCWSTR,
        domain: PCWSTR,
        password: PCWSTR,
        logon_flags: u32,
        application_name: PCWSTR,
        command_line: PWSTR,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: PCWSTR,
        startup_info: *const STARTUPINFOW,
        process_information: *mut PROCESS_INFORMATION,
    ) -> BOOL;
}

#[link(name = "Kernel32")]
unsafe extern "system" {
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
}

#[link(name = "User32")]
unsafe extern "system" {
    fn GetThreadDesktop(thread_id: u32) -> HANDLE;
    fn GetProcessWindowStation() -> HANDLE;
    fn OpenDesktopW(name: PCWSTR, flags: u32, inherit: BOOL, desired_access: u32) -> HANDLE;
    fn CloseDesktop(desktop: HANDLE) -> BOOL;
    fn GetUserObjectInformationW(
        object: HANDLE,
        index: i32,
        information: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> BOOL;
    fn WaitForInputIdle(process: HANDLE, milliseconds: u32) -> u32;
}

// Names identify only the guest UI context; no window titles or document text.
fn user_object_name(object: HANDLE) -> String {
    let mut name = [0u16; 128];
    let mut needed = 0;
    if object.is_invalid()
        || !unsafe {
            GetUserObjectInformationW(
                object,
                2,
                name.as_mut_ptr().cast(),
                std::mem::size_of_val(&name) as u32,
                &mut needed,
            )
        }
        .as_bool()
    {
        return format!("unavailable:{}", unsafe { GetLastError() }.0);
    }
    let length = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    String::from_utf16_lossy(&name[..length])
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '\\') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

const MSIEXEC_PATH: &str = r"C:\Windows\System32\msiexec.exe";
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
const EDITOR_LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const CHARACTER_TIMEOUT: Duration = Duration::from_millis(250);
const DOCUMENT_SAVE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EXERCISE_TEXT_CODE_UNITS: usize = 256;
const NOTEPAD_PLUS_PLUS_SAVE_COMMAND: u16 = 41_006;
const NOTEPAD_PLUS_PLUS_SELECT_ALL_COMMAND: u16 = 42_007;
const SCINTILLA_CLASS: &[u16] = &[83, 99, 105, 110, 116, 105, 108, 108, 97];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestMsiExecutionObservation {
    pub standard_user_acl: Option<aiw_provider_wsb::StandardUserAclObservation>,
    pub install_exit_code: i32,
    pub launch_process_id: u32,
    pub launch_exit_code: i32,
    pub application_token: TokenEvidence,
    pub functional_exercise: Option<FunctionalExercise>,
    pub filesystem_observations: Option<GuestMsiFilesystemObservation>,
    pub standard_user_context: Option<StandardUserRuntimeContext>,
    pub registry_observations: Option<GuestMsiRegistryObservation>,
    pub product_registration: Option<GuestMsiProductRegistrationObservation>,
    pub document_transfer: Option<GuestMsiDocumentTransferObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestMsiDocumentTransferObservation {
    pub input_sha256: String,
    pub input_size_bytes: u64,
    pub output_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestMsiProductRegistrationObservation {
    pub product_code: String,
    pub before_install: aiw_provider_wsb::MsiMachineProductState,
    pub after_install: aiw_provider_wsb::MsiMachineProductState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestMsiFilesystemObservation {
    pub before_install: aiw_provider_wsb::ApplicationFilesystemSnapshot,
    pub after_install: aiw_provider_wsb::ApplicationFilesystemSnapshot,
    pub after_exercise: aiw_provider_wsb::ApplicationFilesystemSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestMsiRegistryObservation {
    pub before_install: aiw_provider_wsb::ApplicationRegistrySnapshot,
    pub after_install: aiw_provider_wsb::ApplicationRegistrySnapshot,
    pub after_exercise: aiw_provider_wsb::ApplicationRegistrySnapshot,
}

struct GuestCapture {
    files: aiw_provider_wsb::ApplicationFilesystemSnapshot,
    registry: Option<aiw_provider_wsb::ApplicationRegistrySnapshot>,
}

fn capture_application_state(
    scenario: &CompiledMsiScenario,
    standard_user: Option<&StandardUserSession>,
) -> GuestCapture {
    let files = if let Some(user) = standard_user {
        crate::guest_filesystem::snapshot_fixed_notepad_files_for_user(
            user.roaming_app_data(),
            user.local_app_data(),
        )
    } else {
        crate::snapshot_fixed_notepad_files()
    };
    let registry = scenario.requires_registry_observations().then(|| {
        crate::guest_registry::snapshot_fixed_notepad_registry(
            standard_user
                .expect("validated registry profile requires standard user")
                .context(),
        )
    });
    GuestCapture { files, registry }
}

#[derive(Debug, Error)]
pub enum GuestMsiExecutionError {
    #[error("compiled imported-MSI scenario is invalid: {0}")]
    Scenario(String),
    #[error("fixed guest process operation failed: {0}")]
    Process(String),
    #[error(
        "fixed guest process operation failed: fixed guest process {process_id} timed out after {seconds} seconds{diagnostic}"
    )]
    ProcessTimeout {
        process_id: u32,
        seconds: u64,
        diagnostic: String,
    },
    #[error("fixed guest window identity changed: {0}")]
    WindowIdentity(String),
}

/// The fixed v0alpha3 guest profile's observable execution boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestMsiStage {
    BeforeInstallCapture,
    Install,
    AfterInstallCapture,
    PrepareDocument,
    Launch,
    OpenDocument,
    EditSaveDocument,
    Close,
    AfterExerciseCapture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestMsiStageStatus {
    Passed,
    Failed,
    NotReached,
}

#[derive(Debug, Default)]
pub struct GuestMsiRetainedSnapshots {
    pub capture_context: Option<StandardUserRuntimeContext>,
    pub before_install: Option<aiw_provider_wsb::FailedSnapshotPhase>,
    pub after_install: Option<aiw_provider_wsb::FailedSnapshotPhase>,
    pub after_exercise: Option<aiw_provider_wsb::FailedSnapshotPhase>,
}

#[derive(Debug)]
pub struct GuestMsiAttempt {
    pub result: Result<GuestMsiExecutionObservation, GuestMsiExecutionError>,
    pub stages: Vec<(GuestMsiStage, GuestMsiStageStatus)>,
    pub failed_snapshots: Option<GuestMsiRetainedSnapshots>,
}

const V3_STAGES: [GuestMsiStage; 9] = [
    GuestMsiStage::BeforeInstallCapture,
    GuestMsiStage::Install,
    GuestMsiStage::AfterInstallCapture,
    GuestMsiStage::PrepareDocument,
    GuestMsiStage::Launch,
    GuestMsiStage::OpenDocument,
    GuestMsiStage::EditSaveDocument,
    GuestMsiStage::Close,
    GuestMsiStage::AfterExerciseCapture,
];

struct StageRecorder {
    stages: Vec<(GuestMsiStage, GuestMsiStageStatus)>,
    current: Option<usize>,
    snapshots: Option<GuestMsiRetainedSnapshots>,
}

impl StageRecorder {
    fn for_scenario(records_stages: bool) -> Self {
        Self {
            stages: if records_stages {
                V3_STAGES
                    .into_iter()
                    .map(|stage| (stage, GuestMsiStageStatus::NotReached))
                    .collect()
            } else {
                Vec::new()
            },
            current: None,
            snapshots: None,
        }
    }

    fn retain_capture(
        &mut self,
        stage: GuestMsiStage,
        capture: Option<&GuestCapture>,
        context: Option<&StandardUserRuntimeContext>,
    ) {
        let Some(retained) = &mut self.snapshots else {
            return;
        };
        let Some(capture) = capture else {
            return;
        };
        if !self.stages.iter().any(|(candidate, status)| {
            *candidate == stage && *status == GuestMsiStageStatus::Passed
        }) {
            return;
        }
        let Some(registry) = &capture.registry else {
            return;
        };
        let phase = aiw_provider_wsb::FailedSnapshotPhase {
            files: capture.files.clone(),
            registry: registry.clone(),
        };
        match stage {
            GuestMsiStage::BeforeInstallCapture => {
                retained.capture_context = context.cloned();
                retained.before_install = Some(phase);
            }
            GuestMsiStage::AfterInstallCapture => retained.after_install = Some(phase),
            GuestMsiStage::AfterExerciseCapture => retained.after_exercise = Some(phase),
            _ => unreachable!("only completed capture stages retain snapshots"),
        }
    }

    fn run<T>(
        &mut self,
        stage: GuestMsiStage,
        operation: impl FnOnce() -> Result<T, GuestMsiExecutionError>,
    ) -> Result<T, GuestMsiExecutionError> {
        self.begin(stage);
        self.finish(operation())
    }

    fn begin(&mut self, stage: GuestMsiStage) {
        let Some(index) = self
            .stages
            .iter()
            .position(|(candidate, _)| *candidate == stage)
        else {
            return;
        };
        debug_assert!(self.current.is_none());
        debug_assert_eq!(self.stages[index].1, GuestMsiStageStatus::NotReached);
        debug_assert!(
            self.stages[..index]
                .iter()
                .all(|(_, status)| *status == GuestMsiStageStatus::Passed)
        );
        self.current = Some(index);
    }

    fn finish<T>(
        &mut self,
        result: Result<T, GuestMsiExecutionError>,
    ) -> Result<T, GuestMsiExecutionError> {
        if let Some(index) = self.current.take() {
            self.stages[index].1 = if result.is_ok() {
                GuestMsiStageStatus::Passed
            } else {
                GuestMsiStageStatus::Failed
            };
        }
        result
    }
}

/// Executes only the validated Notepad++ MSI profile.  Each child starts
/// suspended and is assigned to a kill-on-close job before it can run.  Every
/// success and failure path terminates and verifies the assigned process tree.
pub fn execute_fixed_notepad_plus_plus_msi(
    scenario: &CompiledMsiScenario,
) -> Result<GuestMsiExecutionObservation, GuestMsiExecutionError> {
    execute_fixed_notepad_plus_plus_msi_attempt(scenario).result
}

/// Executes the fixed profile and retains its reached native stages when an
/// operation fails.  Stage claims exist only for the v0alpha3 document profile.
pub fn execute_fixed_notepad_plus_plus_msi_attempt(
    scenario: &CompiledMsiScenario,
) -> GuestMsiAttempt {
    execute_fixed_notepad_plus_plus_msi_attempt_with_observations(scenario, None)
}

pub fn execute_fixed_notepad_plus_plus_msi_attempt_with_observations(
    scenario: &CompiledMsiScenario,
    required: Option<aiw_provider_wsb::MsiRequiredObservations>,
) -> GuestMsiAttempt {
    if let Some(required) = required
        && let Err(error) = required.validate_for(scenario)
    {
        return GuestMsiAttempt {
            result: Err(GuestMsiExecutionError::Scenario(error)),
            stages: Vec::new(),
            failed_snapshots: None,
        };
    }
    if let Err(error) = scenario.validate() {
        return GuestMsiAttempt {
            result: Err(GuestMsiExecutionError::Scenario(error.to_string())),
            stages: Vec::new(),
            failed_snapshots: None,
        };
    }

    let mut stages = StageRecorder::for_scenario(scenario.requires_application_exercise());
    stages.snapshots = scenario
        .requires_registry_observations()
        .then(GuestMsiRetainedSnapshots::default);
    let result = execute_validated_fixed_notepad_plus_plus_msi(scenario, required, &mut stages);
    let failed_snapshots = if result.is_err() {
        stages.snapshots
    } else {
        None
    };
    GuestMsiAttempt {
        result,
        stages: stages.stages,
        failed_snapshots,
    }
}

fn execute_validated_fixed_notepad_plus_plus_msi(
    scenario: &CompiledMsiScenario,
    required: Option<aiw_provider_wsb::MsiRequiredObservations>,
    stages: &mut StageRecorder,
) -> Result<GuestMsiExecutionObservation, GuestMsiExecutionError> {
    let mut acl_control = None;
    let mut standard_user_acl = None;
    let (standard_user, before_install, product_before) =
        if scenario.requires_standard_user() && scenario.requires_application_exercise() {
            stages.run(GuestMsiStage::BeforeInstallCapture, || {
                let product = scenario
                    .requires_product_registration()
                    .then(crate::guest_msi_product::ProductCapture::before_install)
                    .transpose()?;
                let standard_user = StandardUserSession::establish()?;
                if required.is_some() {
                    acl_control = Some(
                        crate::guest_document::FixedGuestAclControl::prepare()
                            .map_err(GuestMsiExecutionError::Process)?,
                    );
                }
                // Capture issues are observation data, not failed capture attempts.
                let snapshot = capture_application_state(scenario, Some(&standard_user));
                Ok((Some(standard_user), Some(snapshot), product))
            })?
        } else if scenario.requires_standard_user() {
            // Interactive profiles use the same verified fresh medium-integrity
            // account without automated filesystem or registry observations.
            (Some(StandardUserSession::establish()?), None, None)
        } else {
            (
                None,
                scenario
                    .requires_application_exercise()
                    .then(|| {
                        stages.run(GuestMsiStage::BeforeInstallCapture, || {
                            Ok(capture_application_state(scenario, None))
                        })
                    })
                    .transpose()?,
                None,
            )
        };
    stages.retain_capture(
        GuestMsiStage::BeforeInstallCapture,
        before_install.as_ref(),
        standard_user.as_ref().map(|user| user.context()),
    );
    let install_exit_code = stages.run(GuestMsiStage::Install, || {
        let installer = GuestProcess::start(MSIEXEC_PATH, &scenario.install_arguments)?;
        let install_exit_code = installer.wait_for_exit(Duration::from_secs(u64::from(
            scenario.install_timeout_seconds,
        )));
        let install_cleanup = if install_exit_code.is_ok() {
            installer.verify_empty_after_success()
        } else {
            installer.cleanup()
        };
        // Preserve only a bounded tail of the fixed MSI log. It is untrusted
        // diagnostic text, never receipt-bound application evidence.
        let installation_failed = !matches!(install_exit_code, Ok(code) if code == scenario.expected_exit_code)
            || install_cleanup.is_err();
        let diagnostic = if installation_failed && scenario.schema_version
            == aiw_provider_wsb::COMPILED_MSI_INTERACTIVE_DOCUMENT_SCENARIO_SCHEMA_VERSION
        {
            retain_interactive_install_log()
        } else {
            Ok(())
        };
        let install_exit_code = complete_process_operation(install_exit_code, install_cleanup)
            .map_err(|error| GuestMsiExecutionError::Process(format!(
                "MSI installation failed (deadline {} seconds, process {}): {error}; diagnostic retention: {diagnostic:?}",
                scenario.install_timeout_seconds, installer.process_id
            )))?;
        diagnostic.map_err(|error| GuestMsiExecutionError::Process(format!(
            "MSI installation exited with {install_exit_code}, but diagnostic retention failed: {error}"
        )))?;
        if install_exit_code != scenario.expected_exit_code {
            return Err(GuestMsiExecutionError::Process(format!(
                "fixed msiexec exited with {install_exit_code}"
            )));
        }
        Ok(install_exit_code)
    })?;

    let mut product_registration = None;
    let after_install = scenario
        .requires_application_exercise()
        .then(|| {
            stages.run(GuestMsiStage::AfterInstallCapture, || {
                product_registration = product_before.map(|product| product.after_install());
                Ok(capture_application_state(scenario, standard_user.as_ref()))
            })
        })
        .transpose()?;
    stages.retain_capture(
        GuestMsiStage::AfterInstallCapture,
        after_install.as_ref(),
        None,
    );
    let mut interactive_document = if scenario.requires_document_transfer() {
        Some(prepare_interactive_document(
            scenario,
            standard_user.as_ref(),
        )?)
    } else {
        None
    };
    let mut settings_directory = None;
    let document_exercise = if scenario.requires_application_exercise() {
        Some(stages.run(GuestMsiStage::PrepareDocument, || {
            if scenario.requires_local_settings() {
                settings_directory = Some(
                    standard_user
                        .as_ref()
                        .ok_or_else(|| {
                            GuestMsiExecutionError::Scenario(
                                "local settings require standard user".into(),
                            )
                        })?
                        .impersonate(|| {
                            crate::guest_document::FixedGuestSettingsDirectory::prepare()
                                .map_err(GuestMsiExecutionError::Process)
                        })?,
                );
            }
            prepare_fixed_document_exercise(scenario, standard_user.as_ref())
        })?)
    } else {
        None
    };
    let launch_arguments = scenario.effective_launch_arguments();
    let application = stages.run(GuestMsiStage::Launch, || {
        if let Some(standard_user) = &standard_user {
            GuestProcess::start_standard_user(
                &scenario.launch_path,
                &launch_arguments,
                standard_user,
            )
        } else {
            GuestProcess::start(&scenario.launch_path, &launch_arguments)
        }
    })?;
    let launch_process_id = application.process_id;
    let ready = stages.run(GuestMsiStage::OpenDocument, || {
        let window = application.wait_for_window(Duration::from_secs(u64::from(
            scenario.process_wait_timeout_seconds,
        )))?;
        let mut window_process_id = 0;
        unsafe { GetWindowThreadProcessId(window, Some(&mut window_process_id)) };
        if window_process_id != application.process_id {
            return Err(GuestMsiExecutionError::Process(
                "observed application window changed owner".to_owned(),
            ));
        }
        let application_token =
            collect_process_token(application.process.as_handle()).map_err(|error| {
                GuestMsiExecutionError::Process(format!(
                    "collect launched application token failed: {error}"
                ))
            })?;
        if application_token.process_id != application.process_id {
            return Err(GuestMsiExecutionError::Process(
                "collected application token changed process identity".to_owned(),
            ));
        }
        let editor = if document_exercise.is_some() {
            Some(wait_for_ready_document_editor(
                window,
                application.process_id,
                EDITOR_LOOKUP_TIMEOUT,
            )?)
        } else if interactive_document.is_some() {
            Some(wait_for_document_editor(
                window,
                application.process_id,
                EDITOR_LOOKUP_TIMEOUT,
            )?)
        } else {
            None
        };
        if let Some(control) = &mut acl_control {
            standard_user
                .as_ref()
                .ok_or_else(|| {
                    GuestMsiExecutionError::Process(
                        "ACL control has no standard-user session".into(),
                    )
                })?
                .context()
                .validate_token(&application_token)
                .map_err(GuestMsiExecutionError::Process)?;
            application.impersonate_token(&application_token, || {
                control
                    .probe_as_application()
                    .map_err(GuestMsiExecutionError::Process)
            })?;
            standard_user_acl = Some(
                control
                    .observation(application.process_id, &application_token.user_sid)
                    .map_err(GuestMsiExecutionError::Process)?,
            );
        }
        Ok((window, application_token, editor))
    });
    let (window, application_token, editor) = match ready {
        Ok(value) => value,
        Err(error) => {
            return match complete_process_operation::<()>(Err(error), application.cleanup()) {
                Err(error) => Err(error),
                Ok(()) => unreachable!("failed application operation cannot succeed"),
            };
        }
    };

    if let Some(interactive_session_seconds) = scenario.interactive_session_seconds {
        // The approved interactive lifetime begins only after the exact
        // standard-user window and token have been observed. A shorter host
        // deadline can still cancel the outer Sandbox before this wait ends.
        let operation = (|| {
            require_visible_process_window(
                window,
                application.process_id,
                "Notepad++ main window",
            )?;
            let exit_code = application
                .wait_for_exit(Duration::from_secs(u64::from(interactive_session_seconds)))
                .map_err(|error| {
                    GuestMsiExecutionError::Process(format!(
                        "interactive session wait failed: {error}"
                    ))
                })?;
            if exit_code != scenario.expected_exit_code {
                return Err(GuestMsiExecutionError::Process(format!(
                    "Notepad++ exited with {exit_code} during interactive session"
                )));
            }
            let document_transfer = if let Some(plan) = interactive_document.as_mut() {
                plan.input.revalidate()?;
                let output_bytes = plan
                    .document
                    .read_bounded(aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES)
                    .map_err(GuestMsiExecutionError::Process)?;
                validate_interactive_document_bytes(&output_bytes)?;
                Some(GuestMsiDocumentTransferObservation {
                    input_sha256: plan.input.sha256.clone(),
                    input_size_bytes: plan.input.size_bytes,
                    output_bytes,
                })
            } else {
                None
            };
            Ok((exit_code, document_transfer))
        })();
        let cleanup = if operation.is_ok() {
            application.verify_empty_after_success()
        } else {
            application.cleanup()
        };
        let (launch_exit_code, document_transfer) = complete_process_operation(operation, cleanup)?;
        return Ok(GuestMsiExecutionObservation {
            standard_user_acl: None,
            install_exit_code,
            launch_process_id,
            launch_exit_code,
            application_token,
            functional_exercise: None,
            filesystem_observations: None,
            registry_observations: None,
            product_registration: None,
            standard_user_context: standard_user.as_ref().map(|value| value.context().clone()),
            document_transfer,
        });
    }

    let pre_close = (|| {
        let functional_exercise = document_exercise
            .as_ref()
            .zip(editor)
            .map(|(plan, editor)| {
                stages.run(GuestMsiStage::EditSaveDocument, || {
                    edit_save_fixed_document(window, application.process_id, editor, plan)
                })
            })
            .transpose()?;
        Ok((window, application_token, functional_exercise))
    })();
    let (window, application_token, functional_exercise) = match pre_close {
        Ok(value) => value,
        Err(error) => {
            return match complete_process_operation::<()>(Err(error), application.cleanup()) {
                Err(error) => Err(error),
                Ok(()) => unreachable!("failed application operation cannot succeed"),
            };
        }
    };
    stages.begin(GuestMsiStage::Close);
    let operation = (|| {
        require_visible_process_window(window, application.process_id, "Notepad++ main window")?;
        unsafe { PostMessageW(Some(window), WM_CLOSE, WPARAM(0), LPARAM(0)) }.map_err(|error| {
            GuestMsiExecutionError::Process(format!("WM_CLOSE failed: {error}"))
        })?;
        let exit_code = application.wait_for_exit(Duration::from_secs(u64::from(
            scenario.graceful_close_timeout_seconds,
        )))?;
        if exit_code != scenario.expected_exit_code {
            return Err(GuestMsiExecutionError::Process(format!(
                "Notepad++ exited with {exit_code} after WM_CLOSE"
            )));
        }
        if let Some(plan) = &document_exercise {
            plan.document
                .revalidate()
                .map_err(GuestMsiExecutionError::Process)?;
        }
        Ok(exit_code)
    })();
    let cleanup = if operation.is_ok() {
        application.verify_empty_after_success()
    } else {
        application.cleanup()
    };
    let launch_exit_code = stages.finish(complete_process_operation(operation, cleanup))?;
    let (filesystem_observations, registry_observations) =
        if let Some((before_install, after_install)) = before_install.zip(after_install) {
            let after_exercise = stages.run(GuestMsiStage::AfterExerciseCapture, || {
                if let Some(control) = &acl_control {
                    control
                        .revalidate()
                        .map_err(GuestMsiExecutionError::Process)?;
                }
                if let Some(settings) = &settings_directory {
                    settings
                        .revalidate()
                        .map_err(GuestMsiExecutionError::Process)?;
                }
                Ok(capture_application_state(scenario, standard_user.as_ref()))
            })?;
            stages.retain_capture(
                GuestMsiStage::AfterExerciseCapture,
                Some(&after_exercise),
                None,
            );
            let registry = match (
                before_install.registry,
                after_install.registry,
                after_exercise.registry,
            ) {
                (Some(before_install), Some(after_install), Some(after_exercise)) => {
                    Some(GuestMsiRegistryObservation {
                        before_install,
                        after_install,
                        after_exercise,
                    })
                }
                (None, None, None) if !scenario.requires_registry_observations() => None,
                _ => {
                    return Err(GuestMsiExecutionError::Process(
                        "missing approved registry capture".to_owned(),
                    ));
                }
            };
            (
                Some(GuestMsiFilesystemObservation {
                    before_install: before_install.files,
                    after_install: after_install.files,
                    after_exercise: after_exercise.files,
                }),
                registry,
            )
        } else {
            (None, None)
        };
    Ok(GuestMsiExecutionObservation {
        standard_user_acl,
        install_exit_code,
        launch_process_id,
        launch_exit_code,
        application_token,
        functional_exercise,
        filesystem_observations,
        registry_observations,
        product_registration,
        standard_user_context: standard_user.as_ref().map(|value| value.context().clone()),
        document_transfer: None,
    })
}

struct ExercisePlan {
    expected_sha256: String,
    document: crate::FixedGuestDocument,
}

struct InteractiveDocumentPlan {
    input: HeldInteractiveDocumentInput,
    document: crate::FixedGuestDocument,
}

struct HeldInteractiveDocumentInput {
    path: PathBuf,
    file: File,
    sha256: String,
    size_bytes: u64,
    maximum_bytes: u64,
    text_only: bool,
}

impl HeldInteractiveDocumentInput {
    fn open(
        contract: &aiw_provider_wsb::InteractiveDocumentTransfer,
    ) -> Result<Self, GuestMsiExecutionError> {
        Self::open_bound(
            aiw_provider_wsb::INTERACTIVE_DOCUMENT_INPUT_PATH,
            &contract.input_sha256,
            contract.input_size_bytes,
            aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES,
            true,
        )
    }

    fn open_bound(
        path: &str,
        digest: &str,
        size: u64,
        maximum_bytes: u64,
        text_only: bool,
    ) -> Result<Self, GuestMsiExecutionError> {
        let path = PathBuf::from(path);
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            GuestMsiExecutionError::Process(format!("inspect interactive document input: {error}"))
        })?;
        if !metadata.is_file() || metadata.file_attributes() & 0x0400 != 0 {
            return Err(GuestMsiExecutionError::Process(
                "interactive document input is not an ordinary file".to_owned(),
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001)
            .custom_flags(0x0020_0000)
            .open(&path)
            .map_err(|error| {
                GuestMsiExecutionError::Process(format!(
                    "open interactive document input with a held read handle: {error}"
                ))
            })?;
        let mut value = Self {
            path,
            file,
            sha256: digest.to_owned(),
            size_bytes: size,
            maximum_bytes,
            text_only,
        };
        value.verify()?;
        Ok(value)
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, GuestMsiExecutionError> {
        let path_metadata = std::fs::symlink_metadata(&self.path).map_err(|error| {
            GuestMsiExecutionError::Process(format!(
                "inspect interactive document input path: {error}"
            ))
        })?;
        let metadata = self.file.metadata().map_err(|error| {
            GuestMsiExecutionError::Process(format!("inspect held interactive input: {error}"))
        })?;
        if !path_metadata.is_file()
            || path_metadata.file_attributes() & 0x0400 != 0
            || !metadata.is_file()
            || metadata.file_attributes() & 0x0400 != 0
            || metadata.len() != self.size_bytes
            || metadata.len() > self.maximum_bytes
        {
            return Err(GuestMsiExecutionError::Process(
                "held interactive document input identity changed".to_owned(),
            ));
        }
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
        let mut bytes = Vec::with_capacity(self.size_bytes as usize);
        (&mut self.file)
            .take(self.maximum_bytes + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
        if bytes.len() as u64 != self.size_bytes {
            return Err(GuestMsiExecutionError::Process(
                "interactive document input size changed while read".to_owned(),
            ));
        }
        Ok(bytes)
    }

    fn verify(&mut self) -> Result<(), GuestMsiExecutionError> {
        let bytes = self.read_bytes()?;
        if self.text_only {
            validate_interactive_document_bytes(&bytes)?;
        }
        if sha256(&bytes) != self.sha256 {
            return Err(GuestMsiExecutionError::Process(
                "interactive document input hash does not match the approved contract".to_owned(),
            ));
        }
        Ok(())
    }

    fn revalidate(&mut self) -> Result<(), GuestMsiExecutionError> {
        self.verify()
    }
}

pub(crate) fn read_reviewed_operator_input(
    contract: &aiw_provider_wsb::OperatorArtifactFile,
) -> Result<Vec<u8>, GuestMsiExecutionError> {
    let mut input = HeldInteractiveDocumentInput::open_bound(
        aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_PATH,
        &contract.sha256,
        contract.size_bytes,
        aiw_provider_wsb::MAX_OPERATOR_ARTIFACT_BYTES,
        false,
    )?;
    let bytes = input.read_bytes()?;
    if sha256(&bytes) != contract.sha256 {
        return Err(GuestMsiExecutionError::Process(
            "reviewed operator input hash changed".into(),
        ));
    }
    Ok(bytes)
}

fn prepare_interactive_document(
    scenario: &CompiledMsiScenario,
    standard_user: Option<&StandardUserSession>,
) -> Result<InteractiveDocumentPlan, GuestMsiExecutionError> {
    let contract = scenario.interactive_document.as_ref().ok_or_else(|| {
        GuestMsiExecutionError::Scenario(
            "interactive document profile has no input contract".to_owned(),
        )
    })?;
    let standard_user = standard_user.ok_or_else(|| {
        GuestMsiExecutionError::Scenario(
            "interactive document profile requires the standard-user session".to_owned(),
        )
    })?;
    let mut input = HeldInteractiveDocumentInput::open(contract)?;
    let initial = input.read_bytes()?;
    let document = standard_user.impersonate(|| {
        crate::FixedGuestDocument::prepare_at_with_initial(standard_user.document_root(), &initial)
            .map_err(GuestMsiExecutionError::Process)
    })?;
    Ok(InteractiveDocumentPlan { input, document })
}

fn validate_interactive_document_bytes(bytes: &[u8]) -> Result<(), GuestMsiExecutionError> {
    if bytes.len() as u64 > aiw_provider_wsb::MAX_INTERACTIVE_DOCUMENT_BYTES
        || std::str::from_utf8(bytes).is_err()
        || bytes.contains(&0)
    {
        return Err(GuestMsiExecutionError::Scenario(
            "interactive document must be bounded UTF-8 text without NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

fn prepare_fixed_document_exercise(
    scenario: &CompiledMsiScenario,
    standard_user: Option<&StandardUserSession>,
) -> Result<ExercisePlan, GuestMsiExecutionError> {
    let exercise = scenario.document_exercise.as_ref().ok_or_else(|| {
        GuestMsiExecutionError::Scenario(
            "current fixed scenario did not bind its document exercise".to_owned(),
        )
    })?;
    let expected_path = if scenario.requires_standard_user() {
        aiw_provider_wsb::STANDARD_USER_DOCUMENT_EXERCISE_PATH
    } else {
        DOCUMENT_EXERCISE_PATH
    };
    let expected_sha256 = validate_fixed_document_contract(exercise, expected_path)?;
    let document = if let Some(standard_user) = standard_user {
        standard_user.impersonate(|| {
            crate::FixedGuestDocument::prepare_at(standard_user.document_root())
                .map_err(GuestMsiExecutionError::Process)
        })?
    } else {
        crate::FixedGuestDocument::prepare().map_err(GuestMsiExecutionError::Process)?
    };
    Ok(ExercisePlan {
        expected_sha256,
        document,
    })
}

fn edit_save_fixed_document(
    main_window: HWND,
    process_id: u32,
    editor: HWND,
    plan: &ExercisePlan,
) -> Result<FunctionalExercise, GuestMsiExecutionError> {
    // HWNDs are reusable. Check both handles immediately before the input
    // sequence, rather than relying on the observations used for readiness.
    require_visible_process_window(main_window, process_id, "Notepad++ main window")?;
    require_visible_process_window(editor, process_id, "Notepad++ Scintilla editor")?;

    // WM_COMMAND and WM_CHAR are system messages below WM_USER. Windows
    // marshals their parameters across processes; no Scintilla custom message
    // or caller pointer is sent into the application process.
    send_window_message(
        main_window,
        process_id,
        WM_COMMAND,
        WPARAM(usize::from(NOTEPAD_PLUS_PLUS_SELECT_ALL_COMMAND)),
        LPARAM(0),
        COMMAND_TIMEOUT,
    )?;
    // Scintilla suppresses control WM_CHAR messages after a consumed keydown.
    // Type the printable fixed body, then exercise Enter through its normal
    // key path; the exact editor and saved CRLF bytes are still verified.
    let body = DOCUMENT_EXPECTED_TEXT.strip_suffix("\r\n").ok_or_else(|| {
        GuestMsiExecutionError::Scenario("fixed text must end in CRLF".to_owned())
    })?;
    let replacement: Vec<u16> = body.encode_utf16().collect();
    if replacement.is_empty() || replacement.len() > MAX_EXERCISE_TEXT_CODE_UNITS {
        return Err(GuestMsiExecutionError::Process(
            "fixed replacement text exceeded its bound".to_owned(),
        ));
    }
    for character in replacement {
        send_window_message(
            editor,
            process_id,
            WM_CHAR,
            WPARAM(usize::from(character)),
            LPARAM(0),
            CHARACTER_TIMEOUT,
        )?;
    }
    // VK_RETURN, scan code 0x1c, repeat count one; key-up sets the previous
    // and transition state bits. No global keyboard state is synthesized.
    send_window_message(
        editor,
        process_id,
        WM_KEYDOWN,
        WPARAM(0x0d),
        LPARAM(0x001c0001),
        COMMAND_TIMEOUT,
    )?;
    send_window_message(
        editor,
        process_id,
        WM_KEYUP,
        WPARAM(0x0d),
        LPARAM(0xc01c0001),
        COMMAND_TIMEOUT,
    )?;
    let edited = read_window_text(editor, process_id, COMMAND_TIMEOUT)?;
    if edited != DOCUMENT_EXPECTED_TEXT {
        return Err(GuestMsiExecutionError::Process(format!(
            "fixed editor content mismatch after input: observed {}; expected {}",
            text_shape(&edited),
            text_shape(DOCUMENT_EXPECTED_TEXT),
        )));
    }
    send_window_message(
        main_window,
        process_id,
        WM_COMMAND,
        WPARAM(usize::from(NOTEPAD_PLUS_PLUS_SAVE_COMMAND)),
        LPARAM(0),
        COMMAND_TIMEOUT,
    )?;
    let observed_sha256 = wait_for_document_sha256(plan, DOCUMENT_SAVE_TIMEOUT)?;
    Ok(FunctionalExercise {
        opened_document: true,
        saved_document: true,
        expected_sha256: plan.expected_sha256.clone(),
        observed_sha256,
    })
}

fn wait_for_ready_document_editor(
    parent: HWND,
    process_id: u32,
    timeout: Duration,
) -> Result<HWND, GuestMsiExecutionError> {
    wait_for_document_editor_with_initial(parent, process_id, timeout, Some(DOCUMENT_INITIAL_TEXT))
}

fn wait_for_document_editor(
    parent: HWND,
    process_id: u32,
    timeout: Duration,
) -> Result<HWND, GuestMsiExecutionError> {
    wait_for_document_editor_with_initial(parent, process_id, timeout, None)
}

fn wait_for_document_editor_with_initial(
    parent: HWND,
    process_id: u32,
    timeout: Duration,
    expected_initial_text: Option<&str>,
) -> Result<HWND, GuestMsiExecutionError> {
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        GuestMsiExecutionError::Process(
            "editor lookup timeout overflowed monotonic clock".to_owned(),
        )
    })?;
    loop {
        let remaining = remaining_timeout(deadline)?;
        require_visible_process_window(parent, process_id, "Notepad++ main window")?;
        let title = match read_window_text(parent, process_id, remaining.min(COMMAND_TIMEOUT)) {
            Ok(title) => title,
            Err(error) => {
                retry_readiness_error(error, deadline)?;
                continue;
            }
        };
        if title.to_ascii_lowercase().contains("document.txt") {
            let editor = match find_scintilla_child_window(parent, process_id) {
                Ok(editor) => editor,
                Err(error) => {
                    retry_readiness_error(error, deadline)?;
                    continue;
                }
            };
            if let Some(editor) = editor {
                require_visible_process_window(editor, process_id, "Notepad++ Scintilla editor")?;
                let initial_matches = if let Some(expected) = expected_initial_text {
                    let initial_text = match read_window_text(
                        editor,
                        process_id,
                        remaining_timeout(deadline)?.min(COMMAND_TIMEOUT),
                    ) {
                        Ok(initial_text) => initial_text,
                        Err(error) => {
                            retry_readiness_error(error, deadline)?;
                            continue;
                        }
                    };
                    initial_text == expected
                } else {
                    true
                };
                if initial_matches {
                    return Ok(editor);
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(GuestMsiExecutionError::Process(
                "Notepad++ did not expose the fixed document title and editor before timeout"
                    .to_owned(),
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn find_scintilla_child_window(
    parent: HWND,
    process_id: u32,
) -> Result<Option<HWND>, GuestMsiExecutionError> {
    let mut context = ScintillaSearch {
        process_id,
        editor: None,
    };
    unsafe { SetLastError(ERROR_SUCCESS) };
    let enumerated = unsafe {
        EnumChildWindows(
            Some(parent),
            Some(find_scintilla_child),
            LPARAM((&mut context as *mut ScintillaSearch) as isize),
        )
    };
    if !enumerated.as_bool() {
        let error = unsafe { GetLastError() };
        return Err(GuestMsiExecutionError::Process(format!(
            "EnumChildWindows failed: {error:?}"
        )));
    }
    Ok(context.editor)
}

pub(crate) fn require_visible_process_window(
    window: HWND,
    process_id: u32,
    role: &str,
) -> Result<(), GuestMsiExecutionError> {
    let mut observed_process_id = 0u32;
    unsafe { GetWindowThreadProcessId(window, Some(&mut observed_process_id)) };
    if observed_process_id != process_id || !unsafe { IsWindowVisible(window) }.as_bool() {
        return Err(GuestMsiExecutionError::WindowIdentity(format!(
            "{role} no longer belongs to the launched visible process"
        )));
    }
    Ok(())
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, GuestMsiExecutionError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(GuestMsiExecutionError::Process(
            "Notepad++ document readiness timed out".to_owned(),
        ));
    }
    Ok(remaining)
}

fn retry_readiness_error(
    error: GuestMsiExecutionError,
    deadline: Instant,
) -> Result<(), GuestMsiExecutionError> {
    if matches!(error, GuestMsiExecutionError::WindowIdentity(_)) || Instant::now() >= deadline {
        return Err(error);
    }
    thread::sleep(Duration::from_millis(25));
    Ok(())
}

fn read_window_text(
    window: HWND,
    process_id: u32,
    timeout: Duration,
) -> Result<String, GuestMsiExecutionError> {
    let mut text = vec![0u16; MAX_EXERCISE_TEXT_CODE_UNITS + 1];
    // WM_GETTEXT is a system message. Its bounded caller buffer is marshaled
    // by Windows for this cross-process send.
    send_window_message(
        window,
        process_id,
        WM_GETTEXT,
        WPARAM(text.len()),
        LPARAM(text.as_mut_ptr() as isize),
        timeout,
    )?;
    let length = text
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(text.len());
    String::from_utf16(&text[..length]).map_err(|error| {
        GuestMsiExecutionError::Process(format!("window returned invalid UTF-16 text: {error}"))
    })
}

fn send_window_message(
    window: HWND,
    process_id: u32,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    timeout: Duration,
) -> Result<(), GuestMsiExecutionError> {
    // Validate immediately before every cross-process message; a destroyed
    // HWND could otherwise be reused by a different process between polling
    // and input.
    require_visible_process_window(window, process_id, "window message target")?;
    let timeout_milliseconds = timeout.as_millis().clamp(1, u128::from(u32::MAX)) as u32;
    unsafe { SetLastError(ERROR_SUCCESS) };
    let result = unsafe {
        SendMessageTimeoutW(
            window,
            message,
            wparam,
            lparam,
            SMTO_ABORTIFHUNG | SMTO_BLOCK | SMTO_ERRORONEXIT,
            timeout_milliseconds,
            None,
        )
    };
    if result.0 != 0 {
        return Ok(());
    }
    let error = unsafe { GetLastError() };
    if error == ERROR_SUCCESS {
        return Err(GuestMsiExecutionError::Process(format!(
            "bounded {} did not complete: WIN32_ERROR(0x00000000; ERROR_SUCCESS)",
            window_message_phase(message, wparam)
        )));
    }
    let code = error.0;
    let name = if code == 1460 {
        "ERROR_TIMEOUT"
    } else {
        "WIN32_ERROR"
    };
    Err(GuestMsiExecutionError::Process(format!(
        "bounded {} failed: WIN32_ERROR(0x{code:08X}; {name})",
        window_message_phase(message, wparam),
    )))
}

fn window_message_phase(message: u32, wparam: WPARAM) -> &'static str {
    match message {
        WM_GETTEXT => "WM_GETTEXT",
        WM_CHAR => "WM_CHAR",
        WM_KEYDOWN => "WM_KEYDOWN/Enter",
        WM_KEYUP => "WM_KEYUP/Enter",
        WM_COMMAND if wparam.0 == usize::from(NOTEPAD_PLUS_PLUS_SAVE_COMMAND) => "WM_COMMAND/Save",
        WM_COMMAND if wparam.0 == usize::from(NOTEPAD_PLUS_PLUS_SELECT_ALL_COMMAND) => {
            "WM_COMMAND/SelectAll"
        }
        WM_COMMAND => "WM_COMMAND",
        _ => "window message",
    }
}

fn wait_for_document_sha256(
    plan: &ExercisePlan,
    timeout: Duration,
) -> Result<String, GuestMsiExecutionError> {
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        GuestMsiExecutionError::Process(
            "document save timeout overflowed monotonic clock".to_owned(),
        )
    })?;
    loop {
        if let Some(observed_sha256) = plan
            .document
            .observe_expected()
            .map_err(GuestMsiExecutionError::Process)?
            && observed_sha256 == plan.expected_sha256
        {
            return Ok(observed_sha256);
        }
        if Instant::now() >= deadline {
            return Err(GuestMsiExecutionError::Process(format!(
                "fixed document did not save the expected bytes before timeout: {}",
                plan.document
                    .describe_observed()
                    .unwrap_or_else(|e| format!("unavailable: {e}"))
            )));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn text_shape(text: &str) -> String {
    format!(
        "bytes={}, sha256={}, CR={}, LF={}",
        text.len(),
        sha256(text.as_bytes()),
        text.bytes().filter(|b| *b == b'\r').count(),
        text.bytes().filter(|b| *b == b'\n').count()
    )
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn validate_fixed_document_contract(
    exercise: &FixedDocumentExercise,
    expected_path: &str,
) -> Result<String, GuestMsiExecutionError> {
    let initial_sha256 = sha256(DOCUMENT_INITIAL_TEXT.as_bytes());
    let expected_sha256 = sha256(DOCUMENT_EXPECTED_TEXT.as_bytes());
    if exercise.document_path != expected_path
        || exercise.initial_sha256 != initial_sha256
        || exercise.expected_sha256 != expected_sha256
    {
        return Err(GuestMsiExecutionError::Scenario(
            "compiled document exercise did not match the fixed guest contract".to_owned(),
        ));
    }
    Ok(expected_sha256)
}

pub(crate) fn complete_process_operation<T>(
    operation: Result<T, GuestMsiExecutionError>,
    cleanup: Result<(), GuestMsiExecutionError>,
) -> Result<T, GuestMsiExecutionError> {
    match (operation, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(operation), Ok(())) => Err(operation),
        (Ok(_), Err(cleanup)) => Err(cleanup),
        (Err(operation), Err(cleanup)) => Err(GuestMsiExecutionError::Process(format!(
            "{operation}; containment cleanup also failed: {cleanup}"
        ))),
    }
}

pub(crate) struct OperatorSuspendedChild {
    process: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
    tid: u32,
}
impl OperatorSuspendedChild {
    pub(crate) fn process(&self) -> &OwnedHandle {
        &self.process
    }
}

/// A broker child independently placed into a new nested owned job while
/// still suspended. Only the owning parent can consume this type to resume
/// its exact initial thread; dropping it closes the inner kill-on-close job.
pub(crate) struct NestedOperatorChild(GuestProcess);
impl NestedOperatorChild {
    pub(crate) fn held_process(&self) -> &OwnedHandle {
        &self.0.process
    }

    pub(crate) fn resume(
        self,
        broker: &GuestProcess,
    ) -> Result<GuestProcess, GuestMsiExecutionError> {
        let child = &self.0;
        let outcome = (|| {
            if !broker.owns_process(&child.process)? || !child.is_in_owned_job()? {
                return Err(GuestMsiExecutionError::Process(
                    "nested operator root lost an owned job before resume".into(),
                ));
            }
            if unsafe { WaitForSingleObject(raw_handle(&child.process), 0) } != WAIT_TIMEOUT {
                return Err(GuestMsiExecutionError::Process(
                    "nested operator root is no longer live before resume".into(),
                ));
            }
            // Only the parent owns this one suspended initial-thread handle.
            if unsafe { ResumeThread(raw_handle(&child.initial_thread)) } != 1 {
                return Err(GuestMsiExecutionError::Process(
                    "nested operator initial thread was not suspended exactly once".into(),
                ));
            }
            Ok(())
        })();
        if let Err(error) = outcome {
            let cleanup = child
                .cleanup()
                .and_then(|()| child.verify_held_root_signaled());
            return Err(GuestMsiExecutionError::Process(format!(
                "{error}; nested suspended root cleanup={cleanup:?}"
            )));
        }
        Ok(self.0)
    }
}

/// Exact held process population observed while the reviewed installer is
/// still suspended. Includes the trusted broker and any already-present
/// outer-job infrastructure; no image-name exemptions or PID-only authority.
pub(crate) struct HeldBrokerMembers {
    installer: (u32, u64),
    members: Vec<HeldBrokerMember>,
}

struct HeldBrokerMember {
    identity: (u32, u64),
    process: OwnedHandle,
}

pub(crate) fn held_process_identity(
    process: &OwnedHandle,
) -> Result<(u32, u64), GuestMsiExecutionError> {
    use windows::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetProcessId, GetProcessTimes},
    };
    let handle = raw_handle(process);
    let pid = unsafe { GetProcessId(handle) };
    let (mut birth, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    unsafe { GetProcessTimes(handle, &mut birth, &mut exit, &mut kernel, &mut user) }.map_err(
        |e| GuestMsiExecutionError::Process(format!("held broker member lifetime: {e}")),
    )?;
    let creation = (u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime);
    if pid == 0 || creation == 0 {
        return Err(GuestMsiExecutionError::Process(
            "held broker member identity absent".into(),
        ));
    }
    Ok((pid, creation))
}

fn held_root_exit_code(process: &OwnedHandle) -> Result<u32, GuestMsiExecutionError> {
    if unsafe { WaitForSingleObject(raw_handle(process), 0) } != WAIT_OBJECT_0 {
        return Err(GuestMsiExecutionError::Process(
            "held root has not signaled".into(),
        ));
    }
    let mut code = 1;
    unsafe { GetExitCodeProcess(raw_handle(process), &mut code) }
        .map_err(|e| GuestMsiExecutionError::Process(format!("held root exit code: {e}")))?;
    Ok(code)
}
pub(crate) struct GuestProcess {
    job: ScenarioJob,
    process: OwnedHandle,
    process_id: u32,
    initial_thread_id: u32,
    initial_thread: OwnedHandle,
}

const PRIMARY_CONTROL_IMAGE: &str = r"C:\Windows\System32\cmd.exe";
const PRIMARY_CONTROL_ARGUMENTS: [&str; 3] = ["/d", "/c", "exit 42"];

/// The installer writes locally inside the disposable worker. Publish a bounded
/// raw tail only after process/job cleanup, with no compatibility claims.
fn retain_interactive_install_log() -> Result<(), String> {
    const MAX_TAIL_BYTES: u64 = 64 * 1024;
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(aiw_provider_wsb::INTERACTIVE_MSI_INSTALL_LOG_PATH)
        .map_err(|error| format!("MSI log unavailable: {error}"))?;
    let metadata = source.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err("MSI log is not a regular non-reparse file".into());
    }
    source
        .seek(SeekFrom::Start(
            metadata.len().saturating_sub(MAX_TAIL_BYTES),
        ))
        .map_err(|error| error.to_string())?;
    let mut tail = Vec::new();
    source
        .take(MAX_TAIL_BYTES)
        .read_to_end(&mut tail)
        .map_err(|error| error.to_string())?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(r"C:\AIW\Output\guest-msi-install-unverified.log")
        .map_err(|error| error.to_string())?;
    std::io::Write::write_all(&mut output, &tail).map_err(|error| error.to_string())?;
    output.sync_all().map_err(|error| error.to_string())
}

/// Ordinary-account cleanup must settle both
/// the owned job and the exact held root. Job accounting may reach
/// zero before the root object is signaled. This also applies to forced/error
/// exits and does not turn a cleanup into natural completion.
fn settle_owned_root_cleanup(
    cleanup: Result<(), GuestMsiExecutionError>,
    require_held_root_signal: bool,
    verify_held_root_signal: impl FnOnce() -> Result<(), GuestMsiExecutionError>,
) -> Result<(), GuestMsiExecutionError> {
    cleanup?;
    if require_held_root_signal {
        verify_held_root_signal()?;
    }
    Ok(())
}

impl GuestProcess {
    pub(crate) fn start_msix_worker_child(
        user: &crate::primary_interactive_user::PrimaryInteractiveUser,
        run_id: &str,
    ) -> Result<Self, GuestMsiExecutionError> {
        if !aiw_probe::valid_msix_run_id(run_id) {
            return Err(GuestMsiExecutionError::Process(
                "Invalid fixed MSIX run ID".into(),
            ));
        }
        let directory = format!(r"C:\ProgramData\AIW\MsixWorker\{run_id}");
        let path = format!(r"{directory}\agent.exe");
        Self::start_primary_bound(user, &path, &["lifecycle-child", run_id], &directory)
    }
    pub(crate) fn start_msix_driver_control(
        user: &crate::primary_interactive_user::PrimaryInteractiveUser,
    ) -> Result<Self, GuestMsiExecutionError> {
        Self::start_primary_bound(
            user,
            PRIMARY_CONTROL_IMAGE,
            &PRIMARY_CONTROL_ARGUMENTS,
            r"C:\Windows\System32",
        )
    }
    #[cfg(feature = "research-msix-lifecycle")]
    pub(crate) fn start_primary_interactive(
        user: &crate::primary_interactive_user::PrimaryInteractiveUser,
    ) -> Result<Self, GuestMsiExecutionError> {
        Self::start_primary_fixed(user, false)
    }
    #[cfg(feature = "research-msix-lifecycle")]
    pub(crate) fn start_primary_launch_control(
        user: &crate::primary_interactive_user::PrimaryInteractiveUser,
    ) -> Result<Self, GuestMsiExecutionError> {
        Self::start_primary_fixed(user, true)
    }
    #[cfg(feature = "research-msix-lifecycle")]
    fn start_primary_fixed(
        user: &crate::primary_interactive_user::PrimaryInteractiveUser,
        control: bool,
    ) -> Result<Self, GuestMsiExecutionError> {
        // Both commands are compiled in. The control cannot run application
        // code, change launch flags, or escape inherited job restrictions.
        let (path, arguments): (&str, &[&str]) = if control {
            (PRIMARY_CONTROL_IMAGE, &PRIMARY_CONTROL_ARGUMENTS)
        } else {
            (
                r"C:\AIW-Msix-Lifecycle-Input\msix_standard_user_lifecycle.exe",
                &["vm-lifecycle-child"],
            )
        };
        Self::start_primary_bound(user, path, arguments, r"C:\AIW-Msix-Lifecycle-Input")
    }
    fn start_primary_bound(
        user: &crate::primary_interactive_user::PrimaryInteractiveUser,
        path: &str,
        arguments: &[&str],
        directory: &str,
    ) -> Result<Self, GuestMsiExecutionError> {
        use windows::Win32::System::Threading::CreateProcessAsUserW;
        let application = wide(path)?;
        let directory = wide(directory)?;
        let mut command = wide(&aiw_windows_command_line::join_arguments(
            std::iter::once(path).chain(arguments.iter().copied()),
        ))?;
        let mut desktop = wide(r"winsta0\default")?;
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        };
        let mut information = PROCESS_INFORMATION::default();
        let job = ScenarioJob::create()?;
        let privilege = crate::guest_standard_user::ScopedPrivileges::enable(&[
            "SeIncreaseQuotaPrivilege",
            "SeAssignPrimaryTokenPrivilege",
        ])?;
        // SAFETY: held WTS primary token/environment, fixed writable command and
        // default interactive desktop. No handles inherited across sessions.
        let created = unsafe {
            CreateProcessAsUserW(
                Some(user.token()),
                PCWSTR(application.as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                Some(user.environment().cast_const()),
                PCWSTR(directory.as_ptr()),
                &startup,
                &mut information,
            )
        };
        created
            .map_err(|e| GuestMsiExecutionError::Process(format!("CreateProcessAsUserW: {e}")))?;
        // SAFETY: successful creation transferred these two real handles.
        let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess.0) };
        let thread = unsafe { OwnedHandle::from_raw_handle(information.hThread.0) };
        let checked = (|| {
            user.validate_child(&process)?;
            let mut physical_session = 0;
            // SAFETY: exact held suspended child PID, writable session output.
            if unsafe { ProcessIdToSessionId(information.dwProcessId, &mut physical_session) } == 0
            {
                return Err(GuestMsiExecutionError::Process(
                    windows::core::Error::from_thread().to_string(),
                ));
            }
            let mut image = [0u16; 32768];
            let mut image_length = image.len() as u32;
            // SAFETY: exact held process and bounded writable image buffer.
            unsafe {
                QueryFullProcessImageNameW(
                    raw_handle(&process),
                    PROCESS_NAME_WIN32,
                    PWSTR(image.as_mut_ptr()),
                    &mut image_length,
                )
            }
            .map_err(|e| GuestMsiExecutionError::Process(e.to_string()))?;
            let image_path = String::from_utf16(&image[..image_length as usize])
                .map_err(|e| GuestMsiExecutionError::Process(e.to_string()))?;
            if physical_session != user.session || !image_path.eq_ignore_ascii_case(path) {
                return Err(GuestMsiExecutionError::Process(
                    "Suspended primary child image/session differs".into(),
                ));
            }
            // SAFETY: exact held suspended process and owned job.
            unsafe { AssignProcessToJobObject(job.raw(), raw_handle(&process)) }.map_err(|e| {
                GuestMsiExecutionError::Process(format!("Primary owned job assignment: {e}"))
            })?;
            let mut assigned = BOOL(0);
            // SAFETY: exact owned job and still-suspended process handles.
            unsafe { IsProcessInJob(raw_handle(&process), Some(job.raw()), &mut assigned) }
                .map_err(|e| GuestMsiExecutionError::Process(e.to_string()))?;
            if !assigned.as_bool() {
                return Err(GuestMsiExecutionError::Process(
                    "Suspended primary child absent from exact job".into(),
                ));
            }
            Ok::<_, GuestMsiExecutionError>(())
        })();
        if let Err(error) = checked {
            let cleanup = terminate_unassigned_process(&process);
            return Err(GuestMsiExecutionError::Process(format!(
                "{error}; suspendedCleanup={cleanup:?}"
            )));
        }
        // Restoration can abort on failure. Establish kill-on-close ownership
        // first so process teardown cannot strand the suspended child.
        drop(privilege);
        // SAFETY: retained initial thread is still suspended exactly once.
        let previous = unsafe { ResumeThread(raw_handle(&thread)) };
        if previous != 1 {
            let cleanup = job.terminate_and_verify_empty();
            return Err(GuestMsiExecutionError::Process(format!(
                "Primary resume count {previous}; cleanup={cleanup:?}"
            )));
        }
        Ok(Self {
            job,
            process,
            process_id: information.dwProcessId,
            initial_thread_id: information.dwThreadId,
            initial_thread: thread,
        })
    }
    fn impersonate_token<T>(
        &self,
        expected: &TokenEvidence,
        operation: impl FnOnce() -> Result<T, GuestMsiExecutionError>,
    ) -> Result<T, GuestMsiExecutionError> {
        if &self.collect_token()? != expected {
            return Err(GuestMsiExecutionError::Process(
                "application token changed before ACL control".into(),
            ));
        }
        let mut token = HANDLE::default();
        // SAFETY: this is the retained process handle, never a PID lookup. A
        // primary token needs QUERY|DUPLICATE for ImpersonateLoggedOnUser.
        unsafe {
            OpenProcessToken(
                HANDLE(self.process.as_raw_handle()),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut token,
            )
        }
        .map_err(|e| {
            GuestMsiExecutionError::Process(format!("open application ACL-control token: {e}"))
        })?;
        // SAFETY: successful OpenProcessToken transfers this owned handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        crate::guest_standard_user::impersonate_primary_token(&token, operation)
    }
    pub(crate) fn process_id(&self) -> u32 {
        self.process_id
    }

    pub(crate) fn is_in_owned_job(&self) -> Result<bool, GuestMsiExecutionError> {
        let mut assigned = BOOL(0);
        // SAFETY: exact retained process and job handles remain live.
        unsafe {
            IsProcessInJob(
                raw_handle(&self.process),
                Some(self.job.raw()),
                &mut assigned,
            )
        }
        .map_err(|error| {
            GuestMsiExecutionError::Process(format!("Owned job membership: {error}"))
        })?;
        Ok(assigned.as_bool())
    }

    pub(crate) fn active_processes(&self) -> Result<u32, GuestMsiExecutionError> {
        self.job.active_processes()
    }

    pub(crate) fn diagnostic_processes(&self) -> Result<String, GuestMsiExecutionError> {
        self.job.diagnostic_processes()
    }

    /// Retained root identity; never reopen a process by a reusable PID.
    pub(crate) fn held_process(&self) -> &OwnedHandle {
        &self.process
    }

    pub(crate) fn collect_token(&self) -> Result<TokenEvidence, GuestMsiExecutionError> {
        collect_process_token(self.process.as_handle()).map_err(|error| {
            GuestMsiExecutionError::Process(format!(
                "collect launched application token failed: {error}"
            ))
        })
    }

    pub(crate) fn start_standard_user(
        path: &str,
        arguments: &[String],
        standard_user: &StandardUserSession,
    ) -> Result<Self, GuestMsiExecutionError> {
        Self::start_standard_user_measured(path, arguments, standard_user)
            .map(|(process, _)| process)
    }

    pub(crate) fn start_standard_user_measured(
        path: &str,
        arguments: &[String],
        standard_user: &StandardUserSession,
    ) -> Result<(Self, TokenEvidence), GuestMsiExecutionError> {
        Self::start_standard_user_checked(path, arguments, standard_user, |_| Ok(()))
    }

    pub(crate) fn start_standard_user_checked(
        path: &str,
        arguments: &[String],
        standard_user: &StandardUserSession,
        check_suspended_image: impl FnOnce(&OwnedHandle) -> Result<(), GuestMsiExecutionError>,
    ) -> Result<(Self, TokenEvidence), GuestMsiExecutionError> {
        let executable = Path::new(path);
        let parent = executable.parent().ok_or_else(|| {
            GuestMsiExecutionError::Process("fixed executable does not have a parent".to_owned())
        })?;
        let command_line = aiw_windows_command_line::join_arguments(
            std::iter::once(path).chain(arguments.iter().map(String::as_str)),
        );
        let executable_wide = wide(path)?;
        let parent_wide = wide_os(parent.as_os_str())?;
        let mut command_line_wide = wide(&command_line)?;
        validate_standard_user_command_line(&command_line_wide)?;
        let job = ScenarioJob::create()?;
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut information = PROCESS_INFORMATION::default();
        let user_name = wide(aiw_provider_wsb::STANDARD_USER_ACCOUNT_NAME)?;
        let domain = wide(".")?;
        crate::guest_desktop::grant_standard_user_desktop_access(
            &standard_user.context().user_sid,
        )?;
        let password = standard_user.take_password()?;
        // SAFETY: the one-use credentials, loaded profile/environment and fixed
        // executable buffers remain valid through the synchronous logon call.
        let created = unsafe {
            CreateProcessWithLogonW(
                PCWSTR(user_name.as_ptr()),
                PCWSTR(domain.as_ptr()),
                PCWSTR(password.as_ptr()),
                0,
                PCWSTR(executable_wide.as_ptr()),
                PWSTR(command_line_wide.as_mut_ptr()),
                (CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT).0,
                standard_user.environment(),
                PCWSTR(parent_wide.as_ptr()),
                &startup,
                &mut information,
            )
        };
        let launch_error = windows::core::Error::from_thread();
        drop(password);
        if created.0 == 0 {
            return Err(GuestMsiExecutionError::Process(format!(
                "CreateProcessWithLogonW failed: {launch_error}"
            )));
        }
        let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess.0) };
        let thread = unsafe { OwnedHandle::from_raw_handle(information.hThread.0) };
        if let Err(error) = standard_user.validate_suspended_child(process.as_handle()) {
            let cleanup = terminate_unassigned_process(&process);
            return Err(GuestMsiExecutionError::Process(format!(
                "standard-user child token validation failed: {error}; cleanup={cleanup:?}"
            )));
        }
        let held_token = match aiw_token::collect_process_token(process.as_handle()) {
            Ok(token) => token,
            Err(error) => {
                let cleanup = terminate_unassigned_process(&process);
                return Err(GuestMsiExecutionError::Process(format!(
                    "held standard-user token failed: {error}; cleanup={cleanup:?}"
                )));
            }
        };
        let desktop_access = standard_user.impersonate(|| {
            let name = wide("Default")?;
            // Read-only access preflight: no desktop switch or ACL mutation.
            unsafe { SetLastError(ERROR_SUCCESS) };
            let desktop = unsafe { OpenDesktopW(PCWSTR(name.as_ptr()), 0, BOOL(0), 0x00c3) };
            if desktop.is_invalid() {
                return Err(GuestMsiExecutionError::Process(format!(
                    "standard-user Default desktop access failed: {}",
                    unsafe { GetLastError() }.0
                )));
            }
            if !unsafe { CloseDesktop(desktop) }.as_bool() {
                return Err(GuestMsiExecutionError::Process(
                    "close desktop access probe failed".to_owned(),
                ));
            }
            Ok(())
        });
        if let Err(error) = desktop_access {
            let cleanup = terminate_unassigned_process(&process);
            return Err(GuestMsiExecutionError::Process(format!(
                "{error}; cleanup={cleanup:?}"
            )));
        }
        Self::finish_checked_visible_launch(
            job,
            process,
            thread,
            information,
            held_token,
            check_suspended_image,
        )
    }

    /// Duplicate only reported suspended child handles from the retained
    /// measured same-account launcher. A PID alone is never process authority.
    pub(crate) fn duplicate_operator_child(
        &self,
        process_value: u64,
        thread_value: u64,
        pid: u32,
        tid: u32,
    ) -> Result<OperatorSuspendedChild, GuestMsiExecutionError> {
        use windows::Win32::{
            Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle},
            System::Threading::{
                GetCurrentProcess, GetProcessId, GetProcessIdOfThread, GetThreadId,
            },
        };
        let duplicate = |value: u64| -> Result<OwnedHandle, GuestMsiExecutionError> {
            let value = usize::try_from(value)
                .ok()
                .filter(|v| *v != 0 && *v <= isize::MAX as usize)
                .ok_or_else(|| {
                    GuestMsiExecutionError::Process("invalid suspended child handle value".into())
                })?;
            let mut result = HANDLE::default();
            unsafe {
                DuplicateHandle(
                    raw_handle(&self.process),
                    HANDLE(value as *mut c_void),
                    GetCurrentProcess(),
                    &mut result,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            }
            .map_err(|e| {
                GuestMsiExecutionError::Process(format!(
                    "duplicate exact launcher child handle: {e}"
                ))
            })?;
            Ok(unsafe { OwnedHandle::from_raw_handle(result.0) })
        };
        let process = duplicate(process_value)?;
        let thread = duplicate(thread_value)?;
        let mut assigned = BOOL(0);
        unsafe { IsProcessInJob(raw_handle(&process), Some(self.job.raw()), &mut assigned) }
            .map_err(|e| {
                GuestMsiExecutionError::Process(format!("verify inherited operator job: {e}"))
            })?;
        if !assigned.as_bool()
            || pid == 0
            || tid == 0
            || pid == self.process_id
            || unsafe { GetProcessId(raw_handle(&process)) } != pid
            || unsafe { GetThreadId(raw_handle(&thread)) } != tid
            || unsafe { GetProcessIdOfThread(raw_handle(&thread)) } != pid
        {
            return Err(GuestMsiExecutionError::Process(
                "suspended operator child identity/thread/owned job differs".into(),
            ));
        }
        Ok(OperatorSuspendedChild {
            process,
            thread,
            pid,
            tid,
        })
    }

    fn owns_process(&self, process: &OwnedHandle) -> Result<bool, GuestMsiExecutionError> {
        let mut assigned = BOOL(0);
        unsafe { IsProcessInJob(raw_handle(process), Some(self.job.raw()), &mut assigned) }
            .map_err(|e| {
                GuestMsiExecutionError::Process(format!("verify exact owned broker/child job: {e}"))
            })?;
        Ok(assigned.as_bool())
    }

    pub(crate) fn verify_held_root_live(&self) -> Result<(), GuestMsiExecutionError> {
        if unsafe { WaitForSingleObject(raw_handle(&self.process), 0) } != WAIT_TIMEOUT {
            return Err(GuestMsiExecutionError::Process(format!(
                "held installed broker root is not live; exit={:?}",
                held_root_exit_code(&self.process)
            )));
        }
        if !self.is_in_owned_job()? {
            return Err(GuestMsiExecutionError::Process(
                "held broker root lost its owned job".into(),
            ));
        }
        Ok(())
    }

    fn complete_owned_member_ids(&self) -> Result<Vec<u32>, GuestMsiExecutionError> {
        let list = self.job.member_pid_list().map_err(|e| {
            GuestMsiExecutionError::Process(format!("bounded outer broker job members: {e}"))
        })?;
        if list.assigned != list.returned || list.returned as usize > MAX_DIAGNOSTIC_JOB_PIDS {
            return Err(GuestMsiExecutionError::Process(format!(
                "incomplete outer broker job roster: assigned={}, returned={}",
                list.assigned, list.returned
            )));
        }
        let mut ids = Vec::with_capacity(list.returned as usize);
        for &pid in &list.pids[..list.returned as usize] {
            let pid = u32::try_from(pid).ok().filter(|&p| p != 0).ok_or_else(|| {
                GuestMsiExecutionError::Process("invalid outer job member PID".into())
            })?;
            if ids.contains(&pid) {
                return Err(GuestMsiExecutionError::Process(
                    "duplicate outer job member PID".into(),
                ));
            }
            ids.push(pid);
        }
        Ok(ids)
    }

    /// Record outer-job members before allowing any installer code to run.
    /// Other than the exact suspended installer, any already present member
    /// must have a held measured lifetime and actual outer membership.
    pub(crate) fn capture_broker_members(
        &self,
        installer: &OwnedHandle,
    ) -> Result<HeldBrokerMembers, GuestMsiExecutionError> {
        use windows::Win32::System::Threading::PROCESS_SYNCHRONIZE;
        self.verify_held_root_live()?;
        let installer_id = held_process_identity(installer)?;
        let broker_id = held_process_identity(&self.process)?;
        if installer_id == broker_id
            || !self.owns_process(installer)?
            || unsafe { WaitForSingleObject(raw_handle(installer), 0) } != WAIT_TIMEOUT
        {
            return Err(GuestMsiExecutionError::Process(
                "initial installer identity or outer membership differs".into(),
            ));
        }
        let mut members = Vec::new();
        for pid in self.complete_owned_member_ids()? {
            if pid == installer_id.0 {
                continue;
            }
            let process = if pid == broker_id.0 {
                self.process
                    .try_clone()
                    .map_err(|e| GuestMsiExecutionError::Process(e.to_string()))?
            } else {
                let handle = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        false,
                        pid,
                    )
                }
                .map_err(|e| {
                    GuestMsiExecutionError::Process(format!(
                        "pre-resume outer member {pid} unavailable: {e}"
                    ))
                })?;
                unsafe { OwnedHandle::from_raw_handle(handle.0) }
            };
            let identity = held_process_identity(&process)?;
            if identity.0 != pid
                || !self.owns_process(&process)?
                || unsafe { WaitForSingleObject(raw_handle(&process), 0) } != WAIT_TIMEOUT
            {
                return Err(GuestMsiExecutionError::Process(format!(
                    "pre-resume outer member {pid} changed or unavailable"
                )));
            }
            members.push(HeldBrokerMember { identity, process });
        }
        if !members.iter().any(|m| m.identity == broker_id) {
            return Err(GuestMsiExecutionError::Process(
                "held broker missing from pre-resume outer roster".into(),
            ));
        }
        Ok(HeldBrokerMembers {
            installer: installer_id,
            members,
        })
    }

    /// Gate second-stage authorization on independently settled inner custody,
    /// not a scalar outer-job accounting count. Outer members must reconcile
    /// to exact held pre-resume lifetimes or the same now-ended installer.
    pub(crate) fn verify_settled_installer(
        &self,
        installer: &GuestProcess,
        retained_root: &OwnedHandle,
        baseline: &HeldBrokerMembers,
    ) -> Result<(), GuestMsiExecutionError> {
        self.verify_held_root_live()?;
        if held_process_identity(installer.held_process())? != baseline.installer
            || held_process_identity(retained_root)? != baseline.installer
        {
            return Err(GuestMsiExecutionError::Process(
                "same held installer lifetime required for application authorization".into(),
            ));
        }
        if held_root_exit_code(installer.held_process())? != 0
            || held_root_exit_code(retained_root)? != 0
        {
            return Err(GuestMsiExecutionError::Process(
                "held installer did not exit successfully".into(),
            ));
        }
        let inner = installer.active_processes()?;
        if inner != 0 {
            return Err(GuestMsiExecutionError::Process(format!(
                "installer inner job still active: {inner}"
            )));
        }
        let broker_id = held_process_identity(&self.process)?;
        let ids = self.complete_owned_member_ids()?;
        if !ids.contains(&broker_id.0) {
            return Err(GuestMsiExecutionError::Process(
                "live held broker missing from application-stage outer roster".into(),
            ));
        }
        for pid in ids {
            // Retained signaled roots cannot be replaced by a new same-PID
            // lifetime while these exact handles remain held.
            if pid == baseline.installer.0 {
                continue;
            }
            let member = baseline
                .members
                .iter()
                .find(|m| m.identity.0 == pid)
                .ok_or_else(|| {
                    GuestMsiExecutionError::Process(format!(
                        "unexpected outer broker job member {pid}; {:?}",
                        self.diagnostic_processes()
                    ))
                })?;
            if held_process_identity(&member.process)? != member.identity {
                return Err(GuestMsiExecutionError::Process(format!(
                    "held outer member {pid} lifetime changed"
                )));
            }
            match unsafe { WaitForSingleObject(raw_handle(&member.process), 0) } {
                WAIT_TIMEOUT if self.owns_process(&member.process)? => {}
                WAIT_OBJECT_0 if pid != broker_id.0 => {}
                _ => {
                    return Err(GuestMsiExecutionError::Process(format!(
                        "held outer member {pid} unresolved"
                    )));
                }
            }
        }
        self.verify_held_root_live()
    }
    /// The ordinary installed-workflow broker remains in the outer owned
    /// kill-on-close job through the installer. Each exact duplicated child
    /// enters a separate nested job before it can run; no breakaway flags.
    /// Parent still independently admits the exact held image/token/session.
    pub(crate) fn nest_operator_child(
        &self,
        child: OperatorSuspendedChild,
    ) -> Result<NestedOperatorChild, GuestMsiExecutionError> {
        if !self.owns_process(&child.process)? {
            return Err(GuestMsiExecutionError::Process(
                "suspended child absent from outer broker job".into(),
            ));
        }
        let job = ScenarioJob::create()?;
        unsafe { AssignProcessToJobObject(job.raw(), raw_handle(&child.process)) }.map_err(
            |e| GuestMsiExecutionError::Process(format!("assign exact nested operator job: {e}")),
        )?;
        let nested = GuestProcess {
            job,
            process: child.process,
            process_id: child.pid,
            initial_thread_id: child.tid,
            initial_thread: child.thread,
        };
        if !nested.is_in_owned_job()? || !self.owns_process(&nested.process)? {
            return Err(GuestMsiExecutionError::Process(
                "suspended child absent from exact nested and outer jobs".into(),
            ));
        }
        Ok(NestedOperatorChild(nested))
    }

    /// Once the trusted broker has exited naturally, resume exactly once
    /// through the duplicated initial thread, and transfer the existing owned
    /// job to the measured app root. Caller must have verified its held token.
    pub(crate) fn resume_operator_child(
        &mut self,
        child: OperatorSuspendedChild,
    ) -> Result<(), GuestMsiExecutionError> {
        let mut helper_exit = 1;
        if unsafe { WaitForSingleObject(raw_handle(&self.process), 0) } != WAIT_OBJECT_0
            || unsafe { GetExitCodeProcess(raw_handle(&self.process), &mut helper_exit) }.is_err()
            || helper_exit != 0
        {
            return Err(GuestMsiExecutionError::Process(
                "fixed operator launcher has not exited normally before target resume".into(),
            ));
        }
        let mut assigned = BOOL(0);
        unsafe {
            IsProcessInJob(
                raw_handle(&child.process),
                Some(self.job.raw()),
                &mut assigned,
            )
        }
        .map_err(|e| {
            GuestMsiExecutionError::Process(format!("verify operator job before resume: {e}"))
        })?;
        if !assigned.as_bool() {
            return Err(GuestMsiExecutionError::Process(
                "suspended app absent from owned job".into(),
            ));
        }
        if unsafe { ResumeThread(raw_handle(&child.thread)) } != 1 {
            return Err(GuestMsiExecutionError::Process(
                "restricted operator initial thread was not suspended exactly once".into(),
            ));
        }
        self.process = child.process;
        self.initial_thread = child.thread;
        self.process_id = child.pid;
        self.initial_thread_id = child.tid;
        Ok(())
    }

    /// The existing suspended process must enter its exact kill-on-close job
    /// before the caller's reviewed-image check and single resume. Shared by
    /// the ordinary and restricted visible paths.
    fn finish_checked_visible_launch(
        job: ScenarioJob,
        process: OwnedHandle,
        thread: OwnedHandle,
        information: PROCESS_INFORMATION,
        held_token: TokenEvidence,
        check_suspended_image: impl FnOnce(&OwnedHandle) -> Result<(), GuestMsiExecutionError>,
    ) -> Result<(Self, TokenEvidence), GuestMsiExecutionError> {
        if let Err(error) = unsafe { AssignProcessToJobObject(job.raw(), raw_handle(&process)) } {
            let cleanup = terminate_unassigned_process(&process);
            return Err(GuestMsiExecutionError::Process(format!(
                "AssignProcessToJobObject failed: {error}; cleanup={cleanup:?}"
            )));
        }
        if let Err(error) = check_suspended_image(&process) {
            return complete_process_operation(Err(error), job.terminate_and_verify_empty());
        }
        let previous_suspend_count = unsafe { ResumeThread(raw_handle(&thread)) };
        if previous_suspend_count != 1 {
            let cleanup = job.terminate_and_verify_empty();
            return Err(GuestMsiExecutionError::Process(format!(
                "ResumeThread returned unexpected suspend count {previous_suspend_count}; cleanup={cleanup:?}"
            )));
        }
        Ok((
            Self {
                job,
                process,
                process_id: information.dwProcessId,
                initial_thread_id: information.dwThreadId,
                initial_thread: thread,
            },
            held_token,
        ))
    }

    pub(crate) fn start(path: &str, arguments: &[String]) -> Result<Self, GuestMsiExecutionError> {
        Self::start_checked(path, arguments, |_| Ok(()))
    }

    /// Same elevated interactive guest installer launch, with an optional
    /// exact held-root observation before resuming the owned suspended child.
    pub(crate) fn start_checked(
        path: &str,
        arguments: &[String],
        check_suspended: impl FnOnce(&OwnedHandle) -> Result<(), GuestMsiExecutionError>,
    ) -> Result<Self, GuestMsiExecutionError> {
        let executable = Path::new(path);
        let parent = executable.parent().ok_or_else(|| {
            GuestMsiExecutionError::Process("fixed executable does not have a parent".to_owned())
        })?;
        let command_line = aiw_windows_command_line::join_arguments(
            std::iter::once(path).chain(arguments.iter().map(String::as_str)),
        );
        let executable_wide = wide(path)?;
        let parent_wide = wide_os(parent.as_os_str())?;
        let mut command_line_wide = wide(&command_line)?;
        let job = ScenarioJob::create()?;
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut information = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessW(
                PCWSTR(executable_wide.as_ptr()),
                Some(PWSTR(command_line_wide.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                None,
                PCWSTR(parent_wide.as_ptr()),
                &startup,
                &mut information,
            )
        }
        .map_err(|error| {
            GuestMsiExecutionError::Process(format!("CreateProcessW failed: {error}"))
        })?;
        let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess.0) };
        let thread = unsafe { OwnedHandle::from_raw_handle(information.hThread.0) };
        if let Err(error) = unsafe { AssignProcessToJobObject(job.raw(), raw_handle(&process)) } {
            // Assignment failed, so the job cannot prove cleanup.  The child
            // is still suspended and must be terminated through its exact
            // process handle before returning.
            let cleanup = terminate_unassigned_process(&process);
            return Err(GuestMsiExecutionError::Process(format!(
                "AssignProcessToJobObject failed: {error}; cleanup={cleanup:?}"
            )));
        }
        if let Err(error) = check_suspended(&process) {
            // Job accounting can reach zero before the terminated root's
            // process object is signaled. Verify both before reporting cleanup.
            let cleanup = job
                .terminate_and_verify_empty()
                .and_then(|()| verify_suspended_process_exit(&process));
            return Err(GuestMsiExecutionError::Process(format!(
                "suspended installer identity refused: {error}; cleanup={cleanup:?}"
            )));
        }
        let previous_suspend_count = unsafe { ResumeThread(raw_handle(&thread)) };
        if previous_suspend_count != 1 {
            let cleanup = job.terminate_and_verify_empty();
            return Err(GuestMsiExecutionError::Process(format!(
                "ResumeThread returned unexpected suspend count {previous_suspend_count}; cleanup={cleanup:?}"
            )));
        }
        Ok(Self {
            job,
            process,
            process_id: information.dwProcessId,
            initial_thread_id: information.dwThreadId,
            initial_thread: thread,
        })
    }

    pub(crate) fn wait_for_exit(&self, timeout: Duration) -> Result<i32, GuestMsiExecutionError> {
        self.wait_for_exit_observing(timeout, |_| {})
    }

    pub(crate) fn wait_for_exit_observing(
        &self,
        timeout: Duration,
        mut observe: impl FnMut(Instant),
    ) -> Result<i32, GuestMsiExecutionError> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            GuestMsiExecutionError::Process("process timeout overflowed monotonic clock".to_owned())
        })?;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(GuestMsiExecutionError::ProcessTimeout {
                    process_id: self.process_id,
                    seconds: timeout.as_secs(),
                    diagnostic: String::new(),
                });
            }
            let milliseconds = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50))
                .as_millis()
                .clamp(1, u128::from(u32::MAX)) as u32;
            match unsafe { WaitForSingleObject(raw_handle(&self.process), milliseconds) } {
                WAIT_OBJECT_0 => {
                    let mut exit_code = 0u32;
                    unsafe { GetExitCodeProcess(raw_handle(&self.process), &mut exit_code) }
                        .map_err(|error| {
                            GuestMsiExecutionError::Process(format!(
                                "GetExitCodeProcess failed: {error}"
                            ))
                        })?;
                    return Ok(exit_code as i32);
                }
                WAIT_TIMEOUT => observe(deadline),
                WAIT_FAILED => {
                    return Err(GuestMsiExecutionError::Process(
                        "WaitForSingleObject failed".to_owned(),
                    ));
                }
                _ => {
                    return Err(GuestMsiExecutionError::Process(
                        "WaitForSingleObject returned an unexpected status".to_owned(),
                    ));
                }
            }
        }
    }

    pub(crate) fn wait_for_window(
        &self,
        timeout: Duration,
    ) -> Result<HWND, GuestMsiExecutionError> {
        self.wait_for_window_observing(timeout, |_| {})
    }

    pub(crate) fn wait_for_window_observing(
        &self,
        timeout: Duration,
        mut observe: impl FnMut(Instant),
    ) -> Result<HWND, GuestMsiExecutionError> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            GuestMsiExecutionError::Process(
                "window observation timeout overflowed monotonic clock".to_owned(),
            )
        })?;
        loop {
            let context = self.find_visible_window(None)?;
            if let Some(window) = context.window {
                return Ok(window);
            }
            match unsafe { WaitForSingleObject(raw_handle(&self.process), 0) } {
                WAIT_TIMEOUT => {}
                WAIT_OBJECT_0 => {
                    return Err(GuestMsiExecutionError::Process(
                        "Application exited before a window was observed".to_owned(),
                    ));
                }
                _ => {
                    return Err(GuestMsiExecutionError::Process(
                        "could not observe the launched process".to_owned(),
                    ));
                }
            }
            if Instant::now() >= deadline {
                unsafe { SetLastError(ERROR_SUCCESS) };
                let input_idle = unsafe { WaitForInputIdle(raw_handle(&self.process), 0) };
                let input_idle_error = unsafe { GetLastError() }.0;
                let mut thread_exit = 0;
                let thread_query = unsafe {
                    GetExitCodeThread(raw_handle(&self.initial_thread), &mut thread_exit)
                };
                return Err(GuestMsiExecutionError::Process(format!(
                    "Application window was not observed before timeout; pid={}, windows={}, inputIdle={input_idle}/{input_idle_error}, threadExit={thread_exit}/{}, jobProcesses={:?}, station={}, agentDesktop={}, childDesktop={}",
                    self.process_id,
                    context.matching_windows,
                    thread_query.is_ok(),
                    self.job.active_processes(),
                    user_object_name(unsafe { GetProcessWindowStation() }),
                    user_object_name(unsafe { GetThreadDesktop(GetCurrentThreadId()) }),
                    user_object_name(unsafe { GetThreadDesktop(self.initial_thread_id) }),
                )));
            }
            observe(deadline);
            thread::sleep(Duration::from_millis(25));
        }
    }

    pub(crate) fn request_visible_window_close(
        &self,
        window: HWND,
    ) -> Result<(), GuestMsiExecutionError> {
        require_visible_process_window(window, self.process_id, "main window")?;
        // SAFETY: this window was just rechecked against the held process.
        unsafe { PostMessageW(Some(window), WM_CLOSE, WPARAM(0), LPARAM(0)) }
            .map_err(|error| GuestMsiExecutionError::Process(format!("WM_CLOSE failed: {error}")))
    }

    fn find_visible_window<'a>(
        &self,
        already_closed: Option<&'a [HWND]>,
    ) -> Result<WindowSearch<'a>, GuestMsiExecutionError> {
        let mut search = WindowSearch {
            process_id: self.process_id,
            window: None,
            matching_windows: 0,
            already_closed,
        };
        // SAFETY: EnumWindows invokes callbacks synchronously while search is borrowed.
        unsafe {
            EnumWindows(
                Some(find_window_for_process),
                LPARAM((&mut search as *mut WindowSearch<'_>) as isize),
            )
        }
        .map_err(|error| GuestMsiExecutionError::Process(format!("EnumWindows failed: {error}")))?;
        Ok(search)
    }

    pub(crate) fn close_reviewed_windows(
        &self,
        timeout: Duration,
    ) -> Result<i32, GuestMsiExecutionError> {
        let deadline = Instant::now() + timeout;
        let mut requested = Vec::new();
        while Instant::now() < deadline {
            if let Some(window) = self.find_visible_window(Some(&requested))?.window {
                self.request_visible_window_close(window)?;
                requested.push(window);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let millis = remaining.as_millis().min(200) as u32;
            match unsafe { WaitForSingleObject(raw_handle(&self.process), millis) } {
                WAIT_OBJECT_0 if requested.is_empty() => {
                    return Err(GuestMsiExecutionError::Process(format!(
                        "reviewed application exited with {} before any WM_CLOSE request was posted",
                        self.wait_for_exit(Duration::from_secs(1))?,
                    )));
                }
                WAIT_OBJECT_0 => return self.wait_for_exit(Duration::from_secs(1)),
                WAIT_TIMEOUT => {}
                _ => {
                    return Err(GuestMsiExecutionError::Process(
                        "could not observe the reviewed application closing".to_owned(),
                    ));
                }
            }
        }
        Err(GuestMsiExecutionError::Process(format!(
            "reviewed application did not exit within {} seconds after {} window close requests",
            timeout.as_secs(),
            requested.len(),
        )))
    }

    pub(crate) fn cleanup(&self) -> Result<(), GuestMsiExecutionError> {
        self.job.terminate_and_verify_empty()
    }
    /// Job accounting alone can reach zero before the held root is signaled.
    /// This is a cleanup observation, not a natural application exit claim.
    pub(crate) fn verify_held_root_signaled(&self) -> Result<(), GuestMsiExecutionError> {
        verify_suspended_process_exit(&self.process)
    }

    /// Confirm cleanup of the held root separately from observed job emptiness.
    /// This must not produce a natural exit observation.
    pub(crate) fn settle_cleanup(
        &self,
        cleanup: Result<(), GuestMsiExecutionError>,
        require_held_root_signal: bool,
    ) -> Result<(), GuestMsiExecutionError> {
        settle_owned_root_cleanup(cleanup, require_held_root_signal, || {
            self.verify_held_root_signaled()
        })
    }

    pub(crate) fn verify_empty_after_success(&self) -> Result<(), GuestMsiExecutionError> {
        let deadline = Instant::now().checked_add(CLEANUP_TIMEOUT).ok_or_else(|| {
            GuestMsiExecutionError::Process("cleanup timeout overflowed monotonic clock".to_owned())
        })?;
        loop {
            match self.job.active_processes() {
                Ok(0) => return Ok(()),
                Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(_) => {
                    let cleanup = self.job.terminate_and_verify_empty();
                    return Err(GuestMsiExecutionError::Process(format!(
                        "guest child processes remained after the expected process exit; cleanup={cleanup:?}"
                    )));
                }
                Err(error) => {
                    let cleanup = self.job.terminate_and_verify_empty();
                    return Err(GuestMsiExecutionError::Process(format!(
                        "could not verify guest descendant cleanup: {error}; cleanup={cleanup:?}"
                    )));
                }
            }
        }
    }
}

fn terminate_unassigned_process(process: &OwnedHandle) -> Result<(), GuestMsiExecutionError> {
    unsafe { TerminateProcess(raw_handle(process), 1) }.map_err(|error| {
        GuestMsiExecutionError::Process(format!("TerminateProcess failed: {error}"))
    })?;
    verify_suspended_process_exit(process)
}

pub(crate) fn verify_suspended_process_exit(
    process: &OwnedHandle,
) -> Result<(), GuestMsiExecutionError> {
    match unsafe { WaitForSingleObject(raw_handle(process), CLEANUP_TIMEOUT.as_millis() as u32) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(GuestMsiExecutionError::Process(
            "suspended process did not exit during cleanup".to_owned(),
        )),
        _ => Err(GuestMsiExecutionError::Process(
            "could not verify suspended process cleanup".to_owned(),
        )),
    }
}

struct ScenarioJob {
    handle: OwnedHandle,
}

const MAX_DIAGNOSTIC_JOB_PIDS: usize =
    aiw_provider_wsb::job_observation::MAX_JOB_MEMBER_ENUMERATED_SLOTS_PER_SAMPLE as usize;
const MAX_REPORTED_JOB_PIDS: usize = 16;

#[repr(C)]
struct DiagnosticJobPidList {
    assigned: u32,
    returned: u32,
    pids: [usize; MAX_DIAGNOSTIC_JOB_PIDS],
}

impl ScenarioJob {
    fn create() -> Result<Self, GuestMsiExecutionError> {
        let handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(|error| {
            GuestMsiExecutionError::Process(format!("CreateJobObjectW failed: {error}"))
        })?;
        let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(
                raw_handle(&handle),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|error| {
            GuestMsiExecutionError::Process(format!("SetInformationJobObject failed: {error}"))
        })?;
        Ok(Self { handle })
    }

    fn raw(&self) -> HANDLE {
        raw_handle(&self.handle)
    }

    fn active_processes(&self) -> Result<u32, GuestMsiExecutionError> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        unsafe {
            QueryInformationJobObject(
                Some(self.raw()),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                None,
            )
        }
        .map_err(|error| {
            GuestMsiExecutionError::Process(format!("QueryInformationJobObject failed: {error}"))
        })?;
        Ok(accounting.ActiveProcesses)
    }

    fn member_pid_list(&self) -> windows::core::Result<DiagnosticJobPidList> {
        let mut list = DiagnosticJobPidList {
            assigned: 0,
            returned: 0,
            pids: [0; MAX_DIAGNOSTIC_JOB_PIDS],
        };
        unsafe {
            QueryInformationJobObject(
                Some(self.raw()),
                JobObjectBasicProcessIdList,
                (&mut list as *mut DiagnosticJobPidList).cast(),
                std::mem::size_of::<DiagnosticJobPidList>() as u32,
                None,
            )
        }?;
        Ok(list)
    }

    fn diagnostic_processes(&self) -> Result<String, GuestMsiExecutionError> {
        let list = self.member_pid_list().map_err(|error| {
            GuestMsiExecutionError::Process(format!(
                "query bounded guest job process IDs failed: {error}"
            ))
        })?;
        if list.returned as usize > MAX_DIAGNOSTIC_JOB_PIDS {
            return Err(GuestMsiExecutionError::Process(
                "guest job returned more process IDs than the supplied buffer".to_owned(),
            ));
        }
        let mut entries = Vec::new();
        for &pid in list.pids[..(list.returned as usize).min(MAX_REPORTED_JOB_PIDS)].iter() {
            let Ok(pid) = u32::try_from(pid) else {
                entries.push("invalid PID".to_owned());
                continue;
            };
            let image = self.diagnostic_process_image(pid);
            entries.push(format!("{pid}:{image}"));
        }
        Ok(format!(
            "assigned={}, returned={}, images=[{}]",
            list.assigned,
            list.returned,
            entries.join(", ")
        ))
    }

    fn diagnostic_process_image(&self, pid: u32) -> String {
        let process = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(process) => unsafe { OwnedHandle::from_raw_handle(process.0) },
            Err(_) => return "unavailable".to_owned(),
        };
        let mut belongs_to_job = windows::core::BOOL::default();
        if unsafe { IsProcessInJob(raw_handle(&process), Some(self.raw()), &mut belongs_to_job) }
            .is_err()
            || !belongs_to_job.as_bool()
        {
            return "no longer in job".to_owned();
        }
        let mut path = [0u16; 1024];
        let mut len = path.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                raw_handle(&process),
                PROCESS_NAME_WIN32,
                PWSTR(path.as_mut_ptr()),
                &mut len,
            )
        }
        .is_err()
        {
            return "image unavailable".to_owned();
        }
        let path = String::from_utf16_lossy(&path[..len as usize]);
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or("image unavailable")
            .chars()
            .take(96)
            .collect()
    }

    fn terminate_and_verify_empty(&self) -> Result<(), GuestMsiExecutionError> {
        if self.active_processes()? > 0 {
            unsafe { TerminateJobObject(self.raw(), 1) }.map_err(|error| {
                GuestMsiExecutionError::Process(format!("TerminateJobObject failed: {error}"))
            })?;
        }
        let deadline = Instant::now().checked_add(CLEANUP_TIMEOUT).ok_or_else(|| {
            GuestMsiExecutionError::Process("cleanup timeout overflowed monotonic clock".to_owned())
        })?;
        while self.active_processes()? != 0 {
            if Instant::now() >= deadline {
                return Err(GuestMsiExecutionError::Process(
                    "guest process job remained active after cleanup".to_owned(),
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

struct WindowSearch<'a> {
    process_id: u32,
    window: Option<HWND>,
    matching_windows: u32,
    already_closed: Option<&'a [HWND]>,
}

unsafe extern "system" fn find_window_for_process(window: HWND, value: LPARAM) -> BOOL {
    let context = unsafe { &mut *(value.0 as *mut WindowSearch<'_>) };
    let mut process_id = 0u32;
    unsafe { GetWindowThreadProcessId(window, Some(&mut process_id)) };
    if process_id == context.process_id {
        context.matching_windows = context.matching_windows.saturating_add(1);
    }
    if process_id == context.process_id
        && context.window.is_none()
        && unsafe { IsWindowVisible(window) }.as_bool()
        && context.already_closed.is_none_or(|windows| {
            !windows.contains(&window) && unsafe { IsWindowEnabled(window) }.as_bool()
        })
    {
        context.window = Some(window);
    }
    // Returning FALSE also makes EnumWindows return FALSE. Continue the bounded
    // enumeration so discovering the window is not misreported as API failure.
    BOOL(1)
}

struct ScintillaSearch {
    process_id: u32,
    editor: Option<HWND>,
}

unsafe extern "system" fn find_scintilla_child(window: HWND, value: LPARAM) -> BOOL {
    let context = unsafe { &mut *(value.0 as *mut ScintillaSearch) };
    if context.editor.is_some() || !unsafe { IsWindowVisible(window) }.as_bool() {
        return BOOL(1);
    }
    let mut process_id = 0u32;
    unsafe { GetWindowThreadProcessId(window, Some(&mut process_id)) };
    if process_id != context.process_id {
        return BOOL(1);
    }
    let mut class_name = [0u16; 32];
    let length = unsafe { GetClassNameW(window, &mut class_name) };
    if length > 0 && class_name[..length as usize] == *SCINTILLA_CLASS {
        context.editor = Some(window);
    }
    // Continue enumeration so the API does not report the intentional match
    // as an enumeration failure.
    BOOL(1)
}

fn raw_handle(handle: &OwnedHandle) -> HANDLE {
    use std::os::windows::io::AsRawHandle;
    HANDLE(handle.as_raw_handle() as isize as *mut core::ffi::c_void)
}

fn wide(value: &str) -> Result<Vec<u16>, GuestMsiExecutionError> {
    if value.contains('\0') {
        return Err(GuestMsiExecutionError::Process(
            "fixed process value contained NUL".to_owned(),
        ));
    }
    Ok(OsStr::new(value).encode_wide().chain(Some(0)).collect())
}

// CreateProcessWithLogonW has a smaller limit than CreateProcessW. Include the
// terminator conservatively and check before consuming credentials or granting
// desktop access. Count the actual UTF-16 buffer, not UTF-8 bytes or Rust chars.
pub(crate) const MAX_STANDARD_USER_COMMAND_LINE_UNITS: usize =
    aiw_windows_command_line::MAX_CREATE_PROCESS_WITH_LOGON_COMMAND_LINE_UNITS;

fn validate_standard_user_command_line(value: &[u16]) -> Result<(), GuestMsiExecutionError> {
    if value.len() > MAX_STANDARD_USER_COMMAND_LINE_UNITS {
        return Err(GuestMsiExecutionError::Process(format!(
            "standard-user command line exceeds the CreateProcessWithLogonW limit: {} UTF-16 units including terminator; maximum {}",
            value.len(),
            MAX_STANDARD_USER_COMMAND_LINE_UNITS
        )));
    }
    Ok(())
}

fn wide_os(value: &OsStr) -> Result<Vec<u16>, GuestMsiExecutionError> {
    let encoded: Vec<u16> = value.encode_wide().collect();
    if encoded.contains(&0) {
        return Err(GuestMsiExecutionError::Process(
            "fixed process path contained NUL".to_owned(),
        ));
    }
    Ok(encoded.into_iter().chain(Some(0)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_process_operation_preserves_unconfirmed_containment_cleanup() {
        let error = complete_process_operation::<()>(
            Err(GuestMsiExecutionError::Process(
                "control deadline exceeded".into(),
            )),
            Err(GuestMsiExecutionError::Process(
                "owned job still active".into(),
            )),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("control deadline exceeded"));
        assert!(error.contains("containment cleanup also failed"));
        assert!(error.contains("owned job still active"));
    }

    #[test]
    fn ordinary_cleanup_requires_exact_held_root_signal() {
        use std::cell::Cell;
        let probed = Cell::new(false);
        let probe_failure = || {
            probed.set(true);
            Err(GuestMsiExecutionError::Process(
                "held root not signaled".into(),
            ))
        };
        // A zero/settled job count alone is insufficient; the caller keeps
        // account teardown unsettled for a natural, forced or error exit.
        assert!(settle_owned_root_cleanup(Ok(()), true, probe_failure).is_err());
        assert!(probed.get());
        probed.set(false);
        assert!(
            settle_owned_root_cleanup(
                Err(GuestMsiExecutionError::Process(
                    "owned job not settled".into()
                )),
                true,
                probe_failure,
            )
            .is_err()
        );
        assert!(!probed.get());
        assert!(settle_owned_root_cleanup(Ok(()), false, probe_failure).is_ok());
        assert!(
            !probed.get(),
            "legacy profile must not acquire a new cleanup gate"
        );
        assert!(
            settle_owned_root_cleanup(Ok(()), true, || {
                probed.set(true);
                Ok(())
            })
            .is_ok()
        );
        assert!(probed.get());
    }

    #[test]
    fn checked_installer_refusal_stops_the_held_suspended_root() {
        let arguments = PRIMARY_CONTROL_ARGUMENTS.map(str::to_owned);
        let mut held = None;
        let result = GuestProcess::start_checked(PRIMARY_CONTROL_IMAGE, &arguments, |process| {
            assert_eq!(
                unsafe { WaitForSingleObject(raw_handle(process), 0) },
                WAIT_TIMEOUT
            );
            held = Some(process.try_clone().unwrap());
            Err(GuestMsiExecutionError::Process(
                "inert test refuses resume".into(),
            ))
        });
        let error = match result {
            Ok(child) => {
                let _ = child.cleanup();
                panic!("refused child resumed")
            }
            Err(error) => error.to_string(),
        };
        assert!(error.contains("inert test refuses resume"));
        assert!(error.contains("cleanup=Ok(())"));
        let process = held.expect("exact suspended child observed");
        assert_eq!(
            unsafe { WaitForSingleObject(raw_handle(&process), 0) },
            WAIT_OBJECT_0
        );
    }

    fn suspended_control() -> OperatorSuspendedChild {
        let application = wide(PRIMARY_CONTROL_IMAGE).unwrap();
        let mut command = wide(&aiw_windows_command_line::join_arguments(
            std::iter::once(PRIMARY_CONTROL_IMAGE).chain(["/d", "/c", "exit 0"]),
        ))
        .unwrap();
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessW(
                PCWSTR(application.as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_SUSPENDED,
                None,
                PCWSTR::null(),
                &startup,
                &mut info,
            )
        }
        .unwrap();
        OperatorSuspendedChild {
            process: unsafe { OwnedHandle::from_raw_handle(info.hProcess.0) },
            thread: unsafe { OwnedHandle::from_raw_handle(info.hThread.0) },
            pid: info.dwProcessId,
            tid: info.dwThreadId,
        }
    }

    #[test]
    fn forced_installer_timeout_cleanup_settles_exact_held_root() {
        let job = ScenarioJob::create().unwrap();
        let root = suspended_control();
        if let Err(error) =
            unsafe { AssignProcessToJobObject(job.raw(), raw_handle(&root.process)) }
        {
            terminate_unassigned_process(&root.process).unwrap();
            panic!("assign inert installer root: {error}");
        }
        let child = GuestProcess {
            job,
            process: root.process,
            process_id: root.pid,
            initial_thread_id: root.tid,
            initial_thread: root.thread,
        };
        assert!(matches!(
            child.wait_for_exit(Duration::ZERO),
            Err(GuestMsiExecutionError::ProcessTimeout { .. })
        ));
        let cleanup = child.cleanup();
        assert!(cleanup.is_ok());
        assert_eq!(child.active_processes().unwrap(), 0);
        // Termination of the exact owned root is only a cleanup observation.
        child.settle_cleanup(cleanup, true).unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(raw_handle(child.held_process()), 0) },
            WAIT_OBJECT_0
        );
    }

    #[test]
    fn installed_broker_nested_child_requires_outer_membership_and_settles_exact_root() {
        // Only the fixed inert native exit-0 control is used here. Hold both
        // roots suspended so job membership is tested independently of timing.
        let outer_job = ScenarioJob::create().unwrap();
        let outer = suspended_control();
        if let Err(error) =
            unsafe { AssignProcessToJobObject(outer_job.raw(), raw_handle(&outer.process)) }
        {
            terminate_unassigned_process(&outer.process).unwrap();
            panic!("assign inert outer root: {error}");
        }
        let broker = GuestProcess {
            job: outer_job,
            process: outer.process,
            process_id: outer.pid,
            initial_thread_id: outer.tid,
            initial_thread: outer.thread,
        };
        let outsider = suspended_control();
        let outsider_root = outsider.process.try_clone().unwrap();
        let refusal = broker.nest_operator_child(outsider);
        terminate_unassigned_process(&outsider_root).unwrap();
        assert!(refusal.is_err());
        let assign_outer = |process: &OperatorSuspendedChild| {
            if let Err(error) =
                unsafe { AssignProcessToJobObject(broker.job.raw(), raw_handle(&process.process)) }
            {
                terminate_unassigned_process(&process.process).unwrap();
                panic!("assign inert outer member: {error}");
            }
        };
        // One exact pre-resume infrastructure process makes the actual outer
        // active count non-unit after installer settlement.
        let infrastructure = suspended_control();
        assign_outer(&infrastructure);
        let child = suspended_control();
        assign_outer(&child);
        let nested = broker.nest_operator_child(child).unwrap();
        assert!(broker.owns_process(nested.held_process()).unwrap());
        assert_eq!(
            unsafe { WaitForSingleObject(raw_handle(nested.held_process()), 0) },
            WAIT_TIMEOUT
        );
        let retained = nested.held_process().try_clone().unwrap();
        let baseline = broker
            .capture_broker_members(nested.held_process())
            .unwrap();
        assert!(
            broker
                .verify_settled_installer(&nested.0, &retained, &baseline)
                .is_err()
        );
        let child = nested.resume(&broker).unwrap();
        assert_eq!(child.wait_for_exit(Duration::from_secs(10)).unwrap(), 0);
        child.verify_empty_after_success().unwrap();
        child.verify_held_root_signaled().unwrap();
        assert_eq!(broker.active_processes().unwrap(), 2);
        broker
            .verify_settled_installer(&child, &retained, &baseline)
            .unwrap();
        assert!(
            broker
                .verify_settled_installer(&child, &infrastructure.process, &baseline)
                .is_err()
        );
        // An unexpected live member after the baseline must refuse even
        // though the exact installer inner job/root already settled.
        let unexpected = suspended_control();
        assign_outer(&unexpected);
        let failure = broker
            .verify_settled_installer(&child, &retained, &baseline)
            .unwrap_err();
        assert!(
            failure
                .to_string()
                .contains("unexpected outer broker job member")
        );
        broker.cleanup().unwrap();
        broker.verify_held_root_signaled().unwrap();
        verify_suspended_process_exit(&infrastructure.process).unwrap();
        verify_suspended_process_exit(&unexpected.process).unwrap();
        assert_eq!(broker.active_processes().unwrap(), 0);
        assert!(
            broker
                .verify_settled_installer(&child, &retained, &baseline)
                .is_err()
        );
    }

    #[test]
    #[cfg(feature = "research-msix-lifecycle")]
    fn primary_control_command_exits_42_and_leaves_its_owned_job_empty() {
        let arguments = PRIMARY_CONTROL_ARGUMENTS.map(str::to_owned);
        let child = GuestProcess::start(PRIMARY_CONTROL_IMAGE, &arguments).unwrap();
        let operation = (|| {
            let exit = child.wait_for_exit(Duration::from_secs(10))?;
            child.verify_empty_after_success()?;
            Ok(exit)
        })();
        let cleanup = child.cleanup();
        assert_eq!(complete_process_operation(operation, cleanup).unwrap(), 42);
    }

    #[test]
    fn standard_user_command_line_checks_native_utf16_boundary() {
        assert!(validate_standard_user_command_line(&wide(&"a".repeat(1023)).unwrap()).is_ok());
        assert!(validate_standard_user_command_line(&wide(&"a".repeat(1024)).unwrap()).is_err());
        assert!(
            validate_standard_user_command_line(&wide(&"\u{1f600}".repeat(511)).unwrap()).is_ok()
        );
        assert!(
            validate_standard_user_command_line(&wide(&"\u{1f600}".repeat(512)).unwrap()).is_err()
        );
    }

    #[test]
    fn bounded_job_diagnostic_reads_an_empty_job() {
        let job = ScenarioJob::create().expect("create empty diagnostic job");
        assert_eq!(
            job.diagnostic_processes()
                .expect("query empty job process IDs"),
            "assigned=0, returned=0, images=[]"
        );
    }

    fn fixed_exercise() -> FixedDocumentExercise {
        FixedDocumentExercise {
            document_path: DOCUMENT_EXERCISE_PATH.to_owned(),
            initial_sha256: sha256(DOCUMENT_INITIAL_TEXT.as_bytes()),
            expected_sha256: sha256(DOCUMENT_EXPECTED_TEXT.as_bytes()),
        }
    }

    #[test]
    fn fixed_document_contract_accepts_only_the_reviewed_values() {
        let exercise = fixed_exercise();
        assert_eq!(
            validate_fixed_document_contract(&exercise, DOCUMENT_EXERCISE_PATH)
                .expect("fixed exercise must validate"),
            sha256(DOCUMENT_EXPECTED_TEXT.as_bytes())
        );

        let mut altered = exercise;
        altered.document_path = r"C:\AIW\Scenario\other.txt".to_owned();
        assert!(validate_fixed_document_contract(&altered, DOCUMENT_EXERCISE_PATH).is_err());
    }

    #[test]
    fn stage_recorder_keeps_a_passed_prefix_and_one_failed_stage() {
        let mut stages = StageRecorder::for_scenario(true);
        stages
            .run(GuestMsiStage::BeforeInstallCapture, || Ok(()))
            .expect("capture stage must pass");
        stages
            .run(GuestMsiStage::Install, || Ok(()))
            .expect("install stage must pass");
        let error = stages
            .run(GuestMsiStage::AfterInstallCapture, || {
                Err::<(), _>(GuestMsiExecutionError::Process("capture failed".to_owned()))
            })
            .expect_err("capture failure must be retained");
        assert!(matches!(error, GuestMsiExecutionError::Process(_)));
        assert_eq!(
            stages.stages,
            vec![
                (
                    GuestMsiStage::BeforeInstallCapture,
                    GuestMsiStageStatus::Passed
                ),
                (GuestMsiStage::Install, GuestMsiStageStatus::Passed),
                (
                    GuestMsiStage::AfterInstallCapture,
                    GuestMsiStageStatus::Failed
                ),
                (
                    GuestMsiStage::PrepareDocument,
                    GuestMsiStageStatus::NotReached
                ),
                (GuestMsiStage::Launch, GuestMsiStageStatus::NotReached),
                (GuestMsiStage::OpenDocument, GuestMsiStageStatus::NotReached),
                (
                    GuestMsiStage::EditSaveDocument,
                    GuestMsiStageStatus::NotReached
                ),
                (GuestMsiStage::Close, GuestMsiStageStatus::NotReached),
                (
                    GuestMsiStage::AfterExerciseCapture,
                    GuestMsiStageStatus::NotReached
                ),
            ]
        );
    }

    #[test]
    fn retained_snapshots_only_include_completed_capture_stages() {
        use aiw_provider_wsb::{
            ApplicationRegistryRoot as Root, RegistryScope, RegistryView as View,
        };
        let capture = GuestCapture {
            files: aiw_provider_wsb::ApplicationFilesystemSnapshot {
                entries: vec![],
                issues: vec![],
            },
            registry: Some(aiw_provider_wsb::ApplicationRegistrySnapshot {
                keys: vec![],
                values: vec![],
                issues: vec![],
                absent_roots: [Root::MachineApplication, Root::UserApplication]
                    .into_iter()
                    .flat_map(|root| {
                        [View::Registry64, View::Registry32]
                            .into_iter()
                            .map(move |view| RegistryScope { root, view })
                    })
                    .collect(),
            }),
        };
        let context = StandardUserRuntimeContext {
            user_sid: "S-1-5-21-1-2-3-1000".into(),
            profile_path: aiw_provider_wsb::STANDARD_USER_PROFILE_PATH.into(),
            roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
            local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
            administrators_enabled: false,
        };
        let mut stages = StageRecorder::for_scenario(true);
        stages.snapshots = Some(GuestMsiRetainedSnapshots::default());
        stages.retain_capture(
            GuestMsiStage::BeforeInstallCapture,
            Some(&capture),
            Some(&context),
        );
        assert!(stages.snapshots.as_ref().unwrap().before_install.is_none());
        stages
            .run(GuestMsiStage::BeforeInstallCapture, || Ok(()))
            .unwrap();
        stages.retain_capture(
            GuestMsiStage::BeforeInstallCapture,
            Some(&capture),
            Some(&context),
        );
        stages.run(GuestMsiStage::Install, || Ok(())).unwrap();
        assert!(
            stages
                .run(GuestMsiStage::AfterInstallCapture, || Err::<(), _>(
                    GuestMsiExecutionError::Process("capture failed".into())
                ))
                .is_err()
        );
        stages.retain_capture(GuestMsiStage::AfterInstallCapture, Some(&capture), None);
        drop(capture);
        let retained = stages.snapshots.unwrap();
        assert_eq!(retained.capture_context, Some(context));
        let phase = retained.before_install.unwrap();
        phase.files.validate().unwrap();
        phase.registry.validate().unwrap();
        assert!(retained.after_install.is_none());
        assert!(retained.after_exercise.is_none());
    }

    #[test]
    fn legacy_stage_recorder_makes_no_claims() {
        let mut stages = StageRecorder::for_scenario(false);
        stages
            .run(GuestMsiStage::Install, || Ok(()))
            .expect("legacy operation must remain usable");
        assert!(stages.stages.is_empty());
    }
}
