//! One fixed ordinary-user broker for approved installed-context tests. Both
//! reviewed children are created suspended in this same logon; only the
//! privileged parent can admit, isolate, authorize the next phase and resume.
use super::{
    Result, files, fixed_image, guard_no_impersonation, operator,
    operator_broker::{
        BrokerError, FixedBrokerResource, FixedBrokerRole, MAX_FRAME, StagedRole, SuspendedResult,
        read_json, stage_fixed_role, wait_message, write_json,
    },
};
use crate::{
    GuestMsiExecutionError, HeldApplicationFile,
    guest_msi::{
        GuestProcess, HeldBrokerMembers, NestedOperatorChild, verify_suspended_process_exit,
    },
    guest_standard_user::StandardUserSession,
    primary_interactive_user::ordinary_held_process_logon,
};
use aiw_provider_wsb::{
    ImportedMsiGuestRequest, StandardUserRuntimeContext,
    exe_install_capture::{
        EXE_INSTALL_CAPTURE_LOCAL_INSTALLER_PATH, ExeInstallCaptureGuestRequest,
        InstalledExeOperatorContract, MAX_EXE_INSTALL_CAPTURE_REQUEST_BYTES,
    },
};
use aiw_schema::ApplicationArchitecture;
use aiw_token::TokenEvidence;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{HANDLE, WAIT_OBJECT_0},
        System::Threading::{
            CREATE_SUSPENDED, CreateProcessW, GetCurrentProcess, GetCurrentProcessId,
            GetExitCodeProcess, PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess,
            WaitForSingleObject,
        },
    },
    core::{PCWSTR, PWSTR},
};

const EXE_ROLE: &str = "--installed-operator-launcher";
const MSI_ROLE: &str = "--installed-msi-operator-launcher";
const MAX_REQUEST: u64 = MAX_EXE_INSTALL_CAPTURE_REQUEST_BYTES + 4096;

/// Closed, independently validated parent-reviewed operations. The ordinary
/// broker never receives an executable, argument list or new path in GO.
#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "request",
    rename_all = "camelCase",
    deny_unknown_fields
)]
enum InstalledBrokerPlan {
    Exe(Box<ExeInstallCaptureGuestRequest>),
    Msi(Box<ImportedMsiGuestRequest>),
}

impl InstalledBrokerPlan {
    fn role(&self) -> FixedBrokerRole {
        match self {
            Self::Exe(_) => FixedBrokerRole::CurrentUserInstalled,
            Self::Msi(_) => FixedBrokerRole::CurrentUserMsiInstalled,
        }
    }
    fn agent_sha256(&self) -> &str {
        match self {
            Self::Exe(request) => &request.agent_sha256,
            Self::Msi(request) => &request.agent_sha256,
        }
    }
    fn request_sha256(&self) -> &str {
        match self {
            Self::Exe(request) => &request.request_sha256,
            Self::Msi(request) => &request.request_sha256,
        }
    }
    fn validate(&self) -> Result<()> {
        match self {
            Self::Exe(request) => {
                request.validate()?;
                if !request.capture.is_current_user_installed_operator() {
                    return Err(
                        "fixed installed EXE broker requires reviewed ordinary installed context"
                            .into(),
                    );
                }
            }
            Self::Msi(request) => {
                request.validate().map_err(|e| e.to_string())?;
                if !request.scenario.is_current_user_installed_operator() {
                    return Err(
                        "fixed installed MSI broker requires reviewed ordinary installed profile"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }
    fn operator(&self) -> Result<(&str, &InstalledExeOperatorContract)> {
        match self {
            Self::Exe(request) => Ok((
                &request.capture.root_relative_path,
                request
                    .capture
                    .operator
                    .as_ref()
                    .ok_or("installed EXE operator missing")?,
            )),
            Self::Msi(request) => {
                let contract = request
                    .scenario
                    .current_user_installed_operator
                    .as_ref()
                    .ok_or("installed MSI operator missing")?;
                Ok((&contract.root_relative_path, &contract.operator))
            }
        }
    }
    /// The validated request, not the caller or PE header, selects stage
    /// architecture. The fixed System32 MSI client is native x64 regardless
    /// of the package template or independently measured installed executable.
    /// Legacy MSI requests validate only x64 selected applications.
    fn stage_architecture(&self, stage: Stage) -> Result<ApplicationArchitecture> {
        match (self, stage) {
            (Self::Exe(request), Stage::Installer) => {
                Ok(request.capture.installer_execution_architecture())
            }
            (Self::Msi(_), Stage::Installer) => Ok(ApplicationArchitecture::X64),
            (_, Stage::Application) => Ok(self.operator()?.1.selected.architecture),
        }
    }
    fn timeout_seconds(&self) -> u64 {
        match self {
            Self::Exe(request) => request.capture.timeout_seconds.into(),
            Self::Msi(request) => request.scenario.install_timeout_seconds.into(),
        }
    }
}

fn role_argument(role: FixedBrokerRole) -> Result<&'static str> {
    match role {
        FixedBrokerRole::CurrentUserInstalled => Ok(EXE_ROLE),
        FixedBrokerRole::CurrentUserMsiInstalled => Ok(MSI_ROLE),
        FixedBrokerRole::Restricted => Err("restricted role cannot enter installed broker".into()),
    }
}

fn control_message(role: FixedBrokerRole, leaf: &str) -> PathBuf {
    Path::new(role.resource(FixedBrokerResource::Control)).join(leaf)
}

fn transfer_message(role: FixedBrokerRole, leaf: &str) -> PathBuf {
    Path::new(role.resource(FixedBrokerResource::Transfer)).join(leaf)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstalledBrokerRequest {
    request: InstalledBrokerPlan,
    context: StandardUserRuntimeContext,
    session: u32,
}
impl InstalledBrokerRequest {
    fn validate(&self) -> Result<()> {
        self.request.validate()?;
        self.context.validate()?;
        if self.session == 0 {
            return Err("fixed installed broker requires a reviewed interactive session".into());
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Stage {
    Installer,
    Application,
}
impl Stage {
    fn ready(self, role: FixedBrokerRole) -> PathBuf {
        transfer_message(
            role,
            match self {
                Self::Installer => "installer-ready.json",
                Self::Application => "application-ready.json",
            },
        )
    }
    fn ack(self, role: FixedBrokerRole) -> PathBuf {
        control_message(
            role,
            match self {
                Self::Installer => "installer-ack.json",
                Self::Application => "application-ack.json",
            },
        )
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Frame {
    request_sha256: String,
    stage: Stage,
    launcher_pid: u32,
    result: SuspendedResult,
}
impl Frame {
    fn validate(&self, request: &str, stage: Stage, launcher: u32) -> Result<()> {
        if self.request_sha256 != request
            || self.stage != stage
            || self.launcher_pid != launcher
            || launcher == 0
        {
            return Err("installed broker frame binding differs".into());
        }
        self.result.validate(launcher)
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ack {
    request_sha256: String,
    stage: Stage,
    frame_sha256: String,
    launcher_pid: u32,
    process_id: u32,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstallerRelease {
    ack: Ack,
    ack_sha256: String,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplicationAuthorization {
    release: InstallerRelease,
    release_sha256: String,
}

struct Handoff {
    ready: HeldApplicationFile,
    ack: HeldApplicationFile,
    record: Ack,
}
impl Handoff {
    fn revalidate(&self) -> Result<()> {
        self.ready.revalidate().map_err(|e| e.to_string())?;
        self.ack.revalidate().map_err(|e| e.to_string())
    }
}
struct InstallerHandoff {
    handoff: Handoff,
    release: HeldApplicationFile,
    record: InstallerRelease,
    baseline: HeldBrokerMembers,
}
impl InstallerHandoff {
    fn authorization(&self) -> ApplicationAuthorization {
        ApplicationAuthorization {
            release: self.record.clone(),
            release_sha256: self.release.observation().sha256.clone(),
        }
    }
    fn revalidate(&self) -> Result<()> {
        self.handoff.revalidate()?;
        self.release.revalidate().map_err(|e| e.to_string())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Fresh,
    InstallerAttempted,
    InstallerResumed,
    ApplicationAttempted,
    ApplicationResumed,
}
pub(crate) struct InstalledBroker {
    staged: StagedRole,
    role: FixedBrokerRole,
    broker: GuestProcess,
    request_sha256: String,
    context: StandardUserRuntimeContext,
    session: u32,
    authentication_id: String,
    phase: Phase,
    installer: Option<InstallerHandoff>,
    retained_roots: Vec<OwnedHandle>,
    unknown_child: bool,
}
impl InstalledBroker {
    pub(crate) fn establish(
        user: &StandardUserSession,
        request: &ExeInstallCaptureGuestRequest,
        session: u32,
        agent: &mut files::AgentHold,
        deadline: Instant,
    ) -> std::result::Result<Self, BrokerError> {
        Self::establish_plan(
            user,
            InstalledBrokerPlan::Exe(Box::new(request.clone())),
            session,
            agent,
            deadline,
        )
    }

    pub(crate) fn establish_msi(
        user: &StandardUserSession,
        request: &ImportedMsiGuestRequest,
        session: u32,
        agent: &mut files::AgentHold,
        deadline: Instant,
    ) -> std::result::Result<Self, BrokerError> {
        Self::establish_plan(
            user,
            InstalledBrokerPlan::Msi(Box::new(request.clone())),
            session,
            agent,
            deadline,
        )
    }

    fn establish_plan(
        user: &StandardUserSession,
        request: InstalledBrokerPlan,
        session: u32,
        agent: &mut files::AgentHold,
        deadline: Instant,
    ) -> std::result::Result<Self, BrokerError> {
        let role = request.role();
        let argument = role_argument(role).map_err(|message| BrokerError {
            message,
            cleanup_proven: true,
        })?;
        let input = InstalledBrokerRequest {
            request,
            context: user.context().clone(),
            session,
        };
        input.validate().map_err(|message| BrokerError {
            message,
            cleanup_proven: true,
        })?;
        let staged = stage_fixed_role(
            agent,
            role,
            &input.context.user_sid,
            input.request.agent_sha256(),
            &input,
            MAX_REQUEST,
        )
        .map_err(|message| BrokerError {
            message,
            cleanup_proven: true,
        })?;
        if Instant::now() >= deadline {
            return Err(BrokerError {
                message: "installed broker launch deadline elapsed".into(),
                cleanup_proven: true,
            });
        }
        let mut initial_logon = None;
        let (broker, token) = GuestProcess::start_standard_user_checked(
            role.resource(FixedBrokerResource::Launcher),
            &[argument.into()],
            user,
            |handle| {
                let measured =
                    operator::observe_held_process(handle, &staged.launcher, session, false)
                        .map_err(GuestMsiExecutionError::Process)?;
                user.context()
                    .validate_token(&measured.token)
                    .map_err(GuestMsiExecutionError::Process)?;
                initial_logon = Some(ordinary_held_process_logon(
                    handle,
                    user.context(),
                    session,
                )?);
                if Instant::now() >= deadline {
                    return Err(GuestMsiExecutionError::Process(
                        "installed broker launch deadline elapsed".into(),
                    ));
                }
                Ok(())
            },
        )
        .map_err(|error| BrokerError {
            message: error.to_string(),
            cleanup_proven: false,
        })?;
        let admitted = (|| -> Result<String> {
            let actual =
                ordinary_held_process_logon(broker.held_process(), user.context(), session)
                    .map_err(|e| e.to_string())?;
            user.context().validate_token(&token)?;
            if initial_logon.as_ref() != Some(&actual)
                || broker.collect_token().map_err(|e| e.to_string())? != token
            {
                return Err("installed broker root logon changed after admission".into());
            }
            staged.revalidate()?;
            Ok(actual)
        })();
        let authentication_id = match admitted {
            Ok(actual) => actual,
            Err(message) => {
                let cleanup = broker.cleanup();
                // A live broker may have attempted its first child already.
                // Without an admitted child fact, never claim user cleanup is safe.
                return Err(BrokerError {
                    message: format!("{message}; installed broker cleanup={cleanup:?}"),
                    cleanup_proven: false,
                });
            }
        };
        Ok(Self {
            staged,
            role,
            broker,
            request_sha256: input.request.request_sha256().to_owned(),
            context: input.context,
            session,
            authentication_id,
            phase: Phase::Fresh,
            installer: None,
            retained_roots: Vec::with_capacity(2),
            unknown_child: true,
        })
    }

    fn verify_broker(&self) -> Result<()> {
        self.staged.revalidate()?;
        let actual =
            ordinary_held_process_logon(self.broker.held_process(), &self.context, self.session)
                .map_err(|e| e.to_string())?;
        if actual != self.authentication_id {
            return Err("installed broker logon changed".into());
        }
        Ok(())
    }

    fn admit(
        &mut self,
        stage: Stage,
        deadline: Instant,
        check: impl FnOnce(&OwnedHandle, &str) -> std::result::Result<(), GuestMsiExecutionError>,
    ) -> Result<(NestedOperatorChild, TokenEvidence, String, Handoff)> {
        let ready = wait_message(&stage.ready(self.role), deadline)?;
        let frame: Frame = read_json(&ready, MAX_FRAME)?;
        frame.validate(&self.request_sha256, stage, self.broker.process_id())?;
        let (ph, th, pid, tid) = match frame.result {
            SuspendedResult::Created {
                process_handle,
                thread_handle,
                process_id,
                thread_id,
            } => (process_handle, thread_handle, process_id, thread_id),
            SuspendedResult::Failed { error } => {
                self.unknown_child = false;
                return Err(error);
            }
        };
        let child = self
            .broker
            .duplicate_operator_child(ph, th, pid, tid)
            .map_err(|e| e.to_string())?;
        self.retained_roots
            .push(child.process().try_clone().map_err(|e| e.to_string())?);
        self.unknown_child = false;
        let nested = self
            .broker
            .nest_operator_child(child)
            .map_err(|e| e.to_string())?;
        let actual =
            ordinary_held_process_logon(nested.held_process(), &self.context, self.session)
                .map_err(|e| e.to_string())?;
        if actual != self.authentication_id {
            return Err("held installed child differs from admitted broker logon".into());
        }
        let token = aiw_token::collect_process_token(nested.held_process().as_handle())
            .map_err(|e| e.to_string())?;
        self.context.validate_token(&token)?;
        if token.process_id != pid {
            return Err("held installed child token PID differs".into());
        }
        check(nested.held_process(), &actual).map_err(|e| e.to_string())?;
        self.verify_broker()?;
        ready.revalidate().map_err(|e| e.to_string())?;
        if Instant::now() >= deadline {
            return Err("installed child admission deadline elapsed".into());
        }
        let record = Ack {
            request_sha256: self.request_sha256.clone(),
            stage,
            frame_sha256: ready.observation().sha256.clone(),
            launcher_pid: self.broker.process_id(),
            process_id: pid,
        };
        let ack = write_json(&stage.ack(self.role), &record, MAX_FRAME)?;
        Ok((nested, token, actual, Handoff { ready, ack, record }))
    }

    pub(crate) fn install(
        &mut self,
        deadline: Instant,
        check: impl FnOnce(&OwnedHandle, &str) -> std::result::Result<(), GuestMsiExecutionError>,
    ) -> Result<(GuestProcess, TokenEvidence, String)> {
        if self.phase != Phase::Fresh {
            return Err("installed broker installer stage already attempted".into());
        }
        self.phase = Phase::InstallerAttempted;
        let (nested, token, actual, handoff) = self.admit(Stage::Installer, deadline, check)?;
        let release = wait_message(
            &transfer_message(self.role, "installer-released.json"),
            deadline,
        )?;
        let record: InstallerRelease = read_json(&release, MAX_FRAME)?;
        let expected = InstallerRelease {
            ack: handoff.record.clone(),
            ack_sha256: handoff.ack.observation().sha256.clone(),
        };
        if record != expected {
            return Err("installed broker release binding differs".into());
        }
        self.verify_broker()?;
        handoff.revalidate()?;
        release.revalidate().map_err(|e| e.to_string())?;
        if Instant::now() >= deadline {
            return Err("installed broker release deadline elapsed".into());
        }
        // Capture the exact live outer-job membership while the first child
        // is still suspended, before any installer-controlled execution.
        let baseline = self
            .broker
            .capture_broker_members(nested.held_process())
            .map_err(|e| e.to_string())?;
        if Instant::now() >= deadline {
            return Err("installed broker membership admission deadline elapsed".into());
        }
        let child = nested.resume(&self.broker).map_err(|e| e.to_string())?;
        self.installer = Some(InstallerHandoff {
            handoff,
            release,
            record,
            baseline,
        });
        self.phase = Phase::InstallerResumed;
        Ok((child, token, actual))
    }

    pub(crate) fn app(
        &mut self,
        installer_process: &GuestProcess,
        deadline: Instant,
        check: impl FnOnce(&OwnedHandle, &str) -> std::result::Result<(), GuestMsiExecutionError>,
    ) -> Result<(GuestProcess, TokenEvidence, String)> {
        if self.phase != Phase::InstallerResumed {
            return Err("installed broker application requires released installer stage".into());
        }
        self.phase = Phase::ApplicationAttempted;
        self.verify_broker()?;
        self.broker
            .verify_held_root_live()
            .map_err(|e| e.to_string())?;
        let installer = self.installer.as_ref().ok_or("missing installer handoff")?;
        let retained_root = self
            .retained_roots
            .first()
            .ok_or("missing retained installer root")?;
        self.broker
            .verify_settled_installer(installer_process, retained_root, &installer.baseline)
            .map_err(|e| {
                format!("application authorization requires exact settled installer: {e}")
            })?;
        installer.revalidate()?;
        if Instant::now() >= deadline {
            return Err("installed app authorization deadline elapsed".into());
        }
        let gate = installer.authorization();
        // The same ordinary account could have written a stale ready frame
        // while the installer was running. Outer membership is reconciled
        // against the held pre-resume baseline; refuse occupied stage paths.
        require_absent_message(&Stage::Application.ready(self.role))?;
        require_absent_message(&Stage::Application.ack(self.role))?;
        // A create-new parent-controlled file is the sole second-stage
        // permission; it contains no path, arguments, or new execution data.
        self.unknown_child = true;
        let gate_file = write_json(
            &control_message(self.role, "application-go.json"),
            &gate,
            MAX_FRAME,
        )?;
        let (nested, token, actual, handoff) = self.admit(Stage::Application, deadline, check)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || self
                .broker
                .wait_for_exit(remaining)
                .map_err(|e| e.to_string())?
                != 0
        {
            return Err("installed broker did not exit normally after application handoff".into());
        }
        self.staged.revalidate()?;
        self.installer
            .as_ref()
            .ok_or("missing installer handoff")?
            .revalidate()?;
        gate_file.revalidate().map_err(|e| e.to_string())?;
        handoff.revalidate()?;
        if Instant::now() >= deadline {
            return Err("installed application resume deadline elapsed".into());
        }
        let child = nested.resume(&self.broker).map_err(|e| e.to_string())?;
        self.phase = Phase::ApplicationResumed;
        Ok((child, token, actual))
    }

    pub(crate) fn settle(self, completed: bool) -> std::result::Result<(), BrokerError> {
        let normal = completed
            && self.phase == Phase::ApplicationResumed
            && root_exited_zero(self.broker.held_process())
            && self.broker.verify_empty_after_success().is_ok();
        let cleanup = if normal {
            Ok(())
        } else {
            self.broker.cleanup()
        };
        let exact_roots = self.broker.verify_held_root_signaled().is_ok()
            && self
                .retained_roots
                .iter()
                .all(|root| verify_suspended_process_exit(root).is_ok());
        let cleanup_proven = cleanup.is_ok() && exact_roots && !self.unknown_child;
        if cleanup_proven && (!completed || normal) {
            Ok(())
        } else {
            Err(BrokerError {
                message: format!(
                    "installed broker settlement: completed={completed}, normal={normal}, exactRoots={exact_roots}, unknownChild={}, outerCleanup={cleanup:?}",
                    self.unknown_child
                ),
                cleanup_proven,
            })
        }
    }
}

fn require_absent_message(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err("fixed installed application stage message already occupied".into()),
        Err(error) => Err(format!(
            "fixed installed application message absence unverified: {error}"
        )),
    }
}

fn root_exited_zero(process: &OwnedHandle) -> bool {
    let handle = HANDLE(process.as_raw_handle());
    let mut code = 1;
    unsafe {
        WaitForSingleObject(handle, 0) == WAIT_OBJECT_0
            && GetExitCodeProcess(handle, &mut code).is_ok()
            && code == 0
    }
}
fn wide(path: &OsStr) -> Vec<u16> {
    path.encode_wide().chain(Some(0)).collect()
}

struct Child {
    process: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
    tid: u32,
}
/// Return a specific no-child flag only for a native refusal with zeroed
/// output handles; ambiguous creation cannot authorize account cleanup.
fn create_suspended(dos: &str, arguments: &[String]) -> std::result::Result<Child, (String, bool)> {
    // The closed stage supplies either the exact held ordinary DOS PE or
    // fixed System32 MSI client. Never derive a command from a message.
    let path = Path::new(dos);
    let cwd = path
        .parent()
        .ok_or_else(|| ("installed executable parent absent".into(), true))?;
    let application = wide(path.as_os_str());
    let directory = wide(cwd.as_os_str());
    let mut command = wide(OsStr::new(&aiw_windows_command_line::join_arguments(
        std::iter::once(dos).chain(arguments.iter().map(String::as_str)),
    )));
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut information = PROCESS_INFORMATION::default();
    // Current ordinary broker owns the admitted logon, desktop and environment.
    // No explicit token, no new logon, no handle inheritance, and no resume.
    if let Err(error) = unsafe {
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED,
            None,
            PCWSTR(directory.as_ptr()),
            &startup,
            &mut information,
        )
    } {
        return Err((
            format!("CreateProcessW (fixed installed stage): {error}"),
            information.hProcess.is_invalid() && information.hThread.is_invalid(),
        ));
    }
    if information.hProcess.is_invalid() || information.hThread.is_invalid() {
        return Err((
            "fixed installed stage returned invalid handles".into(),
            false,
        ));
    }
    Ok(Child {
        process: unsafe { OwnedHandle::from_raw_handle(information.hProcess.0) },
        thread: unsafe { OwnedHandle::from_raw_handle(information.hThread.0) },
        pid: information.dwProcessId,
        tid: information.dwThreadId,
    })
}

struct ChildHandoff {
    process: OwnedHandle,
    handoff: Handoff,
}
fn send_no_child(input: &InstalledBrokerRequest, stage: Stage, error: &str) -> Result<()> {
    let message: String = error
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(256)
        .collect();
    let frame = Frame {
        request_sha256: input.request.request_sha256().to_owned(),
        stage,
        launcher_pid: std::process::id(),
        result: SuspendedResult::Failed {
            error: if message.trim().is_empty() {
                "installed stage refused".into()
            } else {
                message
            },
        },
    };
    let _held = write_json(&stage.ready(input.request.role()), &frame, MAX_FRAME)?;
    Ok(())
}
fn broker_handoff(
    input: &InstalledBrokerRequest,
    stage: Stage,
    path: &Path,
    arguments: &[String],
    expected_sha: &str,
    expected_size: u64,
    deadline: Instant,
) -> Result<ChildHandoff> {
    let prepared = (|| -> Result<_> {
        let parent =
            files::Directories::hold(path.parent().ok_or("installed image parent absent")?)?;
        let image =
            HeldApplicationFile::open_bounded(path, expected_size).map_err(|e| e.to_string())?;
        let canonical = &image.observation().canonical_path;
        let dos = canonical.strip_prefix(r"\\?\").unwrap_or(canonical);
        if image.observation().sha256 != expected_sha
            || image.observation().size_bytes != expected_size
        {
            return Err("fixed installed stage input differs from reviewed bytes".into());
        }
        let launch_path =
            if stage == Stage::Installer && matches!(&input.request, InstalledBrokerPlan::Msi(_)) {
                // The MSI package is held as exact reviewed data separately.
                // The only native execution image is the fixed System32 client.
                // Windows-serviced system PE hardlinks do not weaken the
                // single-link application/package custody policy.
                if path != Path::new(aiw_provider_wsb::GENERIC_MSI_LOCAL_PACKAGE)
                    || !dos.eq_ignore_ascii_case(aiw_provider_wsb::GENERIC_MSI_LOCAL_PACKAGE)
                {
                    return Err("fixed ordinary MSI package path differs".into());
                }
                aiw_provider_wsb::CURRENT_USER_MSI_CLIENT_IMAGE_PATH.to_owned()
            } else {
                if image.execution_architecture()? != input.request.stage_architecture(stage)? {
                    return Err(
                        "fixed installed stage image differs from reviewed PE architecture".into(),
                    );
                }
                dos.to_owned()
            };
        parent.revalidate()?;
        if Instant::now() >= deadline {
            return Err("fixed installed stage deadline elapsed".into());
        }
        Ok((parent, image, launch_path))
    })();
    let (parent, image, launch_path) = match prepared {
        Ok(value) => value,
        Err(error) => {
            send_no_child(input, stage, &error)?;
            return Err(error);
        }
    };
    let Child {
        process,
        thread,
        pid,
        tid,
    } = match create_suspended(&launch_path, arguments) {
        Ok(value) => value,
        Err((error, no_child)) => {
            if no_child {
                send_no_child(input, stage, &error)?;
            }
            return Err(error);
        }
    };
    let frame = Frame {
        request_sha256: input.request.request_sha256().to_owned(),
        stage,
        launcher_pid: std::process::id(),
        result: SuspendedResult::Created {
            process_handle: process.as_raw_handle() as usize as u64,
            thread_handle: thread.as_raw_handle() as usize as u64,
            process_id: pid,
            thread_id: tid,
        },
    };
    let exchanged = (|| -> Result<Handoff> {
        let ready = write_json(&stage.ready(input.request.role()), &frame, MAX_FRAME)?;
        let ack = wait_message(&stage.ack(input.request.role()), deadline)?;
        let record: Ack = read_json(&ack, MAX_FRAME)?;
        let expected = Ack {
            request_sha256: frame.request_sha256.clone(),
            stage,
            frame_sha256: ready.observation().sha256.clone(),
            launcher_pid: frame.launcher_pid,
            process_id: pid,
        };
        if record != expected {
            return Err("fixed installed broker acknowledgement binding differs".into());
        }
        ready.revalidate().map_err(|e| e.to_string())?;
        ack.revalidate().map_err(|e| e.to_string())?;
        parent.revalidate()?;
        image.revalidate().map_err(|e| e.to_string())?;
        Ok(Handoff { ready, ack, record })
    })();
    match exchanged {
        Ok(handoff) => {
            // Parent now owns the exact duplicate initial thread; broker
            // relinquishes its copy before releasing stage, and never resumes.
            drop(thread);
            Ok(ChildHandoff { process, handoff })
        }
        Err(error) => {
            let handle = HANDLE(process.as_raw_handle());
            let stopped = unsafe { TerminateProcess(handle, 1) };
            let waited = unsafe { WaitForSingleObject(handle, 2000) };
            Err(format!(
                "{error}; suspended stage cleanup={}, wait={waited:?}",
                stopped.is_ok() && waited == WAIT_OBJECT_0
            ))
        }
    }
}

/// Fixed internal role; no command line other than the exact dispatcher role.
/// The only dynamic second-stage input is a protected acknowledgement of the
/// pre-reviewed stage. Actual executable/argv are never supplied by a frame.
pub fn execute_fixed_installed_operator_launcher() -> Result<()> {
    execute_fixed_installed_launcher(FixedBrokerRole::CurrentUserInstalled)
}

pub fn execute_fixed_installed_msi_operator_launcher() -> Result<()> {
    execute_fixed_installed_launcher(FixedBrokerRole::CurrentUserMsiInstalled)
}

fn execute_fixed_installed_launcher(role: FixedBrokerRole) -> Result<()> {
    guard_no_impersonation()?;
    role_argument(role)?;
    if !fixed_image(
        &std::env::current_exe().map_err(|e| e.to_string())?,
        role.resource(FixedBrokerResource::Launcher),
    ) {
        return Err("fixed installed launcher executable path refused".into());
    }
    let root = files::Directories::hold(Path::new(role.resource(FixedBrokerResource::Control)))?;
    let transfer =
        files::Directories::hold(Path::new(role.resource(FixedBrokerResource::Transfer)))?;
    let request_file = HeldApplicationFile::open_bounded(Path::new(role.request()), MAX_REQUEST)
        .map_err(|e| e.to_string())?;
    let input: InstalledBrokerRequest = read_json(&request_file, MAX_REQUEST)?;
    input.validate()?;
    if input.request.role() != role {
        return Err("fixed installed role and request differ".into());
    }
    let current = aiw_token::collect_current_process_token().map_err(|e| e.to_string())?;
    input.context.validate_token(&current)?;
    if current.user_sid
        != crate::control_appcontainer::fixed_account_sid("AiwStandardUser")
            .map_err(|e| e.to_string())?
    {
        return Err("fixed installed broker ordinary account differs".into());
    }
    let (session, _) = operator::session_ids(unsafe { GetCurrentProcess() }, unsafe {
        GetCurrentProcessId()
    })?;
    if session != input.session {
        return Err("fixed installed broker physical session differs".into());
    }
    let self_image = HeldApplicationFile::open_bounded(
        Path::new(role.resource(FixedBrokerResource::Launcher)),
        128 * 1024 * 1024,
    )
    .map_err(|e| e.to_string())?;
    if self_image.observation().sha256 != input.request.agent_sha256() {
        return Err("fixed installed broker enrolled agent hash differs".into());
    }
    root.revalidate()?;
    transfer.revalidate()?;
    request_file.revalidate().map_err(|e| e.to_string())?;
    let (relative_root, contract) = input.request.operator()?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(input.request.timeout_seconds()))
        .ok_or("installer broker deadline overflow")?;
    let (path, arguments, sha, size) = match &input.request {
        InstalledBrokerPlan::Exe(request) => (
            EXE_INSTALL_CAPTURE_LOCAL_INSTALLER_PATH,
            &request.capture.arguments,
            &request.capture.installer_sha256,
            request.capture.installer_size_bytes,
        ),
        InstalledBrokerPlan::Msi(request) => (
            aiw_provider_wsb::GENERIC_MSI_LOCAL_PACKAGE,
            &request.scenario.install_arguments,
            &request.installer_sha256,
            request.installer_size_bytes,
        ),
    };
    let installer = broker_handoff(
        &input,
        Stage::Installer,
        Path::new(path),
        arguments,
        sha,
        size,
        deadline,
    )?;
    let record = InstallerRelease {
        ack: installer.handoff.record.clone(),
        ack_sha256: installer.handoff.ack.observation().sha256.clone(),
    };
    let release = write_json(
        &transfer_message(role, "installer-released.json"),
        &record,
        MAX_FRAME,
    )?;
    // Parent controls the reviewed installer timeout and application window
    // deadline independently. Allow its bounded payload verification between
    // phases, without granting a longer execution window to either process.
    let gate_deadline = deadline
        .checked_add(Duration::from_secs(600))
        .ok_or("installed stage authorization deadline overflow")?;
    let gate_file = wait_message(&control_message(role, "application-go.json"), gate_deadline)?;
    let received: ApplicationAuthorization = read_json(&gate_file, MAX_FRAME)?;
    let expected = ApplicationAuthorization {
        release: record,
        release_sha256: release.observation().sha256.clone(),
    };
    if received != expected || !root_exited_zero(&installer.process) {
        return Err("fixed installed app authorization or installer exit differs".into());
    }
    root.revalidate()?;
    transfer.revalidate()?;
    request_file.revalidate().map_err(|e| e.to_string())?;
    self_image.revalidate().map_err(|e| e.to_string())?;
    installer.handoff.revalidate()?;
    release.revalidate().map_err(|e| e.to_string())?;
    gate_file.revalidate().map_err(|e| e.to_string())?;
    let app_path = PathBuf::from(&input.context.local_app_data)
        .join("Programs")
        .join(relative_root)
        .join(contract.selected.relative_path.replace('/', "\\"));
    let app_deadline = Instant::now()
        .checked_add(Duration::from_secs(contract.window_wait_seconds.into()))
        .ok_or("installed app handoff deadline overflow")?;
    let app = broker_handoff(
        &input,
        Stage::Application,
        &app_path,
        &contract.arguments,
        &contract.selected.sha256,
        contract.selected.size_bytes,
        app_deadline,
    )?;
    app.handoff.revalidate()?;
    request_file.revalidate().map_err(|e| e.to_string())?;
    // Parent owns the duplicate suspended app and its nested job. No app
    // code is resumed here; the parent waits for this broker's natural exit.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installed_application_stage_refuses_occupied_message_paths() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "aiw-installed-stage-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let ready = root.join("application-ready.json");
        let ack = root.join("application-ack.json");
        assert!(require_absent_message(&ready).is_ok());
        assert!(require_absent_message(&ack).is_ok());
        std::fs::write(&ready, b"stale frame").unwrap();
        assert!(require_absent_message(&ready).is_err());
        std::fs::create_dir(&ack).unwrap();
        assert!(require_absent_message(&ack).is_err());
        std::fs::remove_dir(&ack).unwrap();
        if std::os::windows::fs::symlink_file(&ready, &ack).is_ok() {
            assert!(require_absent_message(&ack).is_err());
            std::fs::remove_file(&ack).unwrap();
        }
        std::fs::remove_file(&ready).unwrap();
        std::fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn installed_broker_roles_have_disjoint_fixed_stage_paths() {
        let exe = FixedBrokerRole::CurrentUserInstalled;
        let msi = FixedBrokerRole::CurrentUserMsiInstalled;
        assert_eq!(role_argument(exe).unwrap(), "--installed-operator-launcher");
        assert_eq!(
            role_argument(msi).unwrap(),
            "--installed-msi-operator-launcher"
        );
        assert!(role_argument(FixedBrokerRole::Restricted).is_err());
        assert_eq!(
            Stage::Installer.ready(exe),
            Path::new(r"C:\AIW\ExeInstallCapture\OperatorLauncher\Transfer\installer-ready.json")
        );
        assert_eq!(
            Stage::Installer.ready(msi),
            Path::new(r"C:\AIW\InstallerStage\OperatorLauncher\Transfer\installer-ready.json")
        );
        assert_eq!(
            Stage::Application.ack(msi),
            Path::new(r"C:\AIW\InstallerStage\OperatorLauncher\application-ack.json")
        );
        assert_eq!(
            control_message(msi, "application-go.json"),
            Path::new(r"C:\AIW\InstallerStage\OperatorLauncher\application-go.json")
        );
        assert_ne!(Stage::Application.ready(exe), Stage::Application.ready(msi));
    }
    #[test]
    fn installed_msi_stage_architecture_tracks_selected_application_not_package() {
        use ApplicationArchitecture::{X64, X86};
        use aiw_provider_wsb::{
            CurrentUserMsiInstalledOperatorContract, InstalledExeCandidate,
            IntelMsiCaptureContract, compile_current_user_msi_installed_operator,
        };
        let task = "Use and close normally";
        let root = "Vendor";
        for (package, selected, intel) in [(X64, X64, false), (X86, X86, true), (X86, X64, true)] {
            let project: aiw_schema::Project = serde_json::from_value(serde_json::json!({
                "schemaVersion":"aiw.dev/v0alpha2","kind":"AppIsolationProject",
                "metadata":{"name":"aiw-msi-stage-control","displayName":"MSI stage control","owner":"test"},
                "application":{"type":"msi","path":"inputs/control.msi","sha256":"a".repeat(64),"silentArguments":[],"entryPoints":[],"architecture":package,"mayReboot":false},
                "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","allowClipboard":false,"allowHostFileAccess":false,"allowHostRegistryAccess":false,"requireDescendantCoverage":false},
                "candidates":[{"id":"baseline","type":"unpackagedBaseline","config":{"type":"baseline"}}],
                "scenarios":[{"id":"first-run","description":"Install then use the ordinary application.","required":true,"steps":[{"type":"installMsiForCurrentUser","timeoutSeconds":300},{"type":"operatorCheckpoint","prompt":task}]}],
                "assertions":{"requireEffectiveBackendMatch":false,"requireTargetTokenEvidence":false,"requireExpectedChildCoverage":false,"requireOfflineCanaryDenied":false,"failOnEvidenceTruncation":false}
            })).unwrap();
            let contract = CurrentUserMsiInstalledOperatorContract {
                root_relative_path: root.into(),
                source_product_code: "{12345678-1234-1234-1234-123456789ABC}".into(),
                source_project_revision_sha256: "1".repeat(64),
                source_installer_sha256: "a".repeat(64),
                intel_capture: intel.then(|| IntelMsiCaptureContract {
                    root_relative_path: root.into(),
                    installer_architecture: X86,
                    package_template: "Intel;1033".into(),
                }),
                operator: InstalledExeOperatorContract {
                    source_run_id: "prior".into(),
                    source_receipt_sha256: "2".repeat(64),
                    source_evidence_root_hash: "3".repeat(64),
                    source_guest_agent_sha256: "4".repeat(64),
                    selected: InstalledExeCandidate {
                        relative_path: "control.exe".into(),
                        sha256: "5".repeat(64),
                        size_bytes: 512,
                        architecture: selected,
                    },
                    task: task.into(),
                    arguments: vec![],
                    window_wait_seconds: 60,
                    operator_session_seconds: 120,
                },
            };
            let scenario = compile_current_user_msi_installed_operator(
                &project,
                "first-run",
                "fresh",
                &contract,
            )
            .unwrap();
            let request = ImportedMsiGuestRequest::new(
                "fresh",
                "11111111-1111-1111-1111-111111111111",
                "b".repeat(64),
                "c".repeat(64),
                scenario,
                "a".repeat(64),
                1024,
                "d".repeat(64),
            )
            .unwrap();
            let plan = InstalledBrokerPlan::Msi(Box::new(request));
            assert!(plan.validate().is_ok());
            assert_eq!(plan.stage_architecture(Stage::Installer).unwrap(), X64);
            assert_eq!(
                plan.stage_architecture(Stage::Application).unwrap(),
                selected
            );
            if !intel {
                let mut contradictory = contract;
                contradictory.operator.selected.architecture = X86;
                assert!(
                    compile_current_user_msi_installed_operator(
                        &project,
                        "first-run",
                        "fresh",
                        &contradictory
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn installed_frames_and_gate_are_stage_and_receipt_bound() {
        let request = "a".repeat(64);
        let mut frame = Frame {
            request_sha256: request.clone(),
            stage: Stage::Installer,
            launcher_pid: 41,
            result: SuspendedResult::Created {
                process_handle: 16,
                thread_handle: 20,
                process_id: 42,
                thread_id: 43,
            },
        };
        assert!(frame.validate(&request, Stage::Installer, 41).is_ok());
        assert!(frame.validate(&request, Stage::Application, 41).is_err());
        assert!(frame.validate(&request, Stage::Installer, 42).is_err());
        frame.result = SuspendedResult::Created {
            process_handle: 16,
            thread_handle: 16,
            process_id: 42,
            thread_id: 43,
        };
        assert!(frame.validate(&request, Stage::Installer, 41).is_err());
        let gate = ApplicationAuthorization {
            release: InstallerRelease {
                ack: Ack {
                    request_sha256: request,
                    stage: Stage::Installer,
                    frame_sha256: "b".repeat(64),
                    launcher_pid: 41,
                    process_id: 42,
                },
                ack_sha256: "c".repeat(64),
            },
            release_sha256: "d".repeat(64),
        };
        let mut altered: ApplicationAuthorization =
            serde_json::from_slice(&serde_json::to_vec(&gate).unwrap()).unwrap();
        assert!(altered == gate);
        altered.release.ack.stage = Stage::Application;
        assert!(altered != gate);
        let mut altered: ApplicationAuthorization =
            serde_json::from_slice(&serde_json::to_vec(&gate).unwrap()).unwrap();
        altered.release.ack.frame_sha256 = "e".repeat(64);
        assert!(altered != gate);
        let mut altered: ApplicationAuthorization =
            serde_json::from_slice(&serde_json::to_vec(&gate).unwrap()).unwrap();
        altered.release_sha256 = "f".repeat(64);
        assert!(altered != gate);
        let mut arbitrary = serde_json::to_value(gate).unwrap();
        arbitrary["executable"] = serde_json::json!(r"C:\arbitrary.exe");
        assert!(serde_json::from_value::<ApplicationAuthorization>(arbitrary).is_err());
    }
}
