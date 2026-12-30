//! Fixed internal same-account AppContainer launch. The measured ordinary-user
//! launcher creates only the approved suspended target via CreateProcessW.
//! Its original privileged parent retains the launcher/job, duplicates the
//! exact child process/thread handles, independently admits the actual root,
//! and alone resumes it. No cross-user CreateProcessAsUser or desktop ACL grant.
use super::{
    APP, Profile, ProfileSid, Result, files, fixed_image, guard_no_impersonation, operator,
};
use crate::{
    GuestMsiExecutionError, HeldApplicationFile, guest_msi::GuestProcess,
    guest_standard_user::StandardUserSession,
};
use aiw_provider_wsb::{
    StandardUserRuntimeContext, operator_execution::OperatorSessionGuestRequest,
};
use aiw_token::TokenEvidence;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{HANDLE, WAIT_OBJECT_0},
        Security::SECURITY_CAPABILITIES,
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        },
        System::Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetCurrentProcessId,
            PROCESS_INFORMATION, STARTUPINFOEXW, TerminateProcess, WaitForSingleObject,
        },
    },
    core::{PCWSTR, PWSTR},
};

const CONTROL: &str = r"C:\AIW\Assessment\OperatorLauncher";
const LAUNCHER: &str = r"C:\AIW\Assessment\OperatorLauncher\launcher.exe";
const REQUEST: &str = r"C:\AIW\Assessment\OperatorLauncher\request.json";
const TRANSFER: &str = r"C:\AIW\Assessment\OperatorLauncher\Transfer";
const READY: &str = r"C:\AIW\Assessment\OperatorLauncher\Transfer\ready.json";
const ACK: &str = r"C:\AIW\Assessment\OperatorLauncher\ack.json";
const ROLE: &str = "--restricted-operator-launcher";
const MAX_REQUEST: u64 = 2 * 1024 * 1024 + 4096;
pub(super) const MAX_FRAME: u64 = 4096;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LaunchRequest {
    request: OperatorSessionGuestRequest,
    context: StandardUserRuntimeContext,
    profile_sid: String,
    session: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LaunchFrame {
    request_sha256: String,
    profile_sid: String,
    launcher_pid: u32,
    result: SuspendedResult,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum SuspendedResult {
    Created {
        process_handle: u64,
        thread_handle: u64,
        process_id: u32,
        thread_id: u32,
    },
    Failed {
        error: String,
    },
}

impl LaunchFrame {
    fn validate(&self, request_sha: &str, profile: &str, launcher_pid: u32) -> Result<()> {
        if self.request_sha256 != request_sha
            || self.profile_sid != profile
            || launcher_pid == 0
            || self.launcher_pid != launcher_pid
        {
            return Err("fixed restricted launcher frame binding differs".into());
        }
        self.result.validate(launcher_pid)
    }
}
impl SuspendedResult {
    pub(super) fn validate(&self, launcher_pid: u32) -> Result<()> {
        match self {
            SuspendedResult::Created {
                process_handle,
                thread_handle,
                process_id,
                thread_id,
            } if *process_handle != 0
                && *thread_handle != 0
                && process_handle != thread_handle
                && *process_handle <= isize::MAX as u64
                && *thread_handle <= isize::MAX as u64
                && *process_id != 0
                && *process_id != launcher_pid
                && *thread_id != 0 =>
            {
                Ok(())
            }
            SuspendedResult::Failed { error } if !error.is_empty() && error.len() <= 1024 => Ok(()),
            _ => Err("fixed restricted launcher frame has invalid handle or error fields".into()),
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LaunchAck {
    request_sha256: String,
    frame_sha256: String,
    launcher_pid: u32,
    process_id: u32,
}

pub(super) fn new_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(|e| format!("create fixed launcher file: {e}"))
}

pub(super) fn write_json<T: Serialize>(
    path: &Path,
    value: &T,
    max: u64,
) -> Result<HeldApplicationFile> {
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() as u64 > max {
        return Err("launcher message bound refused".into());
    }
    let mut file = new_file(path)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| e.to_string())?;
    drop(file);
    let held = HeldApplicationFile::open_bounded(path, max).map_err(|e| e.to_string())?;
    if held.read_bounded(max).map_err(|e| e.to_string())? != bytes {
        return Err("launcher message readback differs".into());
    }
    Ok(held)
}

pub(super) fn read_json<T: DeserializeOwned>(held: &HeldApplicationFile, max: u64) -> Result<T> {
    serde_json::from_slice(&held.read_bounded(max).map_err(|e| e.to_string())?)
        .map_err(|e| format!("fixed launcher JSON: {e}"))
}

// A writer uses create-new with read-only sharing. Reopening for a strict
// held read refuses an in-flight writer. Parse only the complete held bytes.
pub(super) fn wait_message(path: &Path, deadline: Instant) -> Result<HeldApplicationFile> {
    let mut last = "message absent".to_owned();
    while Instant::now() < deadline {
        match fs::symlink_metadata(path) {
            Ok(meta)
                if !meta.is_file()
                    || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 =>
            {
                return Err("launcher message is not an ordinary file".into());
            }
            Ok(_) => match HeldApplicationFile::open_bounded(path, MAX_FRAME) {
                Ok(held) => return Ok(held),
                Err(error) => last = error.to_string(),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("fixed launcher message deadline elapsed: {last}"))
}

pub(super) struct StagedRole {
    _root: files::Directories,
    _transfer: files::Directories,
    pub(super) launcher: HeldApplicationFile,
    pub(super) request_file: HeldApplicationFile,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FixedBrokerRole {
    Restricted,
    CurrentUserInstalled,
    CurrentUserMsiInstalled,
}
#[derive(Clone, Copy)]
pub(super) enum FixedBrokerResource {
    Control,
    Transfer,
    Launcher,
}
impl FixedBrokerRole {
    pub(super) fn resource(self, resource: FixedBrokerResource) -> &'static str {
        match (self, resource) {
            (Self::Restricted, FixedBrokerResource::Control) => CONTROL,
            (Self::Restricted, FixedBrokerResource::Transfer) => TRANSFER,
            (Self::Restricted, FixedBrokerResource::Launcher) => LAUNCHER,
            (Self::CurrentUserInstalled, FixedBrokerResource::Control) => {
                r"C:\AIW\ExeInstallCapture\OperatorLauncher"
            }
            (Self::CurrentUserInstalled, FixedBrokerResource::Transfer) => {
                r"C:\AIW\ExeInstallCapture\OperatorLauncher\Transfer"
            }
            (Self::CurrentUserInstalled, FixedBrokerResource::Launcher) => {
                r"C:\AIW\ExeInstallCapture\OperatorLauncher\launcher.exe"
            }
            (Self::CurrentUserMsiInstalled, FixedBrokerResource::Control) => {
                r"C:\AIW\InstallerStage\OperatorLauncher"
            }
            (Self::CurrentUserMsiInstalled, FixedBrokerResource::Transfer) => {
                r"C:\AIW\InstallerStage\OperatorLauncher\Transfer"
            }
            (Self::CurrentUserMsiInstalled, FixedBrokerResource::Launcher) => {
                r"C:\AIW\InstallerStage\OperatorLauncher\launcher.exe"
            }
        }
    }
    pub(super) fn request(self) -> &'static str {
        match self {
            Self::Restricted => REQUEST,
            Self::CurrentUserInstalled => r"C:\AIW\ExeInstallCapture\OperatorLauncher\request.json",
            Self::CurrentUserMsiInstalled => r"C:\AIW\InstallerStage\OperatorLauncher\request.json",
        }
    }
}
impl StagedRole {
    pub(super) fn revalidate(&self) -> Result<()> {
        self._root.revalidate()?;
        self._transfer.revalidate()?;
        self.launcher.revalidate().map_err(|e| e.to_string())?;
        self.request_file.revalidate().map_err(|e| e.to_string())
    }
}
fn stage_role(agent: &mut files::AgentHold, request: &LaunchRequest) -> Result<StagedRole> {
    stage_fixed_role(
        agent,
        FixedBrokerRole::Restricted,
        &request.context.user_sid,
        &request.request.agent_sha256,
        request,
        MAX_REQUEST,
    )
}
pub(super) fn stage_fixed_role<T: Serialize>(
    agent: &mut files::AgentHold,
    role: FixedBrokerRole,
    sid: &str,
    agent_sha256: &str,
    request: &T,
    max_request: u64,
) -> Result<StagedRole> {
    let control = role.resource(FixedBrokerResource::Control);
    let transfer_path = role.resource(FixedBrokerResource::Transfer);
    let launcher_path = role.resource(FixedBrokerResource::Launcher);
    fs::create_dir(control).map_err(|e| format!("new fixed launcher directory: {e}"))?;
    let protected = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;{sid})");
    files::set_fixed_broker_acl(role, FixedBrokerResource::Control, &protected, false)?;
    files::set_fixed_broker_acl(
        role,
        FixedBrokerResource::Control,
        "S:(ML;OICI;NW;;;ME)",
        true,
    )?;
    let root = files::Directories::hold(Path::new(control))?;
    fs::create_dir(transfer_path)
        .map_err(|e| format!("new fixed launcher transfer directory: {e}"))?;
    // The ordinary account SID may write bounded transport frames; this is not a
    // process-specific ACL. The restricted profile receives no ACE and cannot
    // write up to Medium IL.
    files::set_fixed_broker_acl(
        role,
        FixedBrokerResource::Transfer,
        &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"),
        false,
    )?;
    files::set_fixed_broker_acl(
        role,
        FixedBrokerResource::Transfer,
        "S:(ML;OICI;NW;;;ME)",
        true,
    )?;
    let transfer = files::Directories::hold(Path::new(transfer_path))?;
    let mut copy = new_file(Path::new(launcher_path))?;
    agent.copy_to(&mut copy)?;
    drop(copy);
    files::set_fixed_broker_acl(
        role,
        FixedBrokerResource::Launcher,
        &format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;{sid})"),
        false,
    )?;
    let launcher = HeldApplicationFile::open_bounded(Path::new(launcher_path), 128 * 1024 * 1024)
        .map_err(|e| e.to_string())?;
    if launcher.observation().sha256 != agent_sha256 {
        return Err("fixed launcher copy differs from enrolled agent".into());
    }
    let request_file = write_json(Path::new(role.request()), request, max_request)?;
    root.revalidate()?;
    transfer.revalidate()?;
    Ok(StagedRole {
        _root: root,
        _transfer: transfer,
        launcher,
        request_file,
    })
}

pub(crate) struct BrokerError {
    pub message: String,
    pub cleanup_proven: bool,
}

pub(super) fn launch(
    user: &StandardUserSession,
    request: &OperatorSessionGuestRequest,
    profile: &Profile,
    session: u32,
    agent: &mut files::AgentHold,
    deadline: Instant,
    check: impl FnOnce(&OwnedHandle) -> std::result::Result<(), GuestMsiExecutionError>,
) -> std::result::Result<(GuestProcess, TokenEvidence), BrokerError> {
    let input = LaunchRequest {
        request: request.clone(),
        context: user.context().clone(),
        profile_sid: profile.text.clone(),
        session,
    };
    let staged = stage_role(agent, &input).map_err(|message| BrokerError {
        message,
        cleanup_proven: true,
    })?;
    let (mut launcher, _) =
        GuestProcess::start_standard_user_checked(LAUNCHER, &[ROLE.into()], user, |handle| {
            let observed = operator::observe_held_process(handle, &staged.launcher, session, false)
                .map_err(GuestMsiExecutionError::Process)?;
            user.context()
                .validate_token(&observed.token)
                .map_err(GuestMsiExecutionError::Process)?;
            Ok(())
        })
        .map_err(|e| BrokerError {
            message: e.to_string(),
            cleanup_proven: false,
        })?;
    let admitted = (|| -> Result<TokenEvidence> {
        let ready = wait_message(Path::new(READY), deadline)?;
        let frame: LaunchFrame = read_json(&ready, MAX_FRAME)?;
        frame.validate(
            &request.request_sha256,
            &profile.text,
            launcher.process_id(),
        )?;
        let (process_handle, thread_handle, pid, tid) = match frame.result {
            SuspendedResult::Created {
                process_handle,
                thread_handle,
                process_id,
                thread_id,
            } => (process_handle, thread_handle, process_id, thread_id),
            SuspendedResult::Failed { error } => return Err(error),
        };
        let child = launcher
            .duplicate_operator_child(process_handle, thread_handle, pid, tid)
            .map_err(|e| e.to_string())?;
        let token = aiw_token::collect_process_token(child.process().as_handle())
            .map_err(|e| e.to_string())?;
        // Independent parent admission of actual root image, current physical/
        // token session, Low exact profile, no capabilities/admin group, before resume.
        check(child.process()).map_err(|e| e.to_string())?;
        let ack = LaunchAck {
            request_sha256: request.request_sha256.clone(),
            frame_sha256: ready.observation().sha256.clone(),
            launcher_pid: launcher.process_id(),
            process_id: pid,
        };
        let ack_file = write_json(Path::new(ACK), &ack, MAX_FRAME)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || launcher
                .wait_for_exit(remaining)
                .map_err(|e| e.to_string())?
                != 0
        {
            return Err("fixed ordinary launcher did not exit normally after handoff".into());
        }
        staged.launcher.revalidate().map_err(|e| e.to_string())?;
        staged
            .request_file
            .revalidate()
            .map_err(|e| e.to_string())?;
        ready.revalidate().map_err(|e| e.to_string())?;
        ack_file.revalidate().map_err(|e| e.to_string())?;
        if Instant::now() >= deadline {
            return Err("restricted target admission deadline elapsed".into());
        }
        launcher
            .resume_operator_child(child)
            .map_err(|e| e.to_string())?;
        Ok(token)
    })();
    match admitted {
        Ok(token) => Ok((launcher, token)),
        Err(message) => {
            let cleanup = launcher.cleanup();
            Err(BrokerError {
                message: format!("{message}; owned launcher/app job cleanup={cleanup:?}"),
                cleanup_proven: cleanup.is_ok(),
            })
        }
    }
}

fn wide(path: &std::ffi::OsStr) -> Vec<u16> {
    path.encode_wide().chain(Some(0)).collect()
}

fn create_suspended(
    request: &LaunchRequest,
    sid: &ProfileSid,
    image: &HeldApplicationFile,
) -> Result<(OwnedHandle, OwnedHandle, u32, u32)> {
    let path = Path::new(&image.observation().canonical_path);
    let cwd = path.parent().ok_or("reviewed executable parent absent")?;
    let application = wide(path.as_os_str());
    let directory = wide(cwd.as_os_str());
    let mut command = wide(std::ffi::OsStr::new(
        &aiw_windows_command_line::join_arguments(
            std::iter::once(image.observation().canonical_path.as_str())
                .chain(request.request.session.arguments.iter().map(String::as_str)),
        ),
    ));
    let mut capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        ..Default::default()
    };
    let mut attributes =
        crate::control_appcontainer::Attributes::new(1).map_err(|e| e.to_string())?;
    attributes
        .security_capabilities(&mut capabilities)
        .map_err(|e| e.to_string())?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.list;
    let mut information = PROCESS_INFORMATION::default();
    // The measured launcher already runs as the exact ordinary user in the
    // approved physical session/desktop. Use the documented AppContainer
    // CreateProcessW path, inheriting this desktop and user environment.
    unsafe {
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            None,
            PCWSTR(directory.as_ptr()),
            &startup.StartupInfo,
            &mut information,
        )
    }
    .map_err(|e| format!("CreateProcessW (same-account visible Classic AppContainer): {e}"))?;
    let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess.0) };
    let thread = unsafe { OwnedHandle::from_raw_handle(information.hThread.0) };
    Ok((
        process,
        thread,
        information.dwProcessId,
        information.dwThreadId,
    ))
}

/// Exact internal role selected only by the measured guest-agent executable
/// under the fixed launcher path and ordinary account. It never resumes a
/// target, publishes the provider receipt, or accepts another command.
pub fn execute_fixed_restricted_operator_launcher() -> Result<()> {
    guard_no_impersonation()?;
    if !fixed_image(
        &std::env::current_exe().map_err(|e| e.to_string())?,
        LAUNCHER,
    ) {
        return Err("fixed restricted launcher executable path refused".into());
    }
    let root = files::Directories::hold(Path::new(CONTROL))?;
    let transfer = files::Directories::hold(Path::new(TRANSFER))?;
    let request_file = HeldApplicationFile::open_bounded(Path::new(REQUEST), MAX_REQUEST)
        .map_err(|e| e.to_string())?;
    let request: LaunchRequest = read_json(&request_file, MAX_REQUEST)?;
    request.request.validate()?;
    if !request.request.session.is_restricted() || request.session == 0 {
        return Err("fixed restricted launcher request mode/session refused".into());
    }
    let current = aiw_token::collect_current_process_token().map_err(|e| e.to_string())?;
    request.context.validate_token(&current)?;
    if current.user_sid
        != crate::control_appcontainer::fixed_account_sid("AiwStandardUser")
            .map_err(|e| e.to_string())?
    {
        return Err("fixed restricted launcher ordinary account differs".into());
    }
    let (session, _) = operator::session_ids(unsafe { GetCurrentProcess() }, unsafe {
        GetCurrentProcessId()
    })?;
    if session != request.session {
        return Err("fixed restricted launcher physical session differs".into());
    }
    let self_image = HeldApplicationFile::open_bounded(Path::new(LAUNCHER), 128 * 1024 * 1024)
        .map_err(|e| e.to_string())?;
    if self_image.observation().sha256 != request.request.agent_sha256 {
        return Err("fixed launcher agent hash differs".into());
    }
    let sid = ProfileSid::derive()?;
    if sid.text()? != request.profile_sid {
        return Err("fixed restricted launcher derived profile SID differs".into());
    }
    let path = files::at(APP, &request.request.session.path)?;
    let image = HeldApplicationFile::open_bounded(&path, request.request.session.size_bytes)
        .map_err(|e| e.to_string())?;
    if image.observation().sha256 != request.request.session.sha256
        || image.observation().size_bytes != request.request.session.size_bytes
        || image.execution_architecture()? != request.request.session.architecture
    {
        return Err("fixed restricted launcher reviewed image differs".into());
    }
    root.revalidate()?;
    transfer.revalidate()?;
    request_file.revalidate().map_err(|e| e.to_string())?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(
            request.request.session.window_wait_seconds.into(),
        ))
        .ok_or("launcher deadline overflow")?;
    let mut frame = LaunchFrame {
        request_sha256: request.request.request_sha256.clone(),
        profile_sid: request.profile_sid.clone(),
        launcher_pid: std::process::id(),
        result: SuspendedResult::Failed {
            error: "target not created".into(),
        },
    };
    let (child, thread, pid, tid) = match create_suspended(&request, &sid, &image) {
        Ok(value) => value,
        Err(error) => {
            frame.result = SuspendedResult::Failed {
                error: super::bound_error(&error),
            };
            let _held = write_json(Path::new(READY), &frame, MAX_FRAME)?;
            return Err(error);
        }
    };
    frame.result = SuspendedResult::Created {
        process_handle: child.as_raw_handle() as usize as u64,
        thread_handle: thread.as_raw_handle() as usize as u64,
        process_id: pid,
        thread_id: tid,
    };
    let handoff = (|| -> Result<()> {
        let ready = write_json(Path::new(READY), &frame, MAX_FRAME)?;
        let ack = wait_message(Path::new(ACK), deadline)?;
        let received: LaunchAck = read_json(&ack, MAX_FRAME)?;
        let expected = LaunchAck {
            request_sha256: frame.request_sha256.clone(),
            frame_sha256: ready.observation().sha256.clone(),
            launcher_pid: frame.launcher_pid,
            process_id: pid,
        };
        if received != expected {
            return Err("fixed restricted launcher acknowledgement binding differs".into());
        }
        ready.revalidate().map_err(|e| e.to_string())?;
        request_file.revalidate().map_err(|e| e.to_string())?;
        image.revalidate().map_err(|e| e.to_string())?;
        Ok(())
    })();
    if let Err(error) = handoff {
        // No target code was resumed by the launcher. On uncertain handoff,
        // stop only the exact suspended child; outer job also owns it.
        let stopped = unsafe { TerminateProcess(HANDLE(child.as_raw_handle()), 1) };
        let waited = unsafe { WaitForSingleObject(HANDLE(child.as_raw_handle()), 2000) };
        return Err(format!(
            "{error}; suspended child cleanup={}, wait={waited:?}",
            stopped.is_ok() && waited == WAIT_OBJECT_0
        ));
    }
    // Parent has duplicated both live handles and owns the inherited job. The
    // launcher exits normally without ever resuming the application itself.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restricted_handoff_requires_exact_bound_frame_and_valid_distinct_handles() {
        let request = "a".repeat(64);
        let mut frame = LaunchFrame {
            request_sha256: request.clone(),
            profile_sid: "S-1-15-2-1-2-3-4-5-6-7".into(),
            launcher_pid: 41,
            result: SuspendedResult::Created {
                process_handle: 16,
                thread_handle: 20,
                process_id: 42,
                thread_id: 43,
            },
        };
        assert!(frame.validate(&request, &frame.profile_sid, 41).is_ok());
        assert!(
            frame
                .validate(&"b".repeat(64), &frame.profile_sid, 41)
                .is_err()
        );
        assert!(frame.validate(&request, &frame.profile_sid, 40).is_err());
        assert!(
            frame
                .validate(&request, "S-1-15-2-7-6-5-4-3-2-1", 41)
                .is_err()
        );
        frame.result = SuspendedResult::Created {
            process_handle: 16,
            thread_handle: 16,
            process_id: 42,
            thread_id: 43,
        };
        assert!(frame.validate(&request, &frame.profile_sid, 41).is_err());
        frame.result = SuspendedResult::Created {
            process_handle: 16,
            thread_handle: 20,
            process_id: 41,
            thread_id: 43,
        };
        assert!(frame.validate(&request, &frame.profile_sid, 41).is_err());
        frame.result = SuspendedResult::Failed {
            error: "actual creation denied".into(),
        };
        assert!(frame.validate(&request, &frame.profile_sid, 41).is_ok());
    }
}
