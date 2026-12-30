//! Source-neutral visible operator session in the existing disposable Windows
//! Sandbox. The interactive logon path is deliberate; the SYSTEM0 CLI
//! collector is not a fallback and is never asked to switch sessions.
use super::{APP, Result, files, fixed_image, guard_no_impersonation, process};
use crate::{
    GuestMsiExecutionError, HeldApplicationFile,
    guest_msi::{GuestProcess, require_visible_process_window},
    guest_standard_user::StandardUserSession,
};
use aiw_provider_wsb::operator_execution::{
    OperatorProcessObservation, OperatorSessionGuestRequest, OperatorSessionObservation,
};
use aiw_token::{IntegrityLevel, TokenType};
use std::{
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{FILETIME, HANDLE},
        Security::{GetTokenInformation, TOKEN_QUERY, TokenSessionId},
        System::{
            RemoteDesktop::ProcessIdToSessionId,
            Threading::{
                GetCurrentProcess, GetCurrentProcessId, GetProcessId, GetProcessTimes,
                OpenProcessToken, PROCESS_NAME_WIN32, QueryFullProcessImageNameW,
            },
        },
    },
    core::PWSTR,
};

fn session_ids(handle: HANDLE, pid: u32) -> Result<(u32, u32)> {
    let mut process_session = 0;
    if pid == 0 {
        return Err("operator process identity absent".into());
    }
    unsafe { ProcessIdToSessionId(pid, &mut process_session) }.map_err(|e| e.to_string())?;
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token) }.map_err(|e| e.to_string())?;
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut token_session: u32 = 0;
    let mut returned = 0;
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenSessionId,
            Some((&mut token_session as *mut u32).cast()),
            std::mem::size_of::<u32>() as u32,
            &mut returned,
        )
    }
    .map_err(|e| e.to_string())?;
    if returned != std::mem::size_of::<u32>() as u32
        || process_session == 0
        || process_session != token_session
    {
        return Err("operator requires an actual nonzero matching process/token session".into());
    }
    Ok((process_session, token_session))
}
fn observe_suspended(
    handle: &OwnedHandle,
    image: &HeldApplicationFile,
    agent_session: u32,
) -> Result<OperatorProcessObservation> {
    let raw = HANDLE(handle.as_raw_handle());
    let pid = unsafe { GetProcessId(raw) };
    let (process_session_id, token_session_id) = session_ids(raw, pid)?;
    if process_session_id != agent_session {
        return Err("target is not in the operator's guest session".into());
    }
    let mut path = [0u16; 32768];
    let mut length = path.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            raw,
            PROCESS_NAME_WIN32,
            PWSTR(path.as_mut_ptr()),
            &mut length,
        )
    }
    .map_err(|e| e.to_string())?;
    let name = String::from_utf16(&path[..length as usize]).map_err(|e| e.to_string())?;
    let observed = image.observation();
    if !fixed_image(Path::new(&name), &observed.canonical_path) {
        return Err("suspended target path differs from the reviewed executable".into());
    }
    image.revalidate().map_err(|e| e.to_string())?;
    let (mut birth, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    unsafe { GetProcessTimes(raw, &mut birth, &mut exit, &mut kernel, &mut user) }
        .map_err(|e| e.to_string())?;
    let birth = (u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime);
    if birth == 0 {
        return Err("target process lifetime unavailable".into());
    }
    let token = aiw_token::collect_process_token(handle.as_handle()).map_err(|e| e.to_string())?;
    Ok(OperatorProcessObservation {
        process_id: pid,
        creation_time_100ns: birth.to_string(),
        process_session_id,
        token_session_id,
        image_sha256: observed.sha256.clone(),
        image_size_bytes: observed.size_bytes,
        token,
    })
}
fn note(report: &mut OperatorSessionObservation, error: impl std::fmt::Display) {
    let text = error
        .to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(400)
        .collect::<String>();
    report.error = Some(match report.error.take() {
        Some(prior) => format!("{prior}; {text}").chars().take(500).collect(),
        None => text,
    });
}

/// Never accepts an arbitrary path, elevated target or caller-selected session.
/// Returns the measured prefix on failure; only a visible owned window, its
/// natural exit and confirmed cleanup can qualify the scoped session.
pub fn execute_portable_operator_session(
    request: &OperatorSessionGuestRequest,
) -> Result<OperatorSessionObservation> {
    request.validate()?;
    let mut report = OperatorSessionObservation::empty(request);
    let outer = (|| -> Result<()> {
        guard_no_impersonation()?;
        let agent = aiw_token::collect_current_process_token().map_err(|e| e.to_string())?;
        if !agent.is_elevated
            || agent.is_app_container
            || agent.token_type != TokenType::Primary
            || !matches!(
                agent.integrity.level,
                IntegrityLevel::High | IntegrityLevel::System
            )
        {
            return Err("the approved Sandbox interactive setup agent is unavailable".into());
        }
        let (agent_session, _) = session_ids(unsafe { GetCurrentProcess() }, unsafe {
            GetCurrentProcessId()
        })?;
        report.agent_session_id = Some(agent_session);
        let mut agent_hold = files::hold_agent(&request.agent_sha256)?;
        let _root = files::initialize_application_root()?;
        let mut staged = files::Staged::prepare_application(&request.session.portable_entries)?;
        staged.revalidate()?;
        let path = files::at(APP, &request.session.path)?;
        let image = HeldApplicationFile::open_bounded(&path, request.session.size_bytes)
            .map_err(|e| e.to_string())?;
        let fact = image.observation();
        if fact.sha256 != request.session.sha256
            || fact.size_bytes != request.session.size_bytes
            || process::observe_image(&image)?.architecture_error.is_some()
        {
            return Err(
                "staged reviewed x64 executable differs or is not an executable image".into(),
            );
        }
        report.source_staged = true;
        let user = match StandardUserSession::establish_assessment() {
            Ok(user) => user,
            Err((error, cleanup)) => {
                report.account_cleanup = cleanup;
                return Err(error.to_string());
            }
        };
        report.standard_context = Some(user.context().clone());
        let mut started = false;
        let operation = (|| -> Result<()> {
            files::grant_operator_resources(
                &request.session.portable_entries,
                &user.context().user_sid,
            )?;
            staged.revalidate()?;
            image.revalidate().map_err(|e| e.to_string())?;
            let deadline = Instant::now()
                .checked_add(Duration::from_secs(
                    request.session.window_wait_seconds.into(),
                ))
                .ok_or("operator window deadline overflow")?;
            let mut initial = None;
            started = true; // initiation has occurred; on an unproven outcome defer account teardown.
            let (application, token) = GuestProcess::start_standard_user_checked(
                &fact.canonical_path,
                &request.session.arguments,
                &user,
                |handle| {
                    if Instant::now() >= deadline {
                        return Err(GuestMsiExecutionError::Process(
                            "window deadline expired before dispatch".into(),
                        ));
                    }
                    let observed = observe_suspended(handle, &image, agent_session)
                        .map_err(GuestMsiExecutionError::Process)?;
                    user.context()
                        .validate_token(&observed.token)
                        .map_err(GuestMsiExecutionError::Process)?;
                    initial = Some(observed);
                    Ok(())
                },
            )
            .map_err(|e| e.to_string())?;
            let outcome = (|| -> Result<()> {
                let initial = initial.ok_or("missing measured target before resume")?;
                if initial.token != token || initial.process_id != application.process_id() {
                    return Err("launched target differs from held observation".into());
                }
                report.process = Some(initial);
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("operator window deadline elapsed".into());
                }
                let window = application
                    .wait_for_window(remaining)
                    .map_err(|e| e.to_string())?;
                if Instant::now() >= deadline {
                    return Err("application window observed after deadline".into());
                }
                require_visible_process_window(
                    window,
                    application.process_id(),
                    "reviewed portable application window",
                )
                .map_err(|e| e.to_string())?;
                if application.collect_token().map_err(|e| e.to_string())? != token {
                    return Err("application token changed after launch".into());
                }
                report.window_observed = true;
                let exit = application
                    .wait_for_exit(Duration::from_secs(
                        request.session.operator_session_seconds.into(),
                    ))
                    .map_err(|e| e.to_string())?;
                report.exit_code = Some(exit);
                if exit != request.session.expected_exit_code {
                    return Err(format!("application naturally exited with code {exit}"));
                }
                Ok(())
            })();
            let cleanup = if outcome.is_ok() {
                application.verify_empty_after_success()
            } else {
                application.cleanup()
            };
            report.job_empty = report.process.as_ref().map(|_| cleanup.is_ok());
            if let Err(error) = cleanup {
                note(&mut report, error);
            }
            outcome?;
            if report.job_empty != Some(true) {
                return Err("owned application job cleanup is unresolved".into());
            }
            Ok(())
        })();
        report.account_cleanup = if !started || report.job_empty == Some(true) {
            user.cleanup_assessment()
        } else {
            user.defer_assessment_cleanup()
        };
        if let Err(error) = operation {
            note(&mut report, error);
        }
        if !report.account_cleanup.errors.is_empty() {
            note(&mut report, "ordinary user/profile cleanup incomplete");
        }
        image.revalidate().map_err(|e| e.to_string())?;
        staged.revalidate()?;
        agent_hold.revalidate()?;
        Ok(())
    })();
    if let Err(error) = outer {
        note(&mut report, error);
    }
    if !report.passed() && report.error.is_none() {
        note(&mut report, "operator session was not fully observed");
    }
    report.validate_for(request)?;
    Ok(report)
}
