//! Source-neutral visible operator session in the existing disposable Windows
//! Sandbox. The interactive logon path is deliberate; the SYSTEM0 CLI
//! collector is not a fallback and is never asked to switch sessions.
use super::{APP, Profile, Result, files, fixed_image, guard_no_impersonation};
use crate::{
    GuestMsiExecutionError, HeldApplicationFile,
    guest_msi::{GuestProcess, JobMemberSampler, require_visible_process_window},
    guest_standard_user::StandardUserSession,
};
use aiw_provider_wsb::operator_execution::{
    OperatorProcessObservation, OperatorSessionGuestRequest, OperatorSessionObservation,
    Wow64ArchitectureObservation, validate_operator_token,
};
use aiw_schema::ApplicationArchitecture;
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
            SystemInformation::IMAGE_FILE_MACHINE,
            Threading::{
                GetCurrentProcess, GetCurrentProcessId, GetProcessId, GetProcessTimes,
                IsWow64Process2, OpenProcessToken, PROCESS_NAME_WIN32, QueryFullProcessImageNameW,
            },
        },
    },
    core::PWSTR,
};

pub(crate) fn session_ids(handle: HANDLE, pid: u32) -> Result<(u32, u32)> {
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
pub(crate) fn observe_held_process(
    handle: &OwnedHandle,
    image: &HeldApplicationFile,
    agent_session: u32,
    restricted: bool,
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
        wow64_architecture: None,
        administrator_group_present: if restricted {
            Some(
                crate::guest_standard_user::process_administrator_group_present(handle.as_handle())
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        },
    })
}
/// Only an actually observed I386 process on native AMD64 is within the
/// reviewed x86-on-x64 contract. Native x64, ARM64 emulation or missing
/// observations are not substitutes for the held process pair.
fn reviewed_wow64_architecture(
    process_machine: u16,
    native_machine: u16,
) -> Result<Wow64ArchitectureObservation> {
    let measured = Wow64ArchitectureObservation {
        process_machine,
        native_machine,
    };
    if !measured.is_i386_on_amd64() {
        return Err(format!(
            "expected I386 on native AMD64; observed {process_machine:#06x}/{native_machine:#06x}"
        ));
    }
    Ok(measured)
}

pub(crate) fn observe_operator_process(
    handle: &OwnedHandle,
    image: &HeldApplicationFile,
    agent_session: u32,
    restricted: bool,
    architecture: ApplicationArchitecture,
) -> Result<OperatorProcessObservation> {
    let mut observed = observe_held_process(handle, image, agent_session, restricted)?;
    match architecture {
        ApplicationArchitecture::X64 => (),
        ApplicationArchitecture::X86 => {
            let mut process_machine = IMAGE_FILE_MACHINE(0);
            let mut native_machine = IMAGE_FILE_MACHINE(0);
            // Query the same held process handle, never reopen a PID or infer
            // WOW64 from the PE header, parent process, or host architecture.
            unsafe {
                IsWow64Process2(
                    HANDLE(handle.as_raw_handle()),
                    &mut process_machine,
                    Some(&mut native_machine),
                )
            }
            .map_err(|error| format!("held process IsWow64Process2 failed: {error}"))?;
            observed.wow64_architecture = Some(reviewed_wow64_architecture(
                process_machine.0,
                native_machine.0,
            )?);
        }
        _ => return Err("unsupported reviewed interactive executable architecture".into()),
    }
    Ok(observed)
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

/// Take a bounded metadata-only snapshot as the exact established ordinary
/// user, never with the privileged setup agent's access. This observes the
/// reviewed ordinary-user stores even in Classic mode; it neither follows
/// redirected AppContainer state nor reads arbitrary failed access targets.
/// A collector read/impersonation failure is evidence incompleteness, not an
/// additional functional acceptance criterion. The existing impersonation
/// guard aborts on failed restoration before privileged work could resume.
pub(crate) fn snapshot_operator_state(
    scope: &aiw_schema::OperatorStateScope,
    user: &StandardUserSession,
) -> aiw_provider_wsb::OperatorStatePhase {
    user.impersonate(|| {
        Ok(aiw_provider_wsb::OperatorStatePhase {
            filesystem: scope
                .filesystem
                .as_ref()
                .map(|root| crate::guest_filesystem::snapshot_operator_files(root, user.context())),
            registry: scope.registry_software_subtree.as_deref().map(|subtree| {
                crate::guest_registry::snapshot_operator_registry(user.context(), subtree)
            }),
        })
    })
    .unwrap_or_else(|_| aiw_provider_wsb::OperatorStatePhase {
        filesystem: scope
            .filesystem
            .as_ref()
            .map(crate::guest_filesystem::unavailable_operator_files),
        registry: scope
            .registry_software_subtree
            .as_ref()
            .map(|_| crate::guest_registry::unavailable_operator_registry()),
    })
}

/// Shared held-root observation for the portable and installed-context paths.
/// This grants no access or launch authority; only the caller's already-owned
/// root/job and caller-specific at-window identity check are used.
pub(crate) struct VisibleOperatorPlan {
    pub(crate) window_deadline: Instant,
    pub(crate) session_seconds: u32,
    pub(crate) expected_exit_code: i32,
    pub(crate) sample_budget_seconds: Option<u32>,
    pub(crate) window_description: &'static str,
}

pub(crate) struct VisibleOperatorResult {
    pub(crate) process: Option<OperatorProcessObservation>,
    pub(crate) window_observed: bool,
    pub(crate) exit_code: Option<i32>,
    pub(crate) job_empty: Option<bool>,
    pub(crate) sampled_job_members: Option<aiw_provider_wsb::SampledJobMembers>,
    pub(crate) outcome: Result<()>,
    pub(crate) cleanup_error: Option<String>,
}

pub(crate) fn observe_visible_operator(
    application: &GuestProcess,
    initial: Option<OperatorProcessObservation>,
    token: &aiw_token::TokenEvidence,
    plan: VisibleOperatorPlan,
    verify_window: impl FnOnce(&GuestProcess, &OperatorProcessObservation) -> Result<()>,
) -> VisibleOperatorResult {
    let mut process = None;
    let mut window_observed = false;
    let mut exit_code = None;
    let mut sampled = plan.sample_budget_seconds.map(JobMemberSampler::new);
    let outcome = (|| -> Result<()> {
        let initial = initial.ok_or("missing measured target before resume")?;
        if initial.token != *token || initial.process_id != application.process_id() {
            return Err("launched target differs from held observation".into());
        }
        let initial = process.insert(initial);
        let remaining = plan
            .window_deadline
            .saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("operator window deadline elapsed".into());
        }
        let window = application
            .wait_for_window_observing(remaining, |deadline| {
                if let Some(sampler) = &mut sampled {
                    sampler.observe(application, deadline);
                }
            })
            .map_err(|e| e.to_string())?;
        if Instant::now() >= plan.window_deadline {
            return Err("application window observed after deadline".into());
        }
        require_visible_process_window(window, application.process_id(), plan.window_description)
            .map_err(|e| e.to_string())?;
        verify_window(application, initial)?;
        window_observed = true;
        let exit = application
            .wait_for_exit_observing(
                Duration::from_secs(plan.session_seconds.into()),
                |deadline| {
                    if let Some(sampler) = &mut sampled {
                        sampler.observe(application, deadline);
                    }
                },
            )
            .map_err(|e| e.to_string())?;
        exit_code = Some(exit);
        if exit != plan.expected_exit_code {
            return Err(format!("application naturally exited with code {exit}"));
        }
        Ok(())
    })();
    let sampled_job_members = sampled.and_then(JobMemberSampler::finish);
    let cleanup = if outcome.is_ok() {
        application.verify_empty_after_success()
    } else {
        application.cleanup()
    };
    let job_empty = process.as_ref().map(|_| cleanup.is_ok());
    VisibleOperatorResult {
        process,
        window_observed,
        exit_code,
        job_empty,
        sampled_job_members,
        outcome,
        cleanup_error: cleanup.err().map(|error| error.to_string()),
    }
}

/// Never accepts an arbitrary path, elevated target or caller-selected session.
/// Returns the measured prefix on failure; only a visible owned window, its
/// natural exit and confirmed cleanup can qualify the scoped session.
pub fn execute_portable_operator_session(
    request: &OperatorSessionGuestRequest,
) -> Result<(OperatorSessionObservation, Option<Vec<u8>>)> {
    request.validate()?;
    let mut report = OperatorSessionObservation::empty(request);
    let mut artifact_bytes = None;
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
            || image.execution_architecture()? != request.session.architecture
        {
            return Err("staged reviewed executable bytes or measured architecture differ".into());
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
        let mut profile = None;
        let mut started = false;
        let operation = (|| -> Result<()> {
            if request.session.is_restricted() {
                let owned = user
                    .impersonate(|| {
                        Profile::create().map_err(|(error, cleanup)| {
                            report.profile_cleanup = cleanup;
                            GuestMsiExecutionError::Process(error)
                        })
                    })
                    .map_err(|e| e.to_string())?;
                report.profile_sid = Some(owned.text.clone());
                profile = Some(owned);
                guard_no_impersonation()?;
            }
            files::grant_operator_resources(
                &request.session.portable_entries,
                &user.context().user_sid,
                profile.as_ref().map(|owned| owned.text.as_str()),
            )?;
            // Work already has the same scoped ordinary-user/profile ACL and
            // integrity label as the existing operator path. Its fresh child
            // inherits that boundary; no host mapping or extra grant.
            let artifact = request
                .session
                .operator_artifact
                .as_ref()
                .map(|contract| {
                    let input = contract
                        .input
                        .as_ref()
                        .map(files::read_operator_input)
                        .transpose()?;
                    crate::guest_document::OperatorGuestArtifact::prepare_portable(
                        contract,
                        input.as_deref(),
                    )
                })
                .transpose()?;
            staged.revalidate()?;
            image.revalidate().map_err(|e| e.to_string())?;
            if let Some(artifact) = &artifact {
                artifact.verify_initial()?;
            }
            if let Some(state) = report.state.as_mut() {
                state.before = Some(snapshot_operator_state(&state.scope, &user));
                guard_no_impersonation()?;
            }
            let deadline = Instant::now()
                .checked_add(Duration::from_secs(
                    request.session.window_wait_seconds.into(),
                ))
                .ok_or("operator window deadline overflow")?;
            let mut initial = None;
            started = true; // initiation has occurred; on an unproven outcome defer account teardown.
            let check = |handle: &OwnedHandle| {
                if Instant::now() >= deadline {
                    return Err(GuestMsiExecutionError::Process(
                        "window deadline expired before dispatch".into(),
                    ));
                }
                guard_no_impersonation().map_err(GuestMsiExecutionError::Process)?;
                let observed = observe_operator_process(
                    handle,
                    &image,
                    agent_session,
                    request.session.is_restricted(),
                    request.session.architecture,
                )
                .map_err(GuestMsiExecutionError::Process)?;
                validate_operator_token(
                    &request.session,
                    user.context(),
                    &observed.token,
                    report.profile_sid.as_deref(),
                    observed.administrator_group_present,
                )
                .map_err(GuestMsiExecutionError::Process)?;
                if request.session.architecture == ApplicationArchitecture::X86
                    && Instant::now() >= deadline
                {
                    return Err(GuestMsiExecutionError::Process(
                        "x86 window deadline expired before resume".into(),
                    ));
                }
                initial = Some(observed);
                Ok(())
            };
            let (application, token) = if let Some(owned) = profile.as_ref() {
                super::operator_broker::launch(
                    &user,
                    request,
                    owned,
                    agent_session,
                    &mut agent_hold,
                    deadline,
                    check,
                )
                .map_err(|error| {
                    if error.cleanup_proven {
                        // No running target or helper remains. It is now safe
                        // to tear down the exact user/profile, without claiming
                        // a target job observation for an uncreated process.
                        started = false;
                    }
                    error.message
                })?
            } else {
                GuestProcess::start_standard_user_checked(
                    &fact.canonical_path,
                    &request.session.arguments,
                    &user,
                    check,
                )
                .map_err(|e| e.to_string())?
            };
            let observed = observe_visible_operator(
                &application,
                initial,
                &token,
                VisibleOperatorPlan {
                    window_deadline: deadline,
                    session_seconds: request.session.operator_session_seconds,
                    expected_exit_code: request.session.expected_exit_code,
                    sample_budget_seconds: Some(request.session.total_timeout_seconds()),
                    window_description: "reviewed portable application window",
                },
                |application, initial| {
                    if request.session.is_restricted()
                        || request.session.architecture == ApplicationArchitecture::X86
                    {
                        // Re-observe the same held root after the owned window appears:
                        // lifetime, image hash/size, token, actual administrator group,
                        // physical and token session all match pre-resume evidence.
                        let at_window = observe_operator_process(
                            application.held_process(),
                            &image,
                            agent_session,
                            request.session.is_restricted(),
                            request.session.architecture,
                        )?;
                        validate_operator_token(
                            &request.session,
                            user.context(),
                            &at_window.token,
                            report.profile_sid.as_deref(),
                            at_window.administrator_group_present,
                        )?;
                        if *initial != at_window {
                            return Err("reviewed root process identity, token or WOW64 architecture changed at its visible window".into());
                        }
                    } else if application.collect_token().map_err(|e| e.to_string())? != token {
                        return Err("application token changed after launch".into());
                    }
                    Ok(())
                },
            );
            report.process = observed.process;
            report.window_observed = observed.window_observed;
            report.exit_code = observed.exit_code;
            report.job_empty = observed.job_empty;
            report.sampled_job_members = observed.sampled_job_members;
            if let Some(error) = observed.cleanup_error {
                note(&mut report, error);
            }
            observed.outcome?;
            if report.job_empty != Some(true) {
                return Err("owned application job cleanup is unresolved".into());
            }
            if let Some(state) = report.state.as_mut() {
                // Both the ordinary profile and restricted profile still
                // exist. A natural owned root close and empty job precede the
                // second observation; account/profile removal follows it.
                state.after = Some(snapshot_operator_state(&state.scope, &user));
                guard_no_impersonation()?;
            }
            // Only the exact declared output is observed, after the held root
            // exited naturally and every process in the owned job is gone.
            // Never publish a missing/mismatched or arbitrary guest file.
            if let Some(artifact) = artifact {
                let bytes = artifact.observe_output()?;
                report.operator_artifact = request.session.operator_artifact.clone();
                artifact_bytes = Some(bytes);
            }
            Ok(())
        })();
        if let Some(mut owned) = profile {
            if !started || report.job_empty == Some(true) {
                let cleanup =
                    user.impersonate(|| owned.cleanup().map_err(GuestMsiExecutionError::Process));
                report.profile_cleanup = Some(cleanup.is_ok());
                if let Err(error) = cleanup {
                    note(&mut report, error);
                }
                guard_no_impersonation()?;
            } else {
                note(
                    &mut report,
                    "AppContainer profile cleanup deferred: owned application job absence unconfirmed",
                );
            }
        }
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
    if !report.passed() {
        // A later custody or cleanup failure retains the honest diagnostic,
        // but never produces a successful file check or output publication.
        report.operator_artifact = None;
        artifact_bytes = None;
    }
    report.validate_for(request)?;
    Ok((report, artifact_bytes))
}

#[cfg(test)]
mod architecture_tests {
    use super::*;
    #[test]
    fn x86_wow64_requires_actual_i386_and_native_amd64() {
        assert!(
            reviewed_wow64_architecture(0x014c, 0x8664)
                .unwrap()
                .is_i386_on_amd64()
        );
        for (process, native) in [
            (0, 0x8664),
            (0x8664, 0x8664),
            (0x014c, 0xaa64),
            (0x014c, 0),
            (0, 0),
        ] {
            assert!(reviewed_wow64_architecture(process, native).is_err());
        }
    }
}
