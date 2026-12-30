//! Explicit machine or current-user EXE capture in the disposable interactive guest.
//! A reviewed argv is passed directly to the held image, not a shell. Captured
//! files are a bounded portable assessment input, not a product or isolation
//! verdict; only an explicit fresh installed-context operator contract launches
//! the exact selected installed executable under the reviewed ordinary context.
use crate::{
    GuestMsiExecutionError, HeldApplicationFile, HeldPortableDirectory,
    guest_assessment::{self, CaptureInstallerStage, Directories, InstalledBroker},
    guest_msi::GuestProcess,
    guest_msi_capture::{
        InstalledCaptureAnchor, finish_installed_capture, hold_installed_payload_at,
        measured_candidates, measured_candidates_for_scope,
    },
    guest_standard_user::StandardUserSession,
    primary_interactive_user::ordinary_held_process_logon,
};
use aiw_provider_wsb::exe_install_capture::{
    ExeInstallCaptureGuestRequest, ExeInstallCaptureObservation, ExeInstallerProcessObservation,
    InstalledExeCandidate, InstalledExeOperatorContract, InstalledExeOperatorObservation,
};
use aiw_token::{IntegrityLevel, TokenEvidence, TokenType};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};

pub(crate) const STAGING: &str = r"C:\AIW\ExeInstallCapture";
pub(crate) const INSTALLER: &str = aiw_provider_wsb::EXE_INSTALL_CAPTURE_LOCAL_INSTALLER_PATH;

fn process_error(error: impl std::fmt::Display) -> GuestMsiExecutionError {
    GuestMsiExecutionError::Process(error.to_string())
}
fn elevated(token: &TokenEvidence) -> bool {
    token.is_elevated
        && !token.is_app_container
        && token.token_type == TokenType::Primary
        && matches!(
            token.integrity.level,
            IntegrityLevel::High | IntegrityLevel::System
        )
}
fn observed_job_empty(
    child: &GuestProcess,
    cleanup: &Result<(), GuestMsiExecutionError>,
) -> Option<bool> {
    if cleanup.is_ok() {
        Some(true)
    } else {
        child.active_processes().ok().map(|count| count == 0)
    }
}

/// Transfer only the selected fresh candidate into a new image/ancestry
/// lease while the complete measured installed roster is still held. This
/// allows ordinary installed-app behavior without retaining an artificial
/// read-only lock across every companion/configuration file.
fn hold_reviewed_installed_entry(
    held: &HeldPortableDirectory,
    candidates: &[InstalledExeCandidate],
    root: &Path,
    selected: &InstalledExeCandidate,
) -> Result<(Directories, HeldApplicationFile), String> {
    if !candidates.contains(selected) {
        return Err(
            "selected retained x64 candidate is absent or has changed after fresh install".into(),
        );
    }
    held.revalidate().map_err(|error| error.to_string())?;
    let path = root.join(selected.relative_path.replace('/', "\\"));
    let parent = Directories::hold(
        path.parent()
            .ok_or("selected installed image has no parent")?,
    )?;
    let image = HeldApplicationFile::open_bounded(&path, selected.size_bytes)
        .map_err(|error| error.to_string())?;
    let fact = image.observation();
    let normal = fact
        .canonical_path
        .strip_prefix(r"\\?\")
        .unwrap_or(&fact.canonical_path);
    if !path
        .to_str()
        .is_some_and(|expected| expected.eq_ignore_ascii_case(normal))
        || fact.sha256 != selected.sha256
        || fact.size_bytes != selected.size_bytes
    {
        return Err("fresh selected installed image identity or bytes differ".into());
    }
    let header = image
        .read_execution_header()
        .map_err(|error| error.to_string())?;
    guest_assessment::pe_machine(&header, fact.size_bytes)?;
    parent.revalidate()?;
    held.revalidate().map_err(|error| error.to_string())?;
    image.revalidate().map_err(|error| error.to_string())?;
    Ok((parent, image))
}

/// The application runs only as a separate fresh ordinary account with the
/// existing installation ACLs. No machine-file permission grants,
/// elevated retry, copy to portable staging or extra execution path.
fn execute_installed_operator(
    contract: &InstalledExeOperatorContract,
    observation: &mut InstalledExeOperatorObservation,
    parent: &Directories,
    image: &HeldApplicationFile,
    agent_session_id: u32,
    agent_user_sid: &str,
) -> Result<(), String> {
    let user = match StandardUserSession::establish_assessment() {
        Ok(user) => user,
        Err((error, cleanup)) => {
            observation.account_cleanup = cleanup;
            return Err(error.to_string());
        }
    };
    observation.standard_context = Some(user.context().clone());
    let mut child_unsettled = false;
    let operation = execute_installed_operator_in_session(
        contract,
        observation,
        parent,
        image,
        InstalledOperatorContext {
            user: &user,
            broker: None,
            installer_authentication_id: None,
            agent_session_id,
            agent_user_sid,
        },
        &mut child_unsettled,
    );
    observation.account_cleanup = if !child_unsettled || observation.job_empty == Some(true) {
        user.cleanup_assessment()
    } else {
        user.defer_assessment_cleanup()
    };
    let cleanup = &observation.account_cleanup;
    if operation.is_ok()
        && (cleanup.environment_destroyed != Some(true)
            || cleanup.profile_unloaded != Some(true)
            || cleanup.account_deleted != Some(true)
            || !cleanup.errors.is_empty())
    {
        return Err("installed application ordinary user/profile/environment cleanup was not fully verified".into());
    }
    operation
}

struct InstalledOperatorContext<'a> {
    user: &'a StandardUserSession,
    broker: Option<(&'a mut InstalledBroker, &'a GuestProcess)>,
    installer_authentication_id: Option<&'a str>,
    agent_session_id: u32,
    agent_user_sid: &'a str,
}

/// Same held image/window observer for machine and current-user installed use.
/// Account establishment and teardown stay with the caller, so the current-
/// user route retains one live account across two separately owned jobs.
fn execute_installed_operator_in_session(
    contract: &InstalledExeOperatorContract,
    observation: &mut InstalledExeOperatorObservation,
    parent: &Directories,
    image: &HeldApplicationFile,
    context: InstalledOperatorContext<'_>,
    child_unsettled: &mut bool,
) -> Result<(), String> {
    let InstalledOperatorContext {
        user,
        broker,
        installer_authentication_id,
        agent_session_id,
        agent_user_sid,
    } = context;
    (|| -> Result<(), String> {
        guest_assessment::guard_no_impersonation()?;
        user.context().validate()?;
        if user.context().user_sid == agent_user_sid {
            return Err("fresh ordinary application account matches the installer agent".into());
        }
        parent.revalidate()?;
        image.revalidate().map_err(|error| error.to_string())?;
        // Native launch uses the same canonical ordinary DOS path used for the
        // reviewed quoted command-line bound; the actual held image is checked
        // again before its suspended thread can resume and at its own window.
        let fact = image.observation();
        let path = fact
            .canonical_path
            .strip_prefix(r"\\?\")
            .unwrap_or(&fact.canonical_path);
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(contract.window_wait_seconds.into()))
            .ok_or("installed application window deadline overflow")?;
        let mut initial = None;
        let mut authentication_id = None;
        let same_user = broker.is_some();
        let mut check = |handle: &std::os::windows::io::OwnedHandle, auth_id: Option<&str>| {
            if Instant::now() >= deadline {
                return Err(process_error(
                    "installed application window deadline expired before dispatch",
                ));
            }
            guest_assessment::guard_no_impersonation().map_err(process_error)?;
            parent.revalidate().map_err(process_error)?;
            let observed =
                guest_assessment::observe_held_process(handle, image, agent_session_id, false)
                    .map_err(process_error)?;
            user.context()
                .validate_token(&observed.token)
                .map_err(process_error)?;
            if observed.token.process_id != observed.process_id {
                return Err(process_error(
                    "installed application token PID differs from held root",
                ));
            }
            if same_user {
                let actual = ordinary_held_process_logon(handle, user.context(), agent_session_id)?;
                if Some(actual.as_str()) != installer_authentication_id
                    || auth_id != Some(actual.as_str())
                {
                    return Err(process_error(
                        "installed application does not share the admitted installer logon",
                    ));
                }
                authentication_id = Some(actual);
            }
            if Instant::now() >= deadline {
                return Err(process_error(
                    "installed application window deadline expired before resume",
                ));
            }
            initial = Some(observed);
            Ok(())
        };
        *child_unsettled = true;
        let (application, token) = match broker {
            Some((broker, installer)) => {
                let (application, token, _) =
                    broker.app(installer, deadline, |handle, id| check(handle, Some(id)))?;
                (application, token)
            }
            None => GuestProcess::start_standard_user_checked(
                path,
                &contract.arguments,
                user,
                |handle| check(handle, None),
            )
            .map_err(|error| error.to_string())?,
        };
        let measured = guest_assessment::observe_visible_operator(
            &application,
            initial,
            &token,
            guest_assessment::VisibleOperatorPlan {
                window_deadline: deadline,
                session_seconds: contract.operator_session_seconds,
                expected_exit_code: 0,
                sample_budget_seconds: None,
                window_description: "reviewed installed application window",
            },
            |application, initial| {
                parent.revalidate()?;
                let at_window = guest_assessment::observe_held_process(
                    application.held_process(),
                    image,
                    agent_session_id,
                    false,
                )?;
                user.context().validate_token(&at_window.token)?;
                if same_user {
                    let actual = ordinary_held_process_logon(
                        application.held_process(),
                        user.context(),
                        agent_session_id,
                    )
                    .map_err(|error| error.to_string())?;
                    if authentication_id.as_ref() != Some(&actual) {
                        return Err(
                            "installed application authentication ID changed at its visible window"
                                .into(),
                        );
                    }
                }
                if at_window != *initial {
                    return Err("installed root process identity or ordinary token changed at its visible window".into());
                }
                Ok(())
            },
        );
        observation.authentication_id = if measured.process.is_some() {
            authentication_id
        } else {
            None
        };
        observation.process = measured.process;
        observation.window_observed = measured.window_observed;
        observation.exit_code = measured.exit_code;
        observation.job_empty = measured.job_empty;
        if same_user && observation.job_empty == Some(true) {
            // A natural exit already proves the held process object signaled.
            // On an error/forced cleanup, independently confirm the exact
            // held root stopped before unloading the shared user profile;
            // don't invent a natural exit code from forced termination.
            if observation.exit_code.is_none()
                && let Err(error) = application.verify_held_root_signaled()
            {
                let prior = measured
                    .outcome
                    .as_ref()
                    .err()
                    .map(String::as_str)
                    .unwrap_or("installed execution did not report a natural exit");
                return Err(format!("{prior}; held installed root cleanup: {error}"));
            }
            *child_unsettled = false;
        }
        if let Some(error) = measured.cleanup_error {
            return Err(match measured.outcome {
                Ok(()) => format!("installed application owned job cleanup: {error}"),
                Err(outcome) => {
                    format!("{outcome}; installed application owned job cleanup: {error}")
                }
            });
        }
        measured.outcome?;
        if observation.job_empty != Some(true) {
            return Err("installed application owned job cleanup is unresolved".into());
        }
        parent.revalidate()?;
        image.revalidate().map_err(|error| error.to_string())?;
        Ok(())
    })()
}

/// Return an exact measured prefix even when installation/capture fails. A
/// timeout, failed exit, unresolved job, missing root or failed complete scan
/// cannot yield a captured payload or exportable archive.
pub fn execute_exe_install_capture(
    request: &ExeInstallCaptureGuestRequest,
) -> Result<(ExeInstallCaptureObservation, Option<HeldApplicationFile>), String> {
    request.validate()?;
    let mut report = ExeInstallCaptureObservation::empty(request);
    let mut archive = None;
    let operation = (|| -> Result<(), String> {
        guest_assessment::guard_no_impersonation()?;
        let agent = aiw_token::collect_current_process_token().map_err(|e| e.to_string())?;
        if !elevated(&agent) {
            return Err(if request.capture.scope.is_current_user() {
                "a native elevated interactive setup guest is required for the fresh ordinary user"
            } else {
                "a native elevated interactive machine-installer guest is required"
            }
            .into());
        }
        let (agent_session_id, _) =
            guest_assessment::session_ids(unsafe { GetCurrentProcess() }, unsafe {
                GetCurrentProcessId()
            })?;
        let mut agent_hold = guest_assessment::hold_agent(&request.agent_sha256)?;
        let capture = &request.capture;
        let mut source = guest_assessment::hold_exe_installer(
            &capture.installer_sha256,
            capture.installer_size_bytes,
        )?;
        let _parents = Directories::hold(Path::new(r"C:\AIW"))?;
        fs::create_dir(STAGING).map_err(|e| format!("fresh installer staging: {e}"))?;
        let staging = Directories::hold(Path::new(STAGING))?;
        let mut file = staging.create_measured_file("installer.exe")?;
        let created_identity = crate::workspace::file_identity(&file).map_err(|e| e.to_string())?;
        source.copy(&mut file)?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        let installer =
            HeldApplicationFile::open_bounded(Path::new(INSTALLER), capture.installer_size_bytes)
                .map_err(|e| e.to_string())?;
        if installer.observation().sha256 != capture.installer_sha256
            || installer.observation().size_bytes != capture.installer_size_bytes
            || installer.observation().identity != created_identity
        {
            return Err("staged installer bytes differ from the reviewed EXE".into());
        }
        let header = installer
            .read_execution_header()
            .map_err(|e| e.to_string())?;
        if capture.scope.allows_mixed_pe() {
            let architecture =
                guest_assessment::execution_architecture(&header, capture.installer_size_bytes)?;
            if architecture != capture.installer_execution_architecture() {
                return Err(
                    "staged installer architecture differs from the reviewed executable".into(),
                );
            }
        } else {
            guest_assessment::pe_machine(&header, capture.installer_size_bytes)?;
        }
        source.verify()?;
        agent_hold.revalidate()?;
        staging.revalidate()?;
        installer.revalidate().map_err(|e| e.to_string())?;
        report.source_staged = true;
        let user = if capture.scope.is_current_user() {
            match StandardUserSession::establish_assessment() {
                Ok(user) => {
                    report.standard_context = Some(user.context().clone());
                    Some(user)
                }
                Err((error, cleanup)) => {
                    report.account_cleanup = Some(cleanup);
                    return Err(error.to_string());
                }
            }
        } else {
            None
        };
        // Once launch is attempted, failure alone is not proof that all owned
        // processes settled. Only explicit cleanup success makes account
        // teardown safe again. All user-profile capture handles drop before it.
        let mut launch_unsettled = false;
        let mut broker: Option<InstalledBroker> = None;
        let mut result = (|| -> Result<(), String> {
            let context = user.as_ref().map(StandardUserSession::context);
            let (anchor, anchor_hold) = if let Some(user) = user.as_ref() {
                user.context().validate()?;
                if user.context().user_sid == agent.user_sid {
                    return Err(
                        "fresh ordinary account SID matches the elevated guest agent".into(),
                    );
                }
                guest_assessment::protect_current_user_installer_stage(
                    CaptureInstallerStage::Exe,
                    user,
                    &installer,
                )?;
                staging.revalidate()?;
                installer.revalidate().map_err(|e| e.to_string())?;
                // Retain the measured existing profile ancestry with no delete
                // sharing, but allow normal creation within LocalAppData. The
                // installer cannot substitute a different anchor by renaming it.
                (
                    InstalledCaptureAnchor::CurrentUserPrograms(user.local_app_data()),
                    Some(Directories::hold(user.local_app_data())?),
                )
            } else if capture.scope.is_machine_x86() {
                (
                    InstalledCaptureAnchor::MachineProgramFilesX86,
                    Some(Directories::hold(Path::new(r"C:\Program Files (x86)"))?),
                )
            } else {
                (InstalledCaptureAnchor::MachineProgramFiles, None)
            };
            anchor
                .require_absent(&capture.root_relative_path)
                .map_err(|e| e.to_string())?;
            report.root_absent_before = true;

            let timeout = Duration::from_secs(capture.timeout_seconds.into());
            let deadline = Instant::now()
                .checked_add(timeout)
                .ok_or("installer deadline overflow")?;
            if capture.is_current_user_installed_operator() {
                let user = user
                    .as_ref()
                    .ok_or("current-user installed test requires its exact ordinary context")?;
                match InstalledBroker::establish(
                    user,
                    request,
                    agent_session_id,
                    &mut agent_hold,
                    deadline,
                ) {
                    Ok(established) => broker = Some(established),
                    Err(error) => {
                        launch_unsettled = !error.cleanup_proven;
                        return Err(error.message);
                    }
                }
            }
            let mut check = |handle: &std::os::windows::io::OwnedHandle, auth_id: Option<&str>| {
                guest_assessment::guard_no_impersonation().map_err(process_error)?;
                if Instant::now() >= deadline {
                    return Err(process_error("installer launch deadline elapsed"));
                }
                let observed = guest_assessment::observe_operator_process(
                    handle,
                    &installer,
                    agent_session_id,
                    false,
                    capture.installer_execution_architecture(),
                )
                .map_err(process_error)?;
                if context.is_none()
                    && (!elevated(&observed.token)
                        || observed.token.user_sid != agent.user_sid
                        || observed.token.process_id != observed.process_id)
                {
                    return Err(process_error(
                        "held installer token does not match elevated guest agent",
                    ));
                }
                let measured = ExeInstallerProcessObservation {
                    process_id: observed.process_id,
                    creation_time_100ns: observed.creation_time_100ns,
                    process_session_id: observed.process_session_id,
                    token_session_id: observed.token_session_id,
                    agent_session_id,
                    agent_user_sid: agent.user_sid.clone(),
                    image_sha256: observed.image_sha256,
                    image_size_bytes: observed.image_size_bytes,
                    token: observed.token,
                    wow64_architecture: observed.wow64_architecture,
                };
                measured
                    .validate_for_with_context(capture, context)
                    .map_err(process_error)?;
                // Check again at the suspended dispatch boundary, immediately
                // before the exact reviewed image can execute.
                report.root_absent_before = false;
                if let Some(hold) = &anchor_hold {
                    hold.revalidate().map_err(process_error)?;
                }
                anchor.require_absent(&capture.root_relative_path)?;
                report.root_absent_before = true;
                if Instant::now() >= deadline {
                    return Err(process_error(
                        "installer launch deadline elapsed before resume",
                    ));
                }
                if capture.is_current_user_installed_operator() {
                    let context = context.ok_or_else(|| {
                        process_error(
                            "current-user installed test requires its exact ordinary context",
                        )
                    })?;
                    let actual = ordinary_held_process_logon(handle, context, agent_session_id)?;
                    if auth_id != Some(actual.as_str()) || Instant::now() >= deadline {
                        return Err(process_error(
                            "installer logon identity or deadline differs from the admitted broker",
                        ));
                    }
                    report.installer_authentication_id = Some(actual);
                }
                report.process = Some(measured);
                Ok(())
            };
            launch_unsettled = true;
            let (child, standard_token) = if let Some(broker) = broker.as_mut() {
                let (child, token, _) =
                    broker.install(deadline, |handle, id| check(handle, Some(id)))?;
                (child, Some(token))
            } else if let Some(user) = user.as_ref() {
                let (child, token) = GuestProcess::start_standard_user_checked(
                    INSTALLER,
                    &capture.arguments,
                    user,
                    |handle| check(handle, None),
                )
                .map_err(|e| e.to_string())?;
                (child, Some(token))
            } else {
                (
                    GuestProcess::start_checked(INSTALLER, &capture.arguments, |handle| {
                        check(handle, None)
                    })
                    .map_err(|e| e.to_string())?,
                    None,
                )
            };
            if let Some(token) = standard_token
                && !report.process.as_ref().is_some_and(|observed| {
                    observed.token == token && observed.process_id == child.process_id()
                })
            {
                let cleanup = child.cleanup();
                report.job_empty = observed_job_empty(&child, &cleanup);
                launch_unsettled = cleanup.is_err();
                return Err(
                    "launched ordinary installer differs from held pre-resume observation".into(),
                );
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let exit = child.wait_for_exit(remaining);
            let code = match exit {
                Ok(code) if Instant::now() <= deadline => code,
                Ok(_) => {
                    let cleanup = child.cleanup();
                    report.job_empty = observed_job_empty(&child, &cleanup);
                    launch_unsettled = cleanup.is_err();
                    return Err(format!(
                        "installer exited after the reviewed deadline; cleanup={cleanup:?}"
                    ));
                }
                Err(error) => {
                    let cleanup = child.cleanup();
                    report.job_empty = observed_job_empty(&child, &cleanup);
                    launch_unsettled = cleanup.is_err();
                    return Err(format!(
                        "installer natural exit not observed: {error}; cleanup={cleanup:?}"
                    ));
                }
            };
            report.exit_code = Some(code);
            let cleanup = child.verify_empty_after_success();
            report.job_empty = observed_job_empty(&child, &cleanup);
            launch_unsettled = cleanup.is_err();
            cleanup.map_err(|e| e.to_string())?;
            if code != 0 {
                return Err(format!("installer naturally exited with code {code}"));
            }
            installer.revalidate().map_err(|e| e.to_string())?;
            source.verify()?;
            agent_hold.revalidate()?;
            staging.revalidate()?;
            if let Some(hold) = &anchor_hold {
                hold.revalidate()?;
            }
            let (held, manifest) = hold_installed_payload_at(anchor, &capture.root_relative_path)
                .map_err(|e| e.to_string())?;
            let candidates = if capture.scope.allows_mixed_pe() {
                measured_candidates_for_scope(&held, &manifest, capture.scope)?
            } else {
                measured_candidates(&held, &manifest)?
            };
            report.candidate_scan_complete = true;
            if candidates.is_empty() {
                return Err(if capture.scope.allows_mixed_pe() {
                    "captured subtree has no measured x86 or x64 executable candidates"
                } else {
                    "captured subtree has no measured x64 executable candidates"
                }
                .into());
            }
            if let Some(contract) = capture.operator.as_ref() {
                if capture.scope.allows_mixed_pe() {
                    return Err(
                        "mixed-PE capture has no installed-context operator authority".into(),
                    );
                }
                let root = match user.as_ref() {
                    Some(user) => user.local_app_data().join("Programs"),
                    None => Path::new(r"C:\Program Files").to_path_buf(),
                }
                .join(&capture.root_relative_path);
                let (entry_parent, selected) =
                    hold_reviewed_installed_entry(&held, &candidates, &root, &contract.selected)?;
                let observation = report
                    .operator
                    .as_mut()
                    .ok_or("missing installed operator result")?;
                observation.selected = Some(contract.selected.clone());
                // The full roster was for fresh scan, not an artificially
                // read-only application runtime. Only selected image+ancestry
                // stays held during ordinary installed-context use.
                drop(held);
                if let Some(user) = user.as_ref() {
                    let broker = broker.as_mut().ok_or("missing admitted installer broker")?;
                    let installer_authentication_id = report
                        .installer_authentication_id
                        .as_deref()
                        .ok_or("missing admitted installer logon")?;
                    let mut child_unsettled = false;
                    let used = execute_installed_operator_in_session(
                        contract,
                        observation,
                        &entry_parent,
                        &selected,
                        InstalledOperatorContext {
                            user,
                            broker: Some((broker, &child)),
                            installer_authentication_id: Some(installer_authentication_id),
                            agent_session_id,
                            agent_user_sid: &agent.user_sid,
                        },
                        &mut child_unsettled,
                    );
                    launch_unsettled = child_unsettled;
                    used?;
                } else {
                    execute_installed_operator(
                        contract,
                        observation,
                        &entry_parent,
                        &selected,
                        agent_session_id,
                        &agent.user_sid,
                    )?;
                }
                selected.revalidate().map_err(|error| error.to_string())?;
                entry_parent.revalidate()?;
                installer.revalidate().map_err(|error| error.to_string())?;
                source.verify()?;
                agent_hold.revalidate()?;
                staging.revalidate()?;
                return Ok(());
            }
            let (payload, held_archive) = finish_installed_capture(
                &held,
                manifest,
                &capture.root_relative_path,
                Path::new(STAGING),
            )
            .map_err(|e| e.to_string())?;
            installer.revalidate().map_err(|e| e.to_string())?;
            source.verify()?;
            agent_hold.revalidate()?;
            staging.revalidate()?;
            held_archive.revalidate().map_err(|e| e.to_string())?;
            if let Some(hold) = &anchor_hold {
                hold.revalidate()?;
            }
            report.captured_payload = Some(payload);
            report.candidates = candidates;
            archive = Some(held_archive);
            Ok(())
        })();
        if let Some(broker) = broker.take() {
            match broker.settle(result.is_ok()) {
                Ok(()) => launch_unsettled = false,
                Err(error) => {
                    launch_unsettled = !error.cleanup_proven;
                    result = Err(match result {
                        Ok(()) => format!("installed broker settlement: {}", error.message),
                        Err(prior) => {
                            format!("{prior}; installed broker settlement: {}", error.message)
                        }
                    });
                }
            }
        }
        if let Some(user) = user {
            let cleanup = if launch_unsettled {
                user.defer_assessment_cleanup()
            } else {
                user.cleanup_assessment()
            };
            let complete = cleanup.environment_destroyed == Some(true)
                && cleanup.profile_unloaded == Some(true)
                && cleanup.account_deleted == Some(true)
                && cleanup.errors.is_empty();
            report.account_cleanup = Some(cleanup);
            if result.is_ok() && !complete {
                return Err(
                    "ordinary installer account/profile/environment cleanup was not fully verified"
                        .into(),
                );
            }
        }
        result
    })();
    if let Err(error) = operation {
        let diagnostic = error
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(500)
            .collect::<String>();
        report.error = Some(if diagnostic.trim().is_empty() {
            "installer capture failed".into()
        } else {
            diagnostic
        });
    }
    if report.passed()
        && serde_json::to_vec(&report)
            .map_err(|e| e.to_string())?
            .len() as u64
            + 1
            > aiw_provider_wsb::MAX_INSTALLED_CAPTURE_RESULT_BYTES
    {
        report.error =
            Some("captured candidate roster exceeds the fixed result evidence bound".into());
    }
    if !report.passed() {
        report.candidates.clear();
        report.captured_payload = None;
        archive = None;
        if report.error.is_none() {
            report.error = Some("installer capture was not fully observed".into());
        }
    }
    report.validate_for(request)?;
    Ok((report, archive))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aiw_provider_wsb::exe_install_capture::ExeInstallCaptureScope;
    use aiw_schema::ApplicationArchitecture;
    use std::fs::OpenOptions;
    #[test]
    fn measured_executable_headers_follow_the_explicit_capture_profile() {
        let root = std::env::temp_dir().join(format!(
            "aiw-exe-capture-candidates-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let mut header = vec![0u8; 200];
        header[..2].copy_from_slice(b"MZ");
        header[60] = 64;
        header[64..68].copy_from_slice(b"PE\0\0");
        header[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        header[84..86].copy_from_slice(&112u16.to_le_bytes());
        header[86..88].copy_from_slice(&2u16.to_le_bytes());
        header[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        fs::write(root.join("eligible.EXE"), &header).unwrap();
        fs::write(root.join("not-exe.bin"), &header).unwrap();
        header[86..88].copy_from_slice(&0x2002u16.to_le_bytes());
        fs::write(root.join("dll.exe"), &header).unwrap();
        header[86..88].copy_from_slice(&2u16.to_le_bytes());
        header[68..70].copy_from_slice(&0x14cu16.to_le_bytes());
        // I386 with PE32+ is not an executable candidate in either profile.
        fs::write(root.join("bad-x86.exe"), &header).unwrap();
        header[84..86].copy_from_slice(&96u16.to_le_bytes());
        header[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        fs::write(root.join("x86.exe"), &header).unwrap();
        header[86..88].copy_from_slice(&0x2002u16.to_le_bytes());
        fs::write(root.join("x86-dll.exe"), &header).unwrap();
        fs::write(root.join("name-only.exe"), b"not a PE").unwrap();
        let held = HeldPortableDirectory::open_installed_payload(&root).unwrap();
        let candidates = measured_candidates(&held, held.manifest()).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].relative_path, "eligible.EXE");
        assert_eq!(candidates[0].architecture, ApplicationArchitecture::X64);
        assert_eq!(
            candidates[0].sha256,
            held.manifest()
                .entries
                .iter()
                .find(|e| e.relative_path == "eligible.EXE")
                .unwrap()
                .sha256
                .as_deref()
                .unwrap()
        );
        let both = measured_candidates_for_scope(
            &held,
            held.manifest(),
            ExeInstallCaptureScope::MachineProgramFilesX86,
        )
        .unwrap();
        assert_eq!(both.len(), 2);
        assert_eq!(both[0], candidates[0]);
        assert_eq!(both[1].relative_path, "x86.exe");
        assert_eq!(both[1].architecture, ApplicationArchitecture::X86);
        assert_eq!(
            measured_candidates_for_scope(
                &held,
                held.manifest(),
                ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
            )
            .unwrap(),
            candidates
        );
        // The explicit V5 ordinary scope uses the same mixed roster without
        // changing the legacy current-user scope's x64-only behavior.
        assert_eq!(
            measured_candidates_for_scope(
                &held,
                held.manifest(),
                ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
            )
            .unwrap(),
            both
        );
        // The existing installed-use image helper still refuses a measured
        // x86 executable even if passed the wider capture roster directly.
        assert!(hold_reviewed_installed_entry(&held, &both, &root, &both[1]).is_err());
        // A selected path is accepted only as an exact measured x64 candidate.
        let mut changed = candidates[0].clone();
        changed.sha256 = "a".repeat(64);
        assert!(hold_reviewed_installed_entry(&held, &candidates, &root, &changed).is_err());
        let mut changed = candidates[0].clone();
        changed.relative_path = "name-only.exe".into();
        assert!(hold_reviewed_installed_entry(&held, &candidates, &root, &changed).is_err());
        let (entry_parent, image) =
            hold_reviewed_installed_entry(&held, &candidates, &root, &candidates[0]).unwrap();
        // Release every other installed file immediately; only the reviewed
        // executable plus its ordinary ancestor directory handles stay held.
        drop(held);
        assert_eq!(image.observation().sha256, candidates[0].sha256);
        entry_parent.revalidate().unwrap();
        image.revalidate().unwrap();
        assert!(
            OpenOptions::new()
                .write(true)
                .open(root.join("eligible.EXE"))
                .is_err()
        );
        drop(
            OpenOptions::new()
                .write(true)
                .open(root.join("not-exe.bin"))
                .unwrap(),
        );
        drop(image);
        drop(entry_parent);
        fs::remove_dir_all(root).unwrap();
    }
}
