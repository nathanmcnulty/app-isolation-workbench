//! Shared held installed-entry custody and ordinary visible operator use.
//! Machine installation uses a separate ordinary account; reviewed current-
//! user EXE and MSI paths reuse the same actual admitted broker logon.
use crate::{
    GuestMsiExecutionError, HeldApplicationFile, HeldPortableDirectory,
    guest_assessment::{self, Directories, InstalledBroker},
    guest_msi::GuestProcess,
    guest_standard_user::StandardUserSession,
    primary_interactive_user::ordinary_held_process_logon,
};
use aiw_provider_wsb::exe_install_capture::{
    ExeInstallCaptureScope, InstalledExeCandidate, InstalledExeOperatorContract,
    InstalledExeOperatorObservation,
};
use aiw_schema::ApplicationArchitecture;
use std::{
    path::Path,
    time::{Duration, Instant},
};

fn process_error(error: impl std::fmt::Display) -> GuestMsiExecutionError {
    GuestMsiExecutionError::Process(error.to_string())
}
/// Transfer only the selected fresh candidate into a new image/ancestry
/// lease while the complete measured installed roster is still held. This
/// allows ordinary installed-app behavior without retaining an artificial
/// read-only lock across every companion/configuration file.
pub(crate) fn hold_reviewed_installed_entry(
    held: &HeldPortableDirectory,
    candidates: &[InstalledExeCandidate],
    root: &Path,
    selected: &InstalledExeCandidate,
) -> Result<(Directories, HeldApplicationFile), String> {
    hold_reviewed_installed_entry_for_architecture(
        held,
        candidates,
        root,
        selected,
        ApplicationArchitecture::X64,
    )
}

/// Only explicit mixed installed profiles call this with a measured x86
/// selection; historical installed callers remain x64-only.
pub(crate) fn hold_reviewed_installed_entry_for_architecture(
    held: &HeldPortableDirectory,
    candidates: &[InstalledExeCandidate],
    root: &Path,
    selected: &InstalledExeCandidate,
    architecture: ApplicationArchitecture,
) -> Result<(Directories, HeldApplicationFile), String> {
    if !candidates.contains(selected)
        || selected.architecture != architecture
        || !matches!(
            architecture,
            ApplicationArchitecture::X64 | ApplicationArchitecture::X86
        )
    {
        return Err(
            "selected retained candidate is absent or has changed after fresh install".into(),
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
    if guest_assessment::execution_architecture(&header, fact.size_bytes)? != architecture {
        return Err("fresh selected installed image architecture differs from review".into());
    }
    parent.revalidate()?;
    held.revalidate().map_err(|error| error.to_string())?;
    image.revalidate().map_err(|error| error.to_string())?;
    Ok((parent, image))
}

/// Architecture authority is independent of the account/session strategy.
/// Explicit mixed EXE scopes admit measured x86 or x64; legacy EXE/MSI
/// installed contexts remain x64-only. Mixed paths retain the stronger held
/// root settlement requirement even for a measured x64 candidate.
#[derive(Clone, Copy)]
pub(crate) enum InstalledOperatorArchitecturePolicy {
    LegacyX64,
    Measured {
        architecture: ApplicationArchitecture,
        scope: ExeInstallCaptureScope,
    },
}

impl InstalledOperatorArchitecturePolicy {
    pub(crate) fn for_exe_scope(
        scope: ExeInstallCaptureScope,
        selected: ApplicationArchitecture,
    ) -> Result<Self, String> {
        if !scope.supports_installed_operator() {
            return Err("unsupported installed operator scope".into());
        }
        if scope.allows_mixed_pe() {
            if !matches!(
                selected,
                ApplicationArchitecture::X86 | ApplicationArchitecture::X64
            ) {
                return Err("unsupported measured installed executable architecture".into());
            }
            Ok(Self::Measured {
                architecture: selected,
                scope,
            })
        } else if selected == ApplicationArchitecture::X64 {
            Ok(Self::LegacyX64)
        } else {
            Err("legacy installed operator requires x64".into())
        }
    }

    pub(crate) fn architecture(self) -> ApplicationArchitecture {
        match self {
            Self::LegacyX64 => ApplicationArchitecture::X64,
            Self::Measured { architecture, .. } => architecture,
        }
    }

    fn requires_held_root_signal(self) -> bool {
        matches!(self, Self::Measured { .. })
    }

    fn matches_session_strategy(self, same_user: bool) -> bool {
        match self {
            Self::LegacyX64 => true,
            Self::Measured { scope, .. } => {
                matches!(
                    scope,
                    ExeInstallCaptureScope::MachineProgramFilesX86
                        | ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe
                ) && scope.is_current_user() == same_user
            }
        }
    }
}

/// The application runs only as a separate fresh ordinary account with the
/// existing installation ACLs. No machine-file permission grants,
/// elevated retry, copy to portable staging or extra execution path.
pub(crate) fn execute_installed_operator(
    contract: &InstalledExeOperatorContract,
    observation: &mut InstalledExeOperatorObservation,
    parent: &Directories,
    image: &HeldApplicationFile,
    architecture_policy: InstalledOperatorArchitecturePolicy,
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
            architecture_policy,
            agent_session_id,
            agent_user_sid,
        },
        &mut child_unsettled,
    );
    observation.account_cleanup = if !child_unsettled
        || (!architecture_policy.requires_held_root_signal() && observation.job_empty == Some(true))
    {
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

pub(crate) struct InstalledOperatorContext<'a> {
    pub(crate) user: &'a StandardUserSession,
    pub(crate) broker: Option<(&'a mut InstalledBroker, &'a GuestProcess)>,
    pub(crate) installer_authentication_id: Option<&'a str>,
    pub(crate) architecture_policy: InstalledOperatorArchitecturePolicy,
    pub(crate) agent_session_id: u32,
    pub(crate) agent_user_sid: &'a str,
}

/// Same held image/window observer for machine and current-user installed use.
/// Account establishment and teardown stay with the caller, so the current-
/// user route retains one live account across two separately owned jobs.
pub(crate) fn execute_installed_operator_in_session(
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
        architecture_policy,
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
        let architecture = architecture_policy.architecture();
        if !architecture_policy.matches_session_strategy(same_user)
            || contract.selected.architecture != architecture
            || !matches!(
                architecture,
                ApplicationArchitecture::X64 | ApplicationArchitecture::X86
            )
        {
            return Err(
                "installed app architecture or ordinary session profile differs from review".into(),
            );
        }
        let mut check = |handle: &std::os::windows::io::OwnedHandle, auth_id: Option<&str>| {
            if Instant::now() >= deadline {
                return Err(process_error(
                    "installed application window deadline expired before dispatch",
                ));
            }
            guest_assessment::guard_no_impersonation().map_err(process_error)?;
            parent.revalidate().map_err(process_error)?;
            let observed = guest_assessment::observe_operator_process(
                handle,
                image,
                agent_session_id,
                false,
                architecture,
            )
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
        let mut window_wow64_architecture = None;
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
                let at_window = guest_assessment::observe_operator_process(
                    application.held_process(),
                    image,
                    agent_session_id,
                    false,
                    architecture,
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
                window_wow64_architecture = at_window.wow64_architecture;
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
        observation.window_wow64_architecture = if measured.window_observed {
            window_wow64_architecture
        } else {
            None
        };
        observation.exit_code = measured.exit_code;
        observation.job_empty = measured.job_empty;
        if (same_user || architecture_policy.requires_held_root_signal())
            && observation.job_empty == Some(true)
        {
            // A natural exit already proves the held process object signaled.
            // On an error/forced cleanup, independently confirm the exact
            // held root stopped before unloading the ordinary user profile;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_architecture_policy_never_extends_legacy_or_discovery() {
        use ApplicationArchitecture::{X64, X86};
        use ExeInstallCaptureScope::*;
        for scope in [MachineProgramFiles, CurrentUserLocalAppDataPrograms] {
            let policy = InstalledOperatorArchitecturePolicy::for_exe_scope(scope, X64).unwrap();
            assert_eq!(policy.architecture(), X64);
            assert!(!policy.requires_held_root_signal());
            assert!(InstalledOperatorArchitecturePolicy::for_exe_scope(scope, X86).is_err());
        }
        for scope in [
            MachineProgramFilesX86,
            CurrentUserLocalAppDataProgramsMixedPe,
        ] {
            for architecture in [X86, X64] {
                let policy =
                    InstalledOperatorArchitecturePolicy::for_exe_scope(scope, architecture)
                        .unwrap();
                assert_eq!(policy.architecture(), architecture);
                assert!(policy.requires_held_root_signal());
                assert!(policy.matches_session_strategy(scope.is_current_user()));
                assert!(!policy.matches_session_strategy(!scope.is_current_user()));
            }
        }
        for architecture in [X86, X64] {
            assert!(
                InstalledOperatorArchitecturePolicy::for_exe_scope(
                    MachineProgramFilesDiscovery,
                    architecture
                )
                .is_err()
            );
        }
    }
}
