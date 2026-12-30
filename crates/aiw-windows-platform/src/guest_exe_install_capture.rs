//! Explicit machine or current-user EXE capture in the disposable interactive guest.
//! A reviewed argv is passed directly to the held image, not a shell. Captured
//! files are a bounded portable assessment input, not a product or isolation
//! verdict; no captured executable is automatically launched.
use crate::{
    GuestMsiExecutionError, HeldApplicationFile, HeldPortableDirectory,
    guest_assessment::{self, Directories},
    guest_msi::GuestProcess,
    guest_msi_capture::{
        InstalledCaptureAnchor, finish_installed_capture, hold_installed_payload_at,
    },
    guest_standard_user::StandardUserSession,
};
use aiw_probe::{PortableContentEntryKind, PortableContentManifest};
use aiw_provider_wsb::exe_install_capture::{
    ExeInstallCaptureGuestRequest, ExeInstallCaptureObservation, ExeInstallerProcessObservation,
    InstalledExeCandidate,
};
use aiw_schema::ApplicationArchitecture;
use aiw_token::{IntegrityLevel, TokenEvidence, TokenType};
use std::{
    fs::{self, File, OpenOptions},
    os::windows::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, Instant},
};
use windows::Win32::{
    Storage::FileSystem::{
        FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    },
    System::Threading::{GetCurrentProcess, GetCurrentProcessId},
};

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

/// Read and identify the same staged image and verify the measured fresh user
/// cannot create sibling files/directories. No write or create is attempted.
fn verify_standard_user_stage(
    user: &StandardUserSession,
    installer: &HeldApplicationFile,
) -> Result<(), String> {
    user.impersonate(|| {
        let image = File::open(INSTALLER).map_err(process_error)?;
        if crate::workspace::file_identity(&image).map_err(process_error)?
            != installer.observation().identity
        {
            return Err(process_error("ordinary installer image identity differs"));
        }
        for access in [FILE_ADD_FILE.0, FILE_ADD_SUBDIRECTORY.0] {
            match OpenOptions::new()
                .access_mode(access)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                .open(STAGING)
            {
                Err(error) if error.raw_os_error() == Some(5) => (),
                Err(error) => {
                    return Err(process_error(format!(
                        "ordinary stage access denial unmeasured: {error}"
                    )));
                }
                Ok(_) => {
                    return Err(process_error(
                        "ordinary installer has unexpected staging-directory create access",
                    ));
                }
            }
        }
        Ok(())
    })
    .map_err(|error| error.to_string())?;
    guest_assessment::guard_no_impersonation()
}

/// Classify every captured .exe using the same bounded AMD64 PE parser used by
/// the existing portable executor. File suffix alone never admits a candidate.
fn measured_candidates(
    held: &HeldPortableDirectory,
    manifest: &PortableContentManifest,
) -> Result<Vec<InstalledExeCandidate>, String> {
    held.revalidate().map_err(|e| e.to_string())?;
    let mut candidates = Vec::new();
    for object in held.copy_plan() {
        if object.kind() != PortableContentEntryKind::File
            || !Path::new(object.relative_path())
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            continue;
        }
        let header = object.read_execution_header().map_err(|e| e.to_string())?;
        if guest_assessment::pe_machine(&header, object.size_bytes()).is_err() {
            continue;
        }
        let entry = manifest
            .entries
            .iter()
            .find(|e| {
                e.relative_path == object.relative_path()
                    && e.kind == PortableContentEntryKind::File
                    && e.size_bytes == object.size_bytes()
            })
            .ok_or("measured executable absent from captured manifest")?;
        candidates.push(InstalledExeCandidate {
            relative_path: entry.relative_path.clone(),
            sha256: entry
                .sha256
                .clone()
                .ok_or("measured executable hash absent")?,
            size_bytes: entry.size_bytes,
            architecture: ApplicationArchitecture::X64,
        });
    }
    held.revalidate().map_err(|e| e.to_string())?;
    candidates.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(candidates)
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
        guest_assessment::pe_machine(&header, capture.installer_size_bytes)?;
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
        let result = (|| -> Result<(), String> {
            let context = user.as_ref().map(StandardUserSession::context);
            let (anchor, user_anchor_hold) = if let Some(user) = user.as_ref() {
                user.context().validate()?;
                if user.context().user_sid == agent.user_sid {
                    return Err(
                        "fresh ordinary account SID matches the elevated guest agent".into(),
                    );
                }
                guest_assessment::grant_exe_capture_installer_resources(user.context())?;
                verify_standard_user_stage(user, &installer)?;
                staging.revalidate()?;
                installer.revalidate().map_err(|e| e.to_string())?;
                // Retain the measured existing profile ancestry with no delete
                // sharing, but allow normal creation within LocalAppData. The
                // installer cannot substitute a different anchor by renaming it.
                (
                    InstalledCaptureAnchor::CurrentUserPrograms(user.local_app_data()),
                    Some(Directories::hold(user.local_app_data())?),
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
            let check = |handle: &std::os::windows::io::OwnedHandle| {
                guest_assessment::guard_no_impersonation().map_err(process_error)?;
                if Instant::now() >= deadline {
                    return Err(process_error("installer launch deadline elapsed"));
                }
                let observed = guest_assessment::observe_held_process(
                    handle,
                    &installer,
                    agent_session_id,
                    false,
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
                };
                measured
                    .validate_for_with_context(capture, context)
                    .map_err(process_error)?;
                // Check again at the suspended dispatch boundary, immediately
                // before the exact reviewed image can execute.
                report.root_absent_before = false;
                if let Some(hold) = &user_anchor_hold {
                    hold.revalidate().map_err(process_error)?;
                }
                anchor.require_absent(&capture.root_relative_path)?;
                report.root_absent_before = true;
                if Instant::now() >= deadline {
                    return Err(process_error(
                        "installer launch deadline elapsed before resume",
                    ));
                }
                report.process = Some(measured);
                Ok(())
            };
            launch_unsettled = true;
            let (child, standard_token) = if let Some(user) = user.as_ref() {
                let (child, token) = GuestProcess::start_standard_user_checked(
                    INSTALLER,
                    &capture.arguments,
                    user,
                    check,
                )
                .map_err(|e| e.to_string())?;
                (child, Some(token))
            } else {
                (
                    GuestProcess::start_checked(INSTALLER, &capture.arguments, check)
                        .map_err(|e| e.to_string())?,
                    None,
                )
            };
            if let Some(token) = standard_token {
                if !report.process.as_ref().is_some_and(|observed| {
                    observed.token == token && observed.process_id == child.process_id()
                }) {
                    let cleanup = child.cleanup();
                    report.job_empty = observed_job_empty(&child, &cleanup);
                    launch_unsettled = cleanup.is_err();
                    return Err(
                        "launched ordinary installer differs from held pre-resume observation"
                            .into(),
                    );
                }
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
            if let Some(hold) = &user_anchor_hold {
                hold.revalidate()?;
            }
            let (held, manifest) = hold_installed_payload_at(anchor, &capture.root_relative_path)
                .map_err(|e| e.to_string())?;
            let candidates = measured_candidates(&held, &manifest)?;
            report.candidate_scan_complete = true;
            if candidates.is_empty() {
                return Err("captured subtree has no measured x64 executable candidates".into());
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
            if let Some(hold) = &user_anchor_hold {
                hold.revalidate()?;
            }
            report.captured_payload = Some(payload);
            report.candidates = candidates;
            archive = Some(held_archive);
            Ok(())
        })();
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
    #[test]
    fn only_measured_x64_executable_headers_are_candidates() {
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
        fs::write(root.join("x86.exe"), &header).unwrap();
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
        drop(held);
        fs::remove_dir_all(root).unwrap();
    }
}
