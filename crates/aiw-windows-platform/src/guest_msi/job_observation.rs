//! Bounded, best-effort samples of non-root members of the already-owned job.
//! No new launch or process-control authority, no path reopen, no claim about
//! parentage, short-lived processes or processes outside this exact job.
use super::{GuestProcess, MAX_DIAGNOSTIC_JOB_PIDS, raw_handle};
use aiw_provider_wsb::job_observation::{
    MAX_JOB_MEMBER_SAMPLE_ATTEMPTS, MAX_JOB_MEMBER_SLOTS_PER_SAMPLE, MAX_SAMPLED_JOB_MEMBERS,
    SAMPLED_JOB_MEMBERS_SCHEMA, SampledJobMember, SampledJobMembers, SampledJobToken,
};
use std::{
    os::windows::io::{AsHandle, FromRawHandle, OwnedHandle},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, FILETIME, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{GetTokenInformation, TOKEN_QUERY, TokenSessionId},
        System::{
            JobObjects::IsProcessInJob,
            RemoteDesktop::ProcessIdToSessionId,
            Threading::{
                GetProcessId, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
                WaitForSingleObject,
            },
        },
    },
    core::{BOOL, HRESULT, PWSTR},
};

const INTERVAL: Duration = Duration::from_secs(1);
// Leave the native root/window wait meaningful near its reviewed deadline.
// The local API calls are synchronous; stop issuing them after this slice.
const SAMPLE_SLICE: Duration = Duration::from_millis(100);

pub(crate) struct JobMemberSampler {
    started: Instant,
    latest: Option<Instant>,
    budget: Duration,
    summary: SampledJobMembers,
}

impl JobMemberSampler {
    pub(crate) fn new(seconds: u32) -> Self {
        Self {
            started: Instant::now(),
            latest: None,
            budget: Duration::from_secs(seconds.into()),
            summary: SampledJobMembers {
                schema_version: SAMPLED_JOB_MEMBERS_SCHEMA.into(),
                attempted_samples: 0,
                completed_samples: 0,
                truncated_samples: 0,
                sampling_budget_exhausted: false,
                member_attempts: 0,
                unavailable_member_samples: 0,
                disappeared_member_samples: 0,
                omitted_member_samples: 0,
                skipped_known_member_slots: 0,
                elapsed_ms: 0,
                members: vec![],
            },
        }
    }

    /// Sample only on existing wait ticks; never extend the operator deadline.
    /// Expensive path/hash/ACL inspection is intentionally not part of this.
    pub(crate) fn observe(&mut self, application: &GuestProcess, deadline: Instant) {
        let now = Instant::now();
        if deadline.saturating_duration_since(now) < SAMPLE_SLICE
            || self
                .latest
                .is_some_and(|last| now.duration_since(last) < INTERVAL)
            || unsafe { WaitForSingleObject(raw_handle(application.held_process()), 0) }
                != WAIT_TIMEOUT
        {
            return;
        }
        let elapsed = now.duration_since(self.started);
        if elapsed >= self.budget
            || self.summary.attempted_samples >= MAX_JOB_MEMBER_SAMPLE_ATTEMPTS
        {
            self.summary.sampling_budget_exhausted = true;
            return;
        }
        self.latest = Some(now);
        let sample_deadline = now + SAMPLE_SLICE;
        self.summary.attempted_samples += 1;
        let at_ms = elapsed.as_millis() as u32;
        self.summary.elapsed_ms = at_ms;
        let list = match application.job.member_pid_list() {
            Ok(list) => list,
            Err(error) => {
                // No partial data is consumed from a failed native query.
                if error.code() == HRESULT::from_win32(ERROR_MORE_DATA.0) {
                    self.summary.truncated_samples += 1;
                }
                return;
            }
        };
        if list.returned as usize > MAX_DIAGNOSTIC_JOB_PIDS || list.returned > list.assigned {
            self.summary.truncated_samples += 1;
            return;
        }
        let mut pids = list.pids[..list.returned as usize].to_vec();
        pids.sort_unstable();
        if pids.windows(2).any(|pair| pair[0] == pair[1]) {
            return;
        }
        self.summary.completed_samples += 1;
        // The retained target process object, including its PID lifetime,
        // remains held throughout the wait. The ordinary restricted launcher
        // already exited before this application object was returned.
        pids.retain(|pid| *pid != application.process_id() as usize);
        let mut truncated = list.assigned > list.returned;
        let limit = MAX_JOB_MEMBER_SLOTS_PER_SAMPLE as usize;
        for (index, pid) in pids.iter().enumerate() {
            if index >= limit
                || Instant::now() >= sample_deadline
                || self.started.elapsed() >= self.budget
                || unsafe { WaitForSingleObject(raw_handle(application.held_process()), 0) }
                    != WAIT_TIMEOUT
            {
                self.summary.skipped_known_member_slots += (pids.len() - index) as u32;
                truncated = true;
                break;
            }
            self.summary.member_attempts += 1;
            let Ok(pid) = u32::try_from(*pid) else {
                self.summary.unavailable_member_samples += 1;
                continue;
            };
            match observe_member(application.job.raw(), pid, at_ms) {
                Ok(member) => {
                    if !self.retain(member) {
                        self.summary.omitted_member_samples += 1;
                        truncated = true;
                    }
                }
                Err(MemberGap::Unavailable) => self.summary.unavailable_member_samples += 1,
                Err(MemberGap::Disappeared) => self.summary.disappeared_member_samples += 1,
            }
        }
        if truncated {
            self.summary.truncated_samples += 1;
        }
    }

    fn retain(&mut self, member: SampledJobMember) -> bool {
        if let Some(prior) = self.summary.members.iter_mut().find(|prior| {
            prior.process_id == member.process_id
                && prior.creation_time_100ns == member.creation_time_100ns
        }) {
            prior.observations_changed |= prior.image_name != member.image_name
                || prior.process_session_id != member.process_session_id
                || prior.token_session_id != member.token_session_id
                || prior.token != member.token;
            // Present the latest actual observation, not a fabricated union of
            // measurements from different times or token states.
            prior.image_name = member.image_name;
            prior.process_session_id = member.process_session_id;
            prior.token_session_id = member.token_session_id;
            prior.token = member.token;
            prior.last_sample_ms = member.last_sample_ms;
            prior.sample_count += 1;
            return true;
        }
        if self.summary.members.len() >= MAX_SAMPLED_JOB_MEMBERS {
            return false;
        }
        self.summary.members.push(member);
        true
    }

    pub(crate) fn finish(mut self) -> Option<SampledJobMembers> {
        if self.summary.attempted_samples == 0 {
            return None;
        }
        self.summary.members.sort_by_key(|member| {
            (
                member.process_id,
                member
                    .creation_time_100ns
                    .parse::<u64>()
                    .unwrap_or_default(),
            )
        });
        Some(self.summary)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MemberGap {
    Unavailable,
    Disappeared,
}

fn live_job_member(job: HANDLE, process: HANDLE) -> Result<(), MemberGap> {
    // A signaled retained process is already known gone, even if Windows can
    // no longer answer a subsequent job-membership query for it.
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_TIMEOUT => {}
        WAIT_OBJECT_0 => return Err(MemberGap::Disappeared),
        _ => return Err(MemberGap::Unavailable),
    }
    let mut belongs = BOOL(0);
    if unsafe { IsProcessInJob(process, Some(job), &mut belongs) }.is_err() {
        return Err(MemberGap::Unavailable);
    }
    if !belongs.as_bool() {
        // A bare enumerated PID may already have exited or been reused. Never
        // read unrelated token/image data as if it belonged to this job.
        return Err(MemberGap::Disappeared);
    }
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_TIMEOUT => Ok(()),
        WAIT_OBJECT_0 => Err(MemberGap::Disappeared),
        _ => Err(MemberGap::Unavailable),
    }
}

fn observe_member(job: HANDLE, pid: u32, elapsed_ms: u32) -> Result<SampledJobMember, MemberGap> {
    if pid == 0 {
        return Err(MemberGap::Unavailable);
    }
    let process = match unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    } {
        Ok(handle) => unsafe { OwnedHandle::from_raw_handle(handle.0) },
        Err(error) if error.code() == HRESULT::from_win32(ERROR_INVALID_PARAMETER.0) => {
            return Err(MemberGap::Disappeared);
        }
        Err(_) => return Err(MemberGap::Unavailable),
    };
    let handle = raw_handle(&process);
    if unsafe { GetProcessId(handle) } != pid {
        return Err(MemberGap::Unavailable);
    }
    live_job_member(job, handle)?;
    let (mut birth, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe { GetProcessTimes(handle, &mut birth, &mut exit, &mut kernel, &mut user) }.is_err() {
        return Err(live_job_member(job, handle)
            .err()
            .unwrap_or(MemberGap::Unavailable));
    }
    let birth = (u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime);
    if birth == 0 {
        return Err(MemberGap::Unavailable);
    }
    // A discovered process may not have the root's expected account/session,
    // token type or isolation. Measure rather than impose those values.
    let image_name = reported_image_leaf(handle);
    let mut session = 0;
    let process_session_id = unsafe { ProcessIdToSessionId(pid, &mut session) }
        .is_ok()
        .then_some(session);
    let token_session_id = token_session(handle);
    let token = aiw_token::collect_process_token(process.as_handle())
        .ok()
        .filter(|token| token.process_id == pid)
        .and_then(|token| SampledJobToken::from_evidence(&token));
    live_job_member(job, handle)?;
    Ok(SampledJobMember {
        process_id: pid,
        creation_time_100ns: birth.to_string(),
        image_name,
        process_session_id,
        token_session_id,
        token,
        first_sample_ms: elapsed_ms,
        last_sample_ms: elapsed_ms,
        sample_count: 1,
        observations_changed: false,
    })
}

fn reported_image_leaf(process: HANDLE) -> Option<String> {
    let mut path = vec![0u16; 32768];
    let mut length = path.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(path.as_mut_ptr()),
            &mut length,
        )
    }
    .ok()?;
    let name = String::from_utf16(path.get(..length as usize)?).ok()?;
    let leaf = name.rsplit(['\\', '/']).next()?;
    // No full path, lossy/truncated name, command line, file reopen or hash.
    if leaf.is_empty()
        || leaf.len() > 256
        || matches!(leaf, "." | "..")
        || leaf.contains(['\\', '/', ':'])
        || leaf.chars().any(char::is_control)
    {
        return None;
    }
    Some(leaf.to_owned())
}

fn token_session(process: HANDLE) -> Option<u32> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut session = 0u32;
    let mut returned = 0;
    unsafe {
        GetTokenInformation(
            raw_handle(&token),
            TokenSessionId,
            Some((&mut session as *mut u32).cast()),
            std::mem::size_of::<u32>() as u32,
            &mut returned,
        )
    }
    .ok()?;
    (returned == std::mem::size_of::<u32>() as u32).then_some(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_msi::{
        PRIMARY_CONTROL_ARGUMENTS, PRIMARY_CONTROL_IMAGE, ScenarioJob,
        terminate_unassigned_process, verify_suspended_process_exit, wide,
    };
    use windows::{
        Win32::System::{
            JobObjects::AssignProcessToJobObject,
            Threading::{
                CREATE_SUSPENDED, CreateProcessW, GetCurrentProcessId, PROCESS_INFORMATION,
                STARTUPINFOW, TerminateProcess,
            },
        },
        core::PCWSTR,
    };

    fn suspended_control(job: &ScenarioJob) -> (OwnedHandle, OwnedHandle, u32, u32) {
        let image = wide(PRIMARY_CONTROL_IMAGE).unwrap();
        let arguments = aiw_windows_command_line::join_arguments(
            std::iter::once(PRIMARY_CONTROL_IMAGE).chain(PRIMARY_CONTROL_ARGUMENTS),
        );
        let mut command = wide(&arguments).unwrap();
        let mut information = PROCESS_INFORMATION::default();
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        unsafe {
            CreateProcessW(
                PCWSTR(image.as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_SUSPENDED,
                None,
                PCWSTR::null(),
                &startup,
                &mut information,
            )
        }
        .unwrap();
        let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess.0) };
        let thread = unsafe { OwnedHandle::from_raw_handle(information.hThread.0) };
        if let Err(error) = unsafe { AssignProcessToJobObject(job.raw(), raw_handle(&process)) } {
            let _ = terminate_unassigned_process(&process);
            panic!("assign suspended inert fixture: {error}");
        }
        (
            process,
            thread,
            information.dwProcessId,
            information.dwThreadId,
        )
    }

    #[test]
    fn sampled_job_members_measures_only_held_live_owned_members() {
        let job = ScenarioJob::create().unwrap();
        let (root, initial_thread, process_id, initial_thread_id) = suspended_control(&job);
        let (child, _child_thread, child_pid, _) = suspended_control(&job);
        let application = GuestProcess {
            job,
            process: root,
            process_id,
            initial_thread_id,
            initial_thread,
        };
        // The native fixture has never resumed either process. Both are real
        // process/token/session objects; only one belongs to the sample roster.
        let mut sampler = JobMemberSampler::new(30);
        sampler.observe(&application, Instant::now() + Duration::from_secs(3));
        let summary = sampler.finish().unwrap();
        assert_eq!(summary.attempted_samples, 1);
        assert_eq!(summary.completed_samples, 1);
        assert_eq!(summary.member_attempts, 1);
        assert_eq!(summary.members.len(), 1);
        let measured = &summary.members[0];
        assert_eq!(measured.process_id, child_pid);
        assert_ne!(measured.process_id, process_id);
        assert!(measured.creation_time_100ns.parse::<u64>().unwrap() > 0);
        assert!(
            measured
                .image_name
                .as_deref()
                .is_some_and(|leaf| leaf.eq_ignore_ascii_case("cmd.exe"))
        );
        let exact = aiw_token::collect_process_token(child.as_handle()).unwrap();
        assert_eq!(measured.token, SampledJobToken::from_evidence(&exact));
        assert_eq!(measured.token_session_id, token_session(raw_handle(&child)));
        assert_eq!(measured.sample_count, 1);
        // A real unrelated process is refused even when its PID is accessible.
        assert_eq!(
            observe_member(application.job.raw(), unsafe { GetCurrentProcessId() }, 123),
            Err(MemberGap::Disappeared)
        );
        // A formerly assigned process may be gone at observation time. Never
        // reinterpret the missing member as a successful ordinary token.
        unsafe { TerminateProcess(raw_handle(&child), 1) }.unwrap();
        verify_suspended_process_exit(&child).unwrap();
        assert_eq!(
            live_job_member(application.job.raw(), raw_handle(&child)),
            Err(MemberGap::Disappeared)
        );
        assert!(observe_member(application.job.raw(), child_pid, 456).is_err());
        application.cleanup().unwrap();
        verify_suspended_process_exit(application.held_process()).unwrap();
    }

    #[test]
    fn sampled_job_members_keeps_distinct_lifetimes_and_latest_measurement() {
        let mut sampler = JobMemberSampler::new(30);
        let member = SampledJobMember {
            process_id: 5,
            creation_time_100ns: "10".into(),
            image_name: None,
            process_session_id: Some(1),
            token_session_id: None,
            token: None,
            first_sample_ms: 0,
            last_sample_ms: 0,
            sample_count: 1,
            observations_changed: false,
        };
        assert!(sampler.retain(member.clone()));
        let mut changed = member.clone();
        changed.image_name = Some("control.exe".into());
        changed.first_sample_ms = 1000;
        changed.last_sample_ms = 1000;
        assert!(sampler.retain(changed));
        let mut reused = member.clone();
        reused.creation_time_100ns = "20".into();
        assert!(sampler.retain(reused));
        assert_eq!(sampler.summary.members.len(), 2);
        assert_eq!(sampler.summary.members[0].sample_count, 2);
        assert!(sampler.summary.members[0].observations_changed);
        assert_eq!(
            sampler.summary.members[0].image_name.as_deref(),
            Some("control.exe")
        );
        for pid in 6..(MAX_SAMPLED_JOB_MEMBERS as u32 + 4) {
            let mut additional = member.clone();
            additional.process_id = pid;
            assert!(sampler.retain(additional));
        }
        assert_eq!(sampler.summary.members.len(), MAX_SAMPLED_JOB_MEMBERS);
        let mut over = member;
        over.process_id = 500;
        assert!(!sampler.retain(over));
    }
}
