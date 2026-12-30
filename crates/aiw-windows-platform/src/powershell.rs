//! Read-only machine runtime proof. No PATH, alias or caller supplied image.
use crate::HeldApplicationFile;
use aiw_probe::powershell::{
    POWERSHELL_EXECUTABLE, POWERSHELL_RUNTIME_GUARD, POWERSHELL_RUNTIME_OBSERVATION,
    PowerShellRuntimeIdentity,
};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

mod package;
pub use package::PackagePowerShellOperation;

pub struct HeldPowerShell {
    _directory: File,
    image: HeldApplicationFile,
    engine: HeldApplicationFile,
    pub identity: PowerShellRuntimeIdentity,
}
impl HeldPowerShell {
    pub fn observe() -> Result<Self, Box<dyn std::error::Error>> {
        let directory = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x02200000)
            .open(aiw_probe::powershell::POWERSHELL_PSHOME)?;
        if !directory.metadata()?.is_dir() || directory.metadata()?.file_attributes() & 0x400 != 0 {
            return Err("Non-reparse machine PowerShell directory required".into());
        }
        let image = HeldApplicationFile::open_bounded(
            std::path::Path::new(POWERSHELL_EXECUTABLE),
            128 * 1024 * 1024,
        )?;
        if !image
            .observation()
            .canonical_path
            .trim_start_matches(r"\\?\")
            .eq_ignore_ascii_case(POWERSHELL_EXECUTABLE)
        {
            return Err("Machine PowerShell canonical image path differs".into());
        }
        let command = format!("{POWERSHELL_RUNTIME_GUARD}\n{POWERSHELL_RUNTIME_OBSERVATION}");
        let bytes = capture_fixed_observation(&command)?;
        let identity: PowerShellRuntimeIdentity = serde_json::from_slice(&bytes)?;
        identity.validate_execution()?;
        let engine = HeldApplicationFile::open_bounded(
            std::path::Path::new(aiw_probe::powershell::POWERSHELL_ENGINE),
            128 * 1024 * 1024,
        )?;
        if !engine
            .observation()
            .canonical_path
            .trim_start_matches(r"\\?\")
            .eq_ignore_ascii_case(aiw_probe::powershell::POWERSHELL_ENGINE)
            || engine.observation().sha256
                != identity
                    .engine
                    .as_ref()
                    .ok_or("Engine identity missing")?
                    .assembly_sha256
        {
            return Err("Observed loaded engine differs from held machine engine".into());
        }
        image.revalidate()?;
        if image.observation().sha256 != identity.executable_sha256 {
            return Err("Observed PowerShell image differs from held image".into());
        }
        Ok(Self {
            _directory: directory,
            image,
            engine,
            identity,
        })
    }
    pub fn revalidate(&self) -> Result<(), Box<dyn std::error::Error>> {
        self.image.revalidate()?;
        self.engine.revalidate()?;
        Ok(())
    }
}
// The fixed runtime observation, lifecycle worker and controller package
// operations deliberately have different budgets. Controller package contents
// can be large; retain its existing unbounded duration/output behavior rather
// than apply the small worker receipt cap to a valid package review.
#[derive(Clone, Copy)]
enum CaptureProfile {
    RuntimeObservation,
    LifecycleWorker { operator_seconds: Option<u32> },
    ControllerPackage,
}

#[derive(Clone, Copy)]
struct CapturePolicy {
    deadline: Option<Duration>,
    stream_limit: Option<usize>,
    poll: Duration,
    pipe_grace: Duration,
    timeout_message: &'static str,
}

impl CaptureProfile {
    fn policy(self) -> CapturePolicy {
        match self {
            Self::RuntimeObservation => CapturePolicy {
                deadline: Some(Duration::from_secs(45)),
                stream_limit: Some(64 * 1024),
                poll: Duration::from_millis(25),
                pipe_grace: Duration::from_secs(1),
                timeout_message: "PowerShell runtime proof exceeded 45 seconds",
            },
            Self::LifecycleWorker { operator_seconds } => CapturePolicy {
                // Preserve the basic deadline. Only an explicit validated
                // operator task adds the window wait and reviewed use time.
                deadline: Some(Duration::from_secs(
                    300 + operator_seconds.map_or(0, |seconds| {
                        u64::from(seconds) + u64::from(aiw_probe::SIGNED_MSIX_WINDOW_WAIT_SECONDS)
                    }),
                )),
                stream_limit: Some(256 * 1024),
                poll: Duration::from_millis(50),
                pipe_grace: Duration::from_secs(2),
                timeout_message: "Worker deadline reached; inspect the started record and exact registration before retrying",
            },
            Self::ControllerPackage => CapturePolicy {
                deadline: None,
                stream_limit: None,
                poll: Duration::from_millis(50),
                // After the direct process exits, allow its concurrently drained
                // streams to finish, but not an inherited pipe to hang Workbench.
                pipe_grace: Duration::from_secs(10),
                timeout_message: "Controller package process did not exit",
            },
        }
    }
}

fn machine_command(program: &str) -> Command {
    let mut command = Command::new(POWERSHELL_EXECUTABLE);
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        program,
    ]);
    command
}

fn capture_stream(
    reader: impl Read + Send + 'static,
    limit: Option<usize>,
) -> std::io::Result<std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let read = match limit {
            Some(limit) => reader.take((limit + 1) as u64).read_to_end(&mut bytes),
            None => {
                let mut reader = reader;
                reader.read_to_end(&mut bytes)
            }
        };
        let _ = sender.send(read.map(|_| bytes));
    })?;
    Ok(receiver)
}

fn receive_pipe<T>(
    receiver: std::sync::mpsc::Receiver<std::io::Result<T>>,
    deadline: Instant,
    name: &str,
) -> std::io::Result<T> {
    receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|error| {
            std::io::Error::new(
                match error {
                    std::sync::mpsc::RecvTimeoutError::Timeout => std::io::ErrorKind::TimedOut,
                    std::sync::mpsc::RecvTimeoutError::Disconnected => {
                        std::io::ErrorKind::BrokenPipe
                    }
                },
                format!("PowerShell {name} pipe did not finish: {error}"),
            )
        })?
}

/// One private transport for the fixed callers. Only the direct child we
/// started is killed/reaped on a failed wait or capture; no process-tree claim.
fn capture_process(
    command: &mut Command,
    input: Option<Vec<u8>>,
    policy: CapturePolicy,
) -> std::io::Result<std::process::Output> {
    use std::io::Write;
    let mut child = command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = (|| {
        // Read both pipes while writing JSON, which can exceed pipe capacity.
        let stdout = capture_stream(
            child
                .stdout
                .take()
                .ok_or_else(|| std::io::Error::other("Missing PowerShell stdout"))?,
            policy.stream_limit,
        )?;
        let stderr = capture_stream(
            child
                .stderr
                .take()
                .ok_or_else(|| std::io::Error::other("Missing PowerShell stderr"))?,
            policy.stream_limit,
        )?;
        let writer = if let Some(input) = input {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| std::io::Error::other("Missing PowerShell stdin"))?;
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::Builder::new().spawn(move || {
                let result = stdin.write_all(&input);
                drop(stdin);
                let _ = sender.send(result);
            })?;
            Some(receiver)
        } else {
            None
        };
        let status = if let Some(limit) = policy.deadline {
            let start = Instant::now();
            loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if start.elapsed() >= limit {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        policy.timeout_message,
                    ));
                }
                std::thread::sleep(policy.poll);
            }
        } else {
            // The controller retains its prior wait semantics; both reader
            // threads and the input writer are active while it waits.
            child.wait()?
        };
        // Process exit alone is not EOF: a descendant can inherit these
        // handles. All three pipe completions share one post-exit deadline.
        let deadline = Instant::now() + policy.pipe_grace;
        let stdout = receive_pipe(stdout, deadline, "stdout")?;
        let stderr = receive_pipe(stderr, deadline, "stderr")?;
        if let Some(writer) = writer {
            let written = receive_pipe(writer, deadline, "stdin");
            if status.success() {
                written?;
            }
        }
        if let Some(limit) = policy.stream_limit
            && (stdout.len() > limit || stderr.len() > limit)
        {
            return Err(std::io::Error::other(format!(
                "PowerShell output exceeded {limit}-byte stream bound"
            )));
        }
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    })();
    if result.is_err() && !child.try_wait().is_ok_and(|status| status.is_some()) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

/// Read-only observation, before the runtime engine can be held and compared.
fn capture_fixed_observation(command: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let outcome = capture_process(
        &mut machine_command(command),
        None,
        CaptureProfile::RuntimeObservation.policy(),
    )?;
    if !outcome.status.success() {
        return Err(format!(
            "Native PowerShell runtime proof failed: {}",
            String::from_utf8_lossy(&outcome.stderr)
        )
        .into());
    }
    Ok(outcome.stdout)
}

/// Only the lifecycle worker calls this after creating and verifying its fixed
/// compiled script. Both script handles remain alive at the caller through
/// capture, result validation and independently verified cleanup.
pub(crate) fn capture_lifecycle_worker(
    script: &crate::signed_msix_lifecycle::VerifiedLifecycleScript,
    input: Vec<u8>,
    operator_use: Option<&aiw_probe::SignedMsixOperatorUse>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if let Some(operator) = operator_use {
        operator.validate()?;
    }
    let runtime = HeldPowerShell::observe()?;
    script.revalidate()?;
    runtime.revalidate()?;
    let mut command = Command::new(POWERSHELL_EXECUTABLE);
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(script.path());
    let outcome = capture_process(
        &mut command,
        Some(input),
        CaptureProfile::LifecycleWorker {
            operator_seconds: operator_use.map(|operator| operator.timeout_seconds),
        }
        .policy(),
    )?;
    if !outcome.status.success() {
        return Err(format!(
            "Lifecycle worker did not return a bounded result: {}",
            String::from_utf8_lossy(&outcome.stderr)
        )
        .into());
    }
    runtime.revalidate()?;
    Ok(serde_json::from_slice(&outcome.stdout)?)
}

/// Return the actual Windows-reported system identity. The worker and
/// controller both use this read-only observation; no enrollment or install.
pub fn observe_msix_worker_id() -> Result<String, Box<dyn std::error::Error>> {
    let runtime = HeldPowerShell::observe()?;
    let command = format!(
        "{POWERSHELL_RUNTIME_GUARD}\n(Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop).UUID | ConvertTo-Json -Compress"
    );
    let value: String = serde_json::from_slice(&capture_fixed_observation(&command)?)?;
    runtime.revalidate()?;
    Ok(aiw_probe::normalize_msix_worker_id(&value)?)
}

pub fn observe_machine_powershell() -> Result<HeldPowerShell, Box<dyn std::error::Error>> {
    HeldPowerShell::observe()
}

/// Hold exactly the compile-time worker source. Reusable by the historical
/// staged worker and the generic lifecycle's create-new materialization.
pub(crate) const COMPILED_SCRIPT_LIMIT: u64 = 128 * 1024;
pub(crate) fn hold_compiled_script(
    path: &std::path::Path,
    expected: &[u8],
) -> Result<HeldApplicationFile, Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    if expected.len() as u64 > COMPILED_SCRIPT_LIMIT {
        return Err("Compiled worker source exceeds fixed source bound".into());
    }
    let held = HeldApplicationFile::open_bounded(path, COMPILED_SCRIPT_LIMIT)?;
    if held.observation().sha256 != hex::encode(Sha256::digest(expected)) {
        return Err("Compiled worker script identity differs".into());
    }
    held.revalidate()?;
    Ok(held)
}

/// Owned fragments retain their standalone requirements. Assembled files have
/// one entry-point requirement block: duplicate PSEdition directives are errors.
pub(crate) fn compiled_script_entry(source: &str) -> String {
    let body = source
        .lines()
        .filter(|line| {
            !line
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("#requires ")
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!("#Requires -Version 7.6\n#Requires -PSEdition Core\n{body}\n")
}

#[cfg(test)]
pub(crate) fn test_executable() -> std::path::PathBuf {
    let path = std::env::var_os("AIW_TEST_PWSH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| POWERSHELL_EXECUTABLE.into());
    assert!(
        path.is_absolute()
            && path
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("pwsh.exe")),
        "Inert tests require an explicitly selected absolute pwsh.exe"
    );
    path
}

/// Serialized inert PowerShell checks. This override is never used by execution.
#[cfg(test)]
static INERT_TEST_STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn inert_test_output(command: &mut Command) -> std::io::Result<std::process::Output> {
    let _startup = INERT_TEST_STARTUP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let executable = test_executable();
    if command.get_program() != executable.as_os_str() {
        return Err(std::io::Error::other(
            "Inert PowerShell test executable differs from explicit selection",
        ));
    }
    let mut proof = Command::new(&executable);
    proof.args(["-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';if($PSVersionTable.PSEdition -cne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.ToString() -match '-' -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -cne 'X64'){throw 'Inert tests require stable x64 Core 7.6+'}"]);
    let identity = bounded_test_output(&mut proof, Duration::from_secs(60), "runtime-proof")?;
    if !identity.status.success() {
        return Err(std::io::Error::other(format!(
            "Inert runtime proof failed: {}",
            String::from_utf8_lossy(&identity.stderr)
        )));
    }
    bounded_test_output(command, Duration::from_secs(60), "inert-test")
}

#[cfg(test)]
fn bounded_test_output(
    command: &mut Command,
    timeout: Duration,
    phase: &str,
) -> std::io::Result<std::process::Output> {
    let description = format!("{command:?}");
    let started = Instant::now();
    let policy = CapturePolicy {
        deadline: Some(timeout),
        stream_limit: Some(1024 * 1024),
        poll: Duration::from_millis(20),
        pipe_grace: Duration::from_secs(1),
        timeout_message: "Inert PowerShell process exceeded test deadline",
    };
    capture_process(command, None, policy).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "PowerShell {phase} failed after {:?}: {description}; {error}",
                started.elapsed()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_capture_profiles_keep_their_distinct_budgets() {
        let observation = CaptureProfile::RuntimeObservation.policy();
        assert_eq!(observation.deadline, Some(Duration::from_secs(45)));
        assert_eq!(observation.stream_limit, Some(64 * 1024));
        let worker = CaptureProfile::LifecycleWorker {
            operator_seconds: None,
        }
        .policy();
        assert_eq!(worker.deadline, Some(Duration::from_secs(300)));
        assert_eq!(worker.stream_limit, Some(256 * 1024));
        let operator = CaptureProfile::LifecycleWorker {
            operator_seconds: Some(600),
        }
        .policy();
        assert_eq!(operator.deadline, Some(Duration::from_secs(930)));
        assert_eq!(operator.stream_limit, worker.stream_limit);
        let controller = CaptureProfile::ControllerPackage.policy();
        assert_eq!(controller.deadline, None);
        assert_eq!(controller.stream_limit, None);
        assert!(controller.pipe_grace >= worker.pipe_grace);
    }

    #[test]
    fn capture_transfers_large_json_and_both_streams_without_truncation() {
        let _startup = INERT_TEST_STARTUP
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let input =
            serde_json::to_vec(&serde_json::json!({"body": "a".repeat(384 * 1024)})).unwrap();
        // A legacy wait-then-read implementation deadlocks here: stderr
        // exceeds pipe capacity before the process drains its request.
        let command = r#"
[Console]::Error.Write(('e' * 320KB))
$in = [Console]::In.ReadToEnd()
$body = ($in | ConvertFrom-Json).body
[Console]::Out.Write($body)
"#;
        let script = command;
        let mut command = Command::new(test_executable());
        command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        let mut policy = CaptureProfile::ControllerPackage.policy();
        // Test deadline only; the real controller deliberately has none.
        policy.deadline = Some(Duration::from_secs(60));
        let outcome = capture_process(&mut command, Some(input), policy).unwrap();
        assert!(
            outcome.status.success(),
            "{}",
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert_eq!(outcome.stdout, vec![b'a'; 384 * 1024]);
        assert_eq!(outcome.stderr, vec![b'e'; 320 * 1024]);
    }

    #[test]
    fn capture_refuses_stream_overrun_and_a_missing_pipe_completion() {
        let _startup = INERT_TEST_STARTUP
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut command = Command::new(test_executable());
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Out.Write(('x' * 65537))",
        ]);
        let error = capture_process(
            &mut command,
            None,
            CaptureProfile::RuntimeObservation.policy(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("65536-byte stream bound"));

        let (sender, receiver) = std::sync::mpsc::channel::<std::io::Result<Vec<u8>>>();
        let start = Instant::now();
        let error = receive_pipe(receiver, start + Duration::from_millis(75), "stdin").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(sender);
    }

    #[test]
    fn capture_deadline_reaps_the_direct_child() {
        use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows::Win32::System::Threading::WaitForSingleObject;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        let _startup = INERT_TEST_STARTUP
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fixture = std::env::temp_dir().join(format!(
            "aiw-capture-pid-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&fixture)
                .unwrap(),
        );
        let script =
            "$PID | Set-Content -LiteralPath $env:AIW_CAPTURE_PID; Start-Sleep -Seconds 30";
        let mut command = Command::new(test_executable());
        command
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("AIW_CAPTURE_PID", &fixture);
        let mut policy = CaptureProfile::LifecycleWorker {
            operator_seconds: None,
        }
        .policy();
        policy.deadline = Some(Duration::from_secs(7));
        let result = capture_process(&mut command, None, policy);
        let pid_text = std::fs::read_to_string(&fixture);
        std::fs::remove_file(&fixture).unwrap();
        let pid: u32 = pid_text.unwrap().trim().parse().unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        // Opening an already reaped PID normally fails. If it remains
        // queryable, the held process must already be in signaled state.
        // SAFETY: PID came from the exact owned child. Only a synchronize
        // handle is requested; it is closed after read-only status check.
        match unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
            Ok(handle) => {
                let signaled = unsafe { WaitForSingleObject(handle, 0) };
                unsafe { CloseHandle(handle) }.unwrap();
                assert_eq!(
                    signaled, WAIT_OBJECT_0,
                    "direct child remained live after deadline"
                );
            }
            Err(error) => assert_eq!(
                error.code().0 as u32,
                0x80070057,
                "unexpected child lookup error: {error}"
            ),
        }
    }

    #[test]
    fn compiled_fragments_have_one_requirement_block_without_losing_runtime_guards() {
        let source = compiled_script_entry(&format!(
            "{POWERSHELL_RUNTIME_GUARD}\n#Requires -PSEdition Core\n#Requires -Version 7.6\nthrow 'guard retained'"
        ));
        assert_eq!(
            source
                .lines()
                .filter(|line| line.eq_ignore_ascii_case("#Requires -PSEdition Core"))
                .count(),
            1
        );
        assert_eq!(
            source
                .lines()
                .filter(|line| line.eq_ignore_ascii_case("#Requires -Version 7.6"))
                .count(),
            1
        );
        assert!(source.contains("Stable machine x64 PowerShell Core >=7.6 required"));
        assert!(source.contains("throw 'guard retained'"));
        assert!(POWERSHELL_RUNTIME_GUARD.contains("#Requires -PSEdition Core"));
    }

    #[test]
    fn inert_test_output_preserves_native_status_and_both_streams() {
        let result = inert_test_output(Command::new(test_executable()).args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Out.Write('inert-out');[Console]::Error.Write('inert-error');exit 42",
        ]))
        .unwrap();
        assert_eq!(result.status.code(), Some(42));
        assert_eq!(result.stdout, b"inert-out");
        assert_eq!(result.stderr, b"inert-error");
    }

    #[test]
    fn inert_test_timeout_is_bounded_and_names_its_phase() {
        let _startup = INERT_TEST_STARTUP
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let started = Instant::now();
        let error = bounded_test_output(
            Command::new(test_executable()).args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::Error.Write('inert-timeout');Start-Sleep -Seconds 30",
            ]),
            Duration::from_secs(2),
            "timeout-regression",
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("timeout-regression"));
        assert!(error.to_string().contains("pwsh.exe"));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
