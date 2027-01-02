//! Fixed, read-only MSI identity and machine-registration queries in the guest.
//! No installer session, product enumeration, repair, or caller-supplied SQL.
use aiw_provider_wsb::{MsiMachineProductState, validate_msi_product_code};
use windows::core::{PCWSTR, PWSTR, w};

use crate::guest_msi::{GuestMsiExecutionError, GuestMsiProductRegistrationObservation};

#[link(name = "Msi")]
unsafe extern "system" {
    fn MsiOpenDatabaseW(path: PCWSTR, persist: PCWSTR, database: *mut u32) -> u32;
    fn MsiGetSummaryInformationW(
        database: u32,
        path: PCWSTR,
        update_count: u32,
        summary: *mut u32,
    ) -> u32;
    fn MsiSummaryInfoGetPropertyW(
        summary: u32,
        property: u32,
        data_type: *mut u32,
        integer: *mut i32,
        file_time: *mut windows::Win32::Foundation::FILETIME,
        value: PWSTR,
        length: *mut u32,
    ) -> u32;
    fn MsiDatabaseOpenViewW(database: u32, query: PCWSTR, view: *mut u32) -> u32;
    fn MsiViewExecute(view: u32, record: u32) -> u32;
    fn MsiViewFetch(view: u32, record: *mut u32) -> u32;
    fn MsiRecordGetStringW(record: u32, field: u32, value: PWSTR, length: *mut u32) -> u32;
    fn MsiCloseHandle(handle: u32) -> u32;
    fn MsiGetComponentPathExW(
        product: PCWSTR,
        component: PCWSTR,
        user_sid: PCWSTR,
        context: u32,
        path: PWSTR,
        length: *mut u32,
    ) -> i32;
    fn MsiGetProductInfoExW(
        product: PCWSTR,
        user_sid: PCWSTR,
        context: u32,
        property: PCWSTR,
        value: PWSTR,
        length: *mut u32,
    ) -> u32;
}

const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_DATA: u32 = 13;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_UNKNOWN_PRODUCT: u32 = 1605;
const MSIINSTALLCONTEXT_USERMANAGED: u32 = 1;
const MSIINSTALLCONTEXT_USERUNMANAGED: u32 = 2;
const MSIINSTALLCONTEXT_MACHINE: u32 = 4;

struct MsiHandle(u32);
impl Drop for MsiHandle {
    fn drop(&mut self) {
        // SAFETY: each successful MSI handle acquisition has one owner and is
        // dropped on the acquiring thread, after dependent handles are dropped.
        unsafe {
            MsiCloseHandle(self.0);
        }
    }
}

fn handle_result(
    code: u32,
    handle: u32,
    operation: &str,
) -> Result<MsiHandle, GuestMsiExecutionError> {
    if code == ERROR_SUCCESS && handle != 0 {
        Ok(MsiHandle(handle))
    } else {
        Err(failure(operation, code))
    }
}

fn failure(operation: &str, code: u32) -> GuestMsiExecutionError {
    GuestMsiExecutionError::Process(format!(
        "fixed MSI product {operation} failed with code {code}"
    ))
}

/// Read only PID_TEMPLATE from the exact held local MSI. The summary API
/// receives no writable database/session, transform, or caller SQL. Its
/// architecture is an MSI declaration, not a PE/process measurement.
pub fn read_msi_template(held: &crate::HeldApplicationFile) -> Result<String, String> {
    held.revalidate().map_err(|error| error.to_string())?;
    let canonical = &held.observation().canonical_path;
    let path = canonical.strip_prefix(r"\\?\").unwrap_or(canonical);
    let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    let mut summary = 0;
    // SAFETY: zero database and update count open a read-only summary from
    // the exact canonical path protected by the caller's held file.
    let status = unsafe { MsiGetSummaryInformationW(0, PCWSTR(wide.as_ptr()), 0, &mut summary) };
    let summary =
        handle_result(status, summary, "summary open").map_err(|error| error.to_string())?;
    let mut data_type = 0;
    let mut integer = 0;
    let mut file_time = windows::Win32::Foundation::FILETIME::default();
    let mut buffer = [0u16; 257];
    let mut length = buffer.len() as u32;
    // SAFETY: live summary, fixed PID_TEMPLATE (7), bounded writable string
    // output. Other property representations are not requested or accepted.
    let status = unsafe {
        MsiSummaryInfoGetPropertyW(
            summary.0,
            7,
            &mut data_type,
            &mut integer,
            &mut file_time,
            PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(failure("summary template read", status).to_string());
    }
    let value = decode_msi_template(data_type, &buffer, length)?;
    drop(summary);
    held.revalidate().map_err(|error| error.to_string())?;
    Ok(value)
}

fn decode_msi_template(data_type: u32, buffer: &[u16], length: u32) -> Result<String, String> {
    // PID_TEMPLATE is a summary-information VT_LPSTR returned in Unicode
    // by the W API. An empty, oversized or nonterminated value is unknown.
    let length = length as usize;
    if data_type != 30
        || !(1..=256).contains(&length)
        || buffer.get(length) != Some(&0)
        || buffer[..length].contains(&0)
    {
        return Err("MSI package has no bounded string PID_TEMPLATE declaration".into());
    }
    String::from_utf16(&buffer[..length]).map_err(|error| error.to_string())
}

fn canonical_product_code(buffer: &[u16], length: u32) -> Result<String, GuestMsiExecutionError> {
    if length != 38 || buffer.len() <= 38 || buffer[38] != 0 {
        return Err(failure("identity shape", ERROR_INVALID_DATA));
    }
    let code = String::from_utf16(&buffer[..38])
        .map_err(|_| failure("identity encoding", ERROR_INVALID_DATA))?
        .to_ascii_uppercase();
    validate_msi_product_code(&code).map_err(|_| failure("identity format", ERROR_INVALID_DATA))?;
    Ok(code)
}

fn read_fixed_product_code() -> Result<String, GuestMsiExecutionError> {
    let mut database = 0;
    // SAFETY: fixed terminated path; null persist means MSIDBOPEN_READONLY,
    // never MsiOpenPackage or a running installation. Output pointer is valid.
    let result = unsafe {
        MsiOpenDatabaseW(
            w!(r"C:\AIW\Tools\application.msi"),
            PCWSTR::null(),
            &mut database,
        )
    };
    let database = handle_result(result, database, "database open")?;
    let mut view = 0;
    // SAFETY: live database, fixed one-column query, writable handle output.
    let result = unsafe {
        MsiDatabaseOpenViewW(
            database.0,
            w!("SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'"),
            &mut view,
        )
    };
    let view = handle_result(result, view, "view open")?;
    // SAFETY: live view and no parameter record; query has no parameters.
    let result = unsafe { MsiViewExecute(view.0, 0) };
    if result != ERROR_SUCCESS {
        return Err(failure("view execute", result));
    }
    let mut record = 0;
    // SAFETY: live executed view and valid record output.
    let result = unsafe { MsiViewFetch(view.0, &mut record) };
    let record = handle_result(result, record, "identity fetch")?;
    let mut buffer = [0u16; 39];
    let mut length = buffer.len() as u32;
    // SAFETY: live record, fixed queried field, buffer length includes its terminator.
    let result =
        unsafe { MsiRecordGetStringW(record.0, 1, PWSTR(buffer.as_mut_ptr()), &mut length) };
    if result != ERROR_SUCCESS {
        return Err(failure("identity read", result));
    }
    let code = canonical_product_code(&buffer, length)?;
    let mut extra = 0;
    // SAFETY: same live view, valid output. Reject more than one row rather than
    // choosing an identity; a second successful handle is still closed.
    let result = unsafe { MsiViewFetch(view.0, &mut extra) };
    if result == ERROR_SUCCESS {
        let _extra = handle_result(result, extra, "extra identity")?;
        return Err(failure("duplicate identity", ERROR_INVALID_DATA));
    }
    if result != ERROR_NO_MORE_ITEMS {
        return Err(failure("identity completion", result));
    }
    Ok(code)
}

fn decode_machine_state(code: u32, buffer: &[u16], length: u32) -> MsiMachineProductState {
    match code {
        ERROR_UNKNOWN_PRODUCT => MsiMachineProductState::NotRegistered,
        ERROR_SUCCESS if length == 1 && buffer.len() >= 2 && buffer[1] == 0 => match buffer[0] {
            49 => MsiMachineProductState::Advertised,
            53 => MsiMachineProductState::Installed,
            _ => MsiMachineProductState::Unavailable {
                error_code: ERROR_INVALID_DATA,
            },
        },
        ERROR_SUCCESS => MsiMachineProductState::Unavailable {
            error_code: ERROR_INVALID_DATA,
        },
        error_code => MsiMachineProductState::Unavailable { error_code },
    }
}

fn machine_state(product_code: &str) -> MsiMachineProductState {
    scoped_product_state(product_code, None, MSIINSTALLCONTEXT_MACHINE)
}

fn scoped_product_state(
    product_code: &str,
    user_sid: Option<&str>,
    context: u32,
) -> MsiMachineProductState {
    let sid = user_sid.map(|value| value.encode_utf16().chain(Some(0)).collect::<Vec<_>>());
    let product: Vec<u16> = product_code.encode_utf16().chain(Some(0)).collect();
    let mut value = [0u16; 8];
    let mut length = value.len() as u32;
    // SAFETY: canonical terminated GUID, an explicit context and its matching
    // terminated account SID (null for machine), and bounded writable output. This
    // query neither installs nor repairs the product and is called outside MSI execution.
    let code = unsafe {
        MsiGetProductInfoExW(
            PCWSTR(product.as_ptr()),
            sid.as_ref()
                .map_or(PCWSTR::null(), |value| PCWSTR(value.as_ptr())),
            context,
            w!("State"),
            PWSTR(value.as_mut_ptr()),
            &mut length,
        )
    };
    decode_machine_state(code, &value, length)
}

pub(crate) struct ProductCapture {
    product_code: String,
    before_install: MsiMachineProductState,
}

impl ProductCapture {
    pub(crate) fn before_install() -> Result<Self, GuestMsiExecutionError> {
        let product_code = read_fixed_product_code()?;
        let before_install = machine_state(&product_code);
        Ok(Self {
            product_code,
            before_install,
        })
    }

    pub(crate) fn after_install(self) -> GuestMsiProductRegistrationObservation {
        let after_install = machine_state(&self.product_code);
        GuestMsiProductRegistrationObservation {
            product_code: self.product_code,
            before_install: self.before_install,
            after_install,
        }
    }
}

/// Install a fixed, verified MSI in the disposable worker, then inventory the
/// registered executable key paths. Installation and selection are separate.
pub fn execute_generic_msi_install(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<aiw_provider_wsb::MsiInstallDiscovery, GuestMsiExecutionError> {
    use crate::guest_msi::GuestProcess;
    use std::time::Duration;

    if !(operation.is_generic_install_only()
        || operation.is_reviewed_launch()
        || operation.is_reviewed_capture())
        || operation.validate().is_err()
    {
        return Err(failure("install contract", ERROR_INVALID_DATA));
    }
    let local = stage_generic_msi(operation, expected_bytes)?;
    let capture = ProductCapture::before_install()?;
    if capture.before_install != MsiMachineProductState::NotRegistered {
        return Err(failure(
            "expected fresh machine registration",
            ERROR_INVALID_DATA,
        ));
    }
    if operation.is_reviewed_capture() {
        let selection = operation.reviewed_entry_point.as_ref().ok_or_else(|| {
            failure(
                "capture selection missing before installation",
                ERROR_INVALID_DATA,
            )
        })?;
        if capture.product_code != selection.product_code {
            return Err(failure(
                "capture installer ProductCode differs",
                ERROR_INVALID_DATA,
            ));
        }
        crate::guest_msi_capture::require_absent_capture_root(operation)?;
    }
    if operation.is_current_user_msi() {
        return execute_current_user_msi_install(operation, &local, capture);
    }
    let process = GuestProcess::start(
        r"C:\Windows\System32\msiexec.exe",
        &operation.install_arguments,
    )?;
    let exit = process.wait_for_exit(Duration::from_secs(
        operation.install_timeout_seconds.into(),
    ));
    let cleanup = if exit.is_ok() {
        process.verify_empty_after_success()
    } else {
        process.cleanup()
    };
    let code = complete_install_wait(
        operation.is_generic_install_only(),
        exit,
        cleanup,
        discovery_log_hint,
    )?;
    if code != 0 {
        return Err(GuestMsiExecutionError::Process(format!(
            "generic MSI exited with {code}"
        )));
    }
    local
        .revalidate()
        .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
    let registration = capture.after_install();
    if registration.after_install != MsiMachineProductState::Installed {
        return Err(failure(
            "completed machine registration",
            ERROR_INVALID_DATA,
        ));
    }
    let (candidates, candidate_scan_complete, reported_executable_outside_launch_root) =
        component_candidates(&registration.product_code);
    Ok(aiw_provider_wsb::MsiInstallDiscovery {
        product_code: registration.product_code,
        before_install: registration.before_install,
        after_install: registration.after_install,
        candidates,
        candidate_scan_complete,
        reported_executable_outside_launch_root,
        current_user: None,
    })
}

/// Same fixed bounded source staging for the generic MSI profiles. Native
/// capture callers also retain the stage ancestry through execution.
fn stage_generic_msi(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<crate::HeldApplicationFile, GuestMsiExecutionError> {
    use aiw_provider_wsb::{GENERIC_MSI_LOCAL_PACKAGE, GENERIC_MSI_LOCAL_ROOT};
    use std::{
        fs,
        io::{self, Read},
        path::Path,
    };
    let limit = operation.max_installer_bytes();
    if !(1..=limit).contains(&expected_bytes) {
        return Err(GuestMsiExecutionError::Process(format!(
            "MSI request reports {expected_bytes} installer bytes. The permitted range is 1 to {limit} bytes."
        )));
    }
    let native = |error: io::Error| GuestMsiExecutionError::Process(error.to_string());
    fs::create_dir(GENERIC_MSI_LOCAL_ROOT).map_err(native)?;
    let mut source = fs::File::open(&operation.installer_path).map_err(native)?;
    let stage = if operation.is_current_user_capture()
        || operation.is_current_user_x86_capture()
        || operation.is_current_user_installed_operator()
        || operation.is_machine_x86_capture()
    {
        Some(
            crate::guest_assessment::Directories::hold(Path::new(GENERIC_MSI_LOCAL_ROOT))
                .map_err(GuestMsiExecutionError::Process)?,
        )
    } else {
        None
    };
    let mut output = if let Some(stage) = &stage {
        stage
            .create_measured_file("application.msi")
            .map_err(GuestMsiExecutionError::Process)?
    } else {
        fs::File::create_new(GENERIC_MSI_LOCAL_PACKAGE).map_err(native)?
    };
    let created = if stage.is_some() {
        Some(
            crate::workspace::file_identity(&output)
                .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?,
        )
    } else {
        None
    };
    if io::copy(
        &mut io::Read::by_ref(&mut source).take(expected_bytes + 1),
        &mut output,
    )
    .map_err(native)?
        != expected_bytes
    {
        return Err(failure("staged extent", ERROR_INVALID_DATA));
    }
    output.sync_all().map_err(native)?;
    drop(output);
    let local = crate::HeldApplicationFile::open_bounded(
        Path::new(GENERIC_MSI_LOCAL_PACKAGE),
        expected_bytes,
    )
    .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
    if local.observation().sha256 != operation.application_sha256 {
        return Err(failure("staged digest", ERROR_INVALID_DATA));
    }
    if let (Some(created), Some(stage)) = (created, stage.as_ref()) {
        if local.observation().identity != created
            || local.observation().size_bytes != expected_bytes
        {
            return Err(failure(
                "staged current-user capture identity",
                ERROR_INVALID_DATA,
            ));
        }
        stage
            .revalidate()
            .map_err(GuestMsiExecutionError::Process)?;
    }
    Ok(local)
}

fn refuse_elevated_installer_policy(
    context: &aiw_provider_wsb::StandardUserRuntimeContext,
) -> Result<(), GuestMsiExecutionError> {
    use windows::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, HKEY_USERS, RRF_RT_REG_DWORD, RegGetValueW,
    };
    const POLICY: &str = r"Software\Policies\Microsoft\Windows\Installer";
    for (key, path) in [
        (HKEY_LOCAL_MACHINE, POLICY.to_owned()),
        (HKEY_USERS, format!(r"{}\{POLICY}", context.user_sid)),
    ] {
        let path: Vec<_> = path.encode_utf16().chain(Some(0)).collect();
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: the fixed policy name and SID-scoped path are terminated, and
        // the output size and pointer describe one writable DWORD.
        let status = unsafe {
            RegGetValueW(
                key,
                PCWSTR(path.as_ptr()),
                w!("AlwaysInstallElevated"),
                RRF_RT_REG_DWORD,
                None,
                Some((&mut value as *mut u32).cast()),
                Some(&mut size),
            )
        }
        .0;
        if !matches!(status, 2 | 3) && !(status == 0 && value == 0 && size == 4) {
            return Err(failure(
                "ordinary-user elevation policy",
                ERROR_INVALID_DATA,
            ));
        }
    }
    Ok(())
}

fn execute_current_user_msi_install(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    local: &crate::HeldApplicationFile,
    capture: ProductCapture,
) -> Result<aiw_provider_wsb::MsiInstallDiscovery, GuestMsiExecutionError> {
    use crate::guest_standard_user::StandardUserSession;
    let session = StandardUserSession::establish()?;
    let mut launch_unsettled = false;
    execute_current_user_msi_install_in_session(
        operation,
        local,
        capture,
        &session,
        None,
        None,
        &mut launch_unsettled,
    )
    .map(|result| result.discovery)
}

/// Extra custody only for the explicitly reviewed current-user capture profile.
/// The existing install-only profile keeps its historical execution/result path.
struct CurrentUserCaptureGuard<'a> {
    anchor: crate::guest_msi_capture::InstalledCaptureAnchor<'a>,
    anchor_hold: &'a crate::guest_assessment::Directories,
    stage: &'a crate::guest_assessment::Directories,
    relative: &'a str,
    agent_session_id: u32,
    intel_contract: Option<&'a aiw_provider_wsb::IntelMsiCaptureContract>,
}
impl CurrentUserCaptureGuard<'_> {
    fn require_fresh_root(
        &self,
        local: &crate::HeldApplicationFile,
    ) -> Result<(), GuestMsiExecutionError> {
        self.anchor_hold
            .revalidate()
            .map_err(GuestMsiExecutionError::Process)?;
        self.stage
            .revalidate()
            .map_err(GuestMsiExecutionError::Process)?;
        local
            .revalidate()
            .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
        if let Some(contract) = self.intel_contract {
            read_reviewed_intel_msi_template(local, contract)?;
        }
        self.anchor.require_absent(self.relative)
    }
}

const MSI_CLIENT: &str = aiw_provider_wsb::CURRENT_USER_MSI_CLIENT_IMAGE_PATH;

struct ObservedMsiClient {
    token: aiw_token::TokenEvidence,
    process_session_id: u32,
    token_session_id: u32,
    agent_session_id: u32,
    image_path: String,
}

struct CurrentUserMsiInstallNativeOutcome {
    discovery: aiw_provider_wsb::MsiInstallDiscovery,
    observed_client: Option<ObservedMsiClient>,
    job_empty: bool,
    retained_installer: Option<crate::guest_msi::GuestProcess>,
    installer_logon: Option<(String, String)>,
    intel_client_lifetime: Option<(u32, u64)>,
}

struct CurrentUserBrokerLaunch<'a> {
    request: &'a aiw_provider_wsb::ImportedMsiGuestRequest,
    agent: &'a mut crate::guest_assessment::AgentHold,
    broker: &'a mut Option<crate::guest_assessment::InstalledBroker>,
}

/// System32 binaries may have Windows servicing hardlinks. This is a held
/// suspended process identity observation of the fixed native MSI client,
/// not a relaxation of ordinary single-link application source custody.
fn observe_current_user_msi_client(
    handle: &std::os::windows::io::OwnedHandle,
    context: &aiw_provider_wsb::StandardUserRuntimeContext,
    agent_session_id: u32,
) -> Result<ObservedMsiClient, GuestMsiExecutionError> {
    let client = observe_fixed_msi_client(handle, agent_session_id)?;
    context
        .validate_token(&client.token)
        .map_err(GuestMsiExecutionError::Process)?;
    Ok(client)
}

/// The declaration and actual client architecture are independent observations.
/// Read the exact held package with the same bounded read-only summary API in
/// both explicit Intel capture profiles; the old x64 paths don't use this gate.
fn read_reviewed_intel_msi_template(
    local: &crate::HeldApplicationFile,
    contract: &aiw_provider_wsb::IntelMsiCaptureContract,
) -> Result<String, GuestMsiExecutionError> {
    let native = GuestMsiExecutionError::Process;
    let template = read_msi_template(local).map_err(native)?;
    aiw_provider_wsb::validate_machine_x86_msi_template(&template).map_err(native)?;
    if template != contract.package_template {
        return Err(native(
            "staged MSI declaration differs from the reviewed package template".into(),
        ));
    }
    Ok(template)
}

/// Measure the native System32 client architecture and lifetime from the
/// already held suspended root. Never reopen by PID or infer from PID_TEMPLATE.
fn observe_native_amd64_msi_client_lifetime(
    handle: &std::os::windows::io::OwnedHandle,
    client: &ObservedMsiClient,
) -> Result<(u32, u64), GuestMsiExecutionError> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{
        Foundation::HANDLE,
        System::{SystemInformation::IMAGE_FILE_MACHINE, Threading::IsWow64Process2},
    };
    let native = GuestMsiExecutionError::Process;
    let (pid, birth) = crate::guest_msi::held_process_identity(handle)?;
    let mut process_machine = IMAGE_FILE_MACHINE(0);
    let mut native_machine = IMAGE_FILE_MACHINE(0);
    // SAFETY: query the same owned suspended process, without reopening its PID.
    unsafe {
        IsWow64Process2(
            HANDLE(handle.as_raw_handle()),
            &mut process_machine,
            Some(&mut native_machine),
        )
    }
    .map_err(|error| native(format!("held MSI client IsWow64Process2: {error}")))?;
    if process_machine.0 != 0 || native_machine.0 != 0x8664 || client.token.process_id != pid {
        return Err(native(
            "held MSI client must be native AMD64 with its measured identity".into(),
        ));
    }
    Ok((pid, birth))
}

fn observe_fixed_msi_client(
    handle: &std::os::windows::io::OwnedHandle,
    agent_session_id: u32,
) -> Result<ObservedMsiClient, GuestMsiExecutionError> {
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use windows::Win32::{
        Foundation::HANDLE,
        System::Threading::{GetProcessId, PROCESS_NAME_WIN32, QueryFullProcessImageNameW},
    };
    let native = |error: String| GuestMsiExecutionError::Process(error);
    crate::guest_assessment::guard_no_impersonation().map_err(native)?;
    let raw = HANDLE(handle.as_raw_handle());
    let pid = unsafe { GetProcessId(raw) };
    let (process_session, token_session) =
        crate::guest_assessment::session_ids(raw, pid).map_err(native)?;
    let mut image = [0u16; 32768];
    let mut length = image.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            raw,
            PROCESS_NAME_WIN32,
            PWSTR(image.as_mut_ptr()),
            &mut length,
        )
    }
    .map_err(|error| native(error.to_string()))?;
    let path =
        String::from_utf16(&image[..length as usize]).map_err(|error| native(error.to_string()))?;
    let token = aiw_token::collect_process_token(handle.as_handle())
        .map_err(|error| native(error.to_string()))?;
    if pid == 0
        || token.process_id != pid
        || process_session != agent_session_id
        || token_session != agent_session_id
        || !path.eq_ignore_ascii_case(MSI_CLIENT)
    {
        return Err(native(
            "held fixed MSI client image/session/process differs".into(),
        ));
    }
    Ok(ObservedMsiClient {
        token,
        process_session_id: process_session,
        token_session_id: token_session,
        agent_session_id,
        image_path: path,
    })
}

fn execute_current_user_msi_install_in_session(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    local: &crate::HeldApplicationFile,
    capture: ProductCapture,
    session: &crate::guest_standard_user::StandardUserSession,
    reviewed_capture: Option<&CurrentUserCaptureGuard<'_>>,
    broker_launch: Option<CurrentUserBrokerLaunch<'_>>,
    launch_unsettled: &mut bool,
) -> Result<CurrentUserMsiInstallNativeOutcome, GuestMsiExecutionError> {
    use crate::guest_msi::GuestProcess;
    use MsiMachineProductState::{Installed, NotRegistered};
    use std::time::{Duration, Instant};
    let context = session.context().clone();
    context
        .validate()
        .map_err(GuestMsiExecutionError::Process)?;
    refuse_elevated_installer_policy(&context)?;
    // Require the exact held stage to be readable by the same account that
    // will launch the client. The held handle prevents mutation throughout.
    session.impersonate(|| {
        std::fs::File::open(aiw_provider_wsb::GENERIC_MSI_LOCAL_PACKAGE)
            .map(drop)
            .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))
    })?;
    let user_state = || {
        scoped_product_state(
            &capture.product_code,
            Some(&context.user_sid),
            MSIINSTALLCONTEXT_USERUNMANAGED,
        )
    };
    let managed_state = || {
        scoped_product_state(
            &capture.product_code,
            Some(&context.user_sid),
            MSIINSTALLCONTEXT_USERMANAGED,
        )
    };
    let before = user_state();
    if reviewed_capture.is_some() {
        let managed = managed_state();
        let machine = machine_state(&capture.product_code);
        if before != NotRegistered || managed != NotRegistered || machine != NotRegistered {
            return Err(GuestMsiExecutionError::Process(format!(
                "current-user MSI registration is not fresh: ordinary={before:?}, managed={managed:?}, machine={machine:?}"
            )));
        }
    } else if before != NotRegistered || managed_state() != NotRegistered {
        return Err(failure(
            "fresh ordinary-user registration",
            ERROR_INVALID_DATA,
        ));
    }
    let timeout = Duration::from_secs(operation.install_timeout_seconds.into());
    let deadline =
        if let Some(guard) = reviewed_capture {
            guard.require_fresh_root(local)?;
            if machine_state(&capture.product_code) != NotRegistered {
                return Err(failure(
                    "fresh machine registration before current-user capture",
                    ERROR_INVALID_DATA,
                ));
            }
            Some(Instant::now().checked_add(timeout).ok_or_else(|| {
                GuestMsiExecutionError::Process("installer deadline overflow".into())
            })?)
        } else {
            None
        };
    let mut observed_client = None;
    let mut installer_logon = None;
    let mut intel_client_lifetime = None;
    let require_intel_root_signal =
        reviewed_capture.is_some_and(|guard| guard.intel_contract.is_some());
    let same_user = broker_launch.is_some();
    let (process, installer_token) = if let Some(guard) = reviewed_capture {
        let mut check = |handle: &std::os::windows::io::OwnedHandle, auth: Option<&str>| {
            let client = observe_current_user_msi_client(handle, &context, guard.agent_session_id)?;
            // Still suspended: recheck the ordinary account's policy, exact
            // fresh registration contexts and held reviewed filesystem root.
            refuse_elevated_installer_policy(&context)?;
            let ordinary = user_state();
            let managed = managed_state();
            let machine = machine_state(&capture.product_code);
            if ordinary != NotRegistered || managed != NotRegistered || machine != NotRegistered {
                return Err(GuestMsiExecutionError::Process(format!(
                    "registration changed before ordinary installer resume: ordinary={ordinary:?}, managed={managed:?}, machine={machine:?}"
                )));
            }
            guard.require_fresh_root(local)?;
            if deadline.is_some_and(|end| Instant::now() >= end) {
                return Err(GuestMsiExecutionError::Process(
                    "ordinary MSI capture deadline elapsed before resume".into(),
                ));
            }
            if same_user {
                let actual = crate::primary_interactive_user::ordinary_held_process_logon(
                    handle,
                    &context,
                    guard.agent_session_id,
                )?;
                let (pid, birth) = crate::guest_msi::held_process_identity(handle)?;
                if auth != Some(actual.as_str()) || pid != client.token.process_id {
                    return Err(GuestMsiExecutionError::Process(
                        "ordinary MSI installer logon or lifetime differs from admitted broker"
                            .into(),
                    ));
                }
                installer_logon = Some((birth.to_string(), actual));
            }
            if guard.intel_contract.is_some() {
                intel_client_lifetime =
                    Some(observe_native_amd64_msi_client_lifetime(handle, &client)?);
            }
            observed_client = Some(client);
            Ok(())
        };
        if let Some(launch) = broker_launch {
            let deadline = deadline.ok_or_else(|| {
                GuestMsiExecutionError::Process("installed MSI requires reviewed deadline".into())
            })?;
            match crate::guest_assessment::InstalledBroker::establish_msi(
                session,
                launch.request,
                guard.agent_session_id,
                launch.agent,
                deadline,
            ) {
                Ok(broker) => *launch.broker = Some(broker),
                Err(error) => {
                    *launch_unsettled = !error.cleanup_proven;
                    return Err(GuestMsiExecutionError::Process(error.message));
                }
            }
            *launch_unsettled = true;
            let (process, token, _) = launch
                .broker
                .as_mut()
                .ok_or_else(|| {
                    GuestMsiExecutionError::Process("installed MSI broker absent".into())
                })?
                .install(deadline, |handle, id| check(handle, Some(id)))
                .map_err(GuestMsiExecutionError::Process)?;
            (process, token)
        } else {
            *launch_unsettled = true;
            GuestProcess::start_standard_user_checked(
                MSI_CLIENT,
                &operation.install_arguments,
                session,
                |handle| check(handle, None),
            )?
        }
    } else {
        if same_user {
            return Err(GuestMsiExecutionError::Process(
                "installed MSI broker requires reviewed fresh capture guard".into(),
            ));
        }
        *launch_unsettled = true;
        GuestProcess::start_standard_user_measured(
            MSI_CLIENT,
            &operation.install_arguments,
            session,
        )?
    };
    if reviewed_capture.is_some()
        && (observed_client.as_ref().map(|client| &client.token) != Some(&installer_token)
            || process.process_id() != installer_token.process_id)
    {
        let cleanup = process.settle_cleanup(process.cleanup(), require_intel_root_signal);
        *launch_unsettled = cleanup.is_err();
        return Err(GuestMsiExecutionError::Process(format!(
            "ordinary MSI client changed after suspended observation; cleanup={cleanup:?}"
        )));
    }
    let mut exit = process.wait_for_exit(
        deadline.map_or(timeout, |end| end.saturating_duration_since(Instant::now())),
    );
    if exit.is_ok() && deadline.is_some_and(|end| Instant::now() > end) {
        exit = Err(GuestMsiExecutionError::Process(
            "ordinary MSI client exit observed after reviewed deadline".into(),
        ));
    }
    let cleanup = if exit.is_ok() {
        process.verify_empty_after_success()
    } else {
        process.cleanup()
    };
    let job_empty = cleanup.is_ok();
    let cleanup = process.settle_cleanup(cleanup, require_intel_root_signal);
    *launch_unsettled = cleanup.is_err();
    let code = complete_install_wait(false, exit, cleanup, || None)?;
    if code != 0 {
        return Err(GuestMsiExecutionError::Process(format!(
            "current-user MSI exited with {code}"
        )));
    }
    if let Some(lifetime) = intel_client_lifetime {
        // Both the owned job and exact held root were settled above, including
        // the forced/error paths. Natural completion is independently required.
        match crate::guest_msi::held_process_identity(process.held_process()) {
            Ok(actual) if actual == lifetime => {}
            _ => {
                *launch_unsettled = true;
                return Err(GuestMsiExecutionError::Process(
                    "held ordinary Intel MSI client lifetime changed or is unavailable".into(),
                ));
            }
        }
    } else if require_intel_root_signal {
        return Err(GuestMsiExecutionError::Process(
            "held ordinary Intel MSI client architecture/lifetime observation missing".into(),
        ));
    }
    context
        .validate_token(&installer_token)
        .map_err(GuestMsiExecutionError::Process)?;
    local
        .revalidate()
        .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
    let after = user_state();
    if reviewed_capture.is_some() {
        let managed = managed_state();
        let machine = machine_state(&capture.product_code);
        if after != Installed || managed != NotRegistered || machine != NotRegistered {
            return Err(GuestMsiExecutionError::Process(format!(
                "current-user MSI registration after natural client exit: ordinary={after:?}, managed={managed:?}, machine={machine:?}"
            )));
        }
    } else if after != Installed
        || managed_state() != NotRegistered
        || machine_state(&capture.product_code) != NotRegistered
    {
        return Err(failure(
            "completed ordinary-user registration",
            ERROR_INVALID_DATA,
        ));
    }
    Ok(CurrentUserMsiInstallNativeOutcome {
        observed_client,
        job_empty,
        retained_installer: same_user.then_some(process),
        installer_logon,
        intel_client_lifetime,
        discovery: aiw_provider_wsb::MsiInstallDiscovery {
            product_code: capture.product_code,
            before_install: capture.before_install,
            after_install: NotRegistered,
            candidates: Vec::new(),
            candidate_scan_complete: false,
            reported_executable_outside_launch_root: false,
            current_user: Some(aiw_provider_wsb::MsiCurrentUserRegistration {
                context,
                installer_token,
                before,
                after,
            }),
        },
    })
}

pub struct CurrentUserMsiCaptureOutcome {
    pub discovery: aiw_provider_wsb::MsiInstallDiscovery,
    pub captured_payload: aiw_provider_wsb::MsiCapturedPayload,
    pub observation: aiw_provider_wsb::CurrentUserMsiCaptureObservation,
    pub archive: crate::HeldApplicationFile,
}

pub struct CurrentUserX86MsiCaptureOutcome {
    pub discovery: aiw_provider_wsb::MsiInstallDiscovery,
    pub captured_payload: aiw_provider_wsb::MsiCapturedPayload,
    pub observation: aiw_provider_wsb::CurrentUserX86MsiCaptureObservation,
    pub archive: crate::HeldApplicationFile,
}

struct IntelMsiClientMeasurement {
    package_template: String,
    pid: u32,
    birth: u64,
    agent_user_sid: String,
}

struct CurrentUserMsiCaptureNativeOutcome {
    discovery: aiw_provider_wsb::MsiInstallDiscovery,
    captured_payload: aiw_provider_wsb::MsiCapturedPayload,
    archive: crate::HeldApplicationFile,
    candidates: Vec<aiw_provider_wsb::InstalledExeCandidate>,
    client: ObservedMsiClient,
    job_empty: bool,
    cleanup: aiw_provider_wsb::assessment_observation::AssessmentAccountCleanup,
    intel: Option<IntelMsiClientMeasurement>,
}

/// The legacy explicit current-user x64 capture retains its existing result
/// type and does not accept the Intel/mixed package profile.
pub fn execute_current_user_msi_capture(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<CurrentUserMsiCaptureOutcome, GuestMsiExecutionError> {
    if !operation.is_current_user_capture() {
        return Err(failure("current-user capture contract", ERROR_INVALID_DATA));
    }
    let outcome = execute_current_user_msi_capture_profile(operation, expected_bytes)?;
    if outcome.intel.is_some() {
        return Err(failure("current-user capture profile", ERROR_INVALID_DATA));
    }
    Ok(CurrentUserMsiCaptureOutcome {
        discovery: outcome.discovery,
        captured_payload: outcome.captured_payload,
        archive: outcome.archive,
        observation: aiw_provider_wsb::CurrentUserMsiCaptureObservation {
            root_absent_before: true,
            candidate_scan_complete: true,
            candidates: outcome.candidates,
            account_cleanup: outcome.cleanup,
            job_empty: outcome.job_empty,
            process_session_id: outcome.client.process_session_id,
            token_session_id: outcome.client.token_session_id,
            agent_session_id: outcome.client.agent_session_id,
            installer_image_path: outcome.client.image_path,
        },
    })
}

/// The explicitly reviewed Intel/mixed capture uses the same ordinary-account
/// installation and capture engine. Its separate observation binds the actual
/// native AMD64 client, not an inferred x86 process or app launch.
pub fn execute_current_user_x86_msi_capture(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<CurrentUserX86MsiCaptureOutcome, GuestMsiExecutionError> {
    if !operation.is_current_user_x86_capture() {
        return Err(failure(
            "current-user Intel capture contract",
            ERROR_INVALID_DATA,
        ));
    }
    let outcome = execute_current_user_msi_capture_profile(operation, expected_bytes)?;
    let intel = outcome
        .intel
        .ok_or_else(|| failure("current-user Intel capture profile", ERROR_INVALID_DATA))?;
    Ok(CurrentUserX86MsiCaptureOutcome {
        discovery: outcome.discovery,
        captured_payload: outcome.captured_payload,
        archive: outcome.archive,
        observation: aiw_provider_wsb::CurrentUserX86MsiCaptureObservation {
            capture: aiw_provider_wsb::IntelMsiCaptureObservation {
                package_template: intel.package_template,
                installer_image_path: outcome.client.image_path,
                installer_process_id: intel.pid,
                installer_lifetime_id: intel.birth.to_string(),
                installer_token: outcome.client.token,
                process_session_id: outcome.client.process_session_id,
                token_session_id: outcome.client.token_session_id,
                agent_session_id: outcome.client.agent_session_id,
                agent_user_sid: intel.agent_user_sid,
                client_architecture: aiw_schema::ApplicationArchitecture::X64,
                job_empty: outcome.job_empty,
                root_absent_before: true,
                candidate_scan_complete: true,
                candidates: outcome.candidates,
            },
            account_cleanup: outcome.cleanup,
        },
    })
}

/// One direct reviewed ordinary-account MSI installation and one fresh selected
/// LocalAppData\Programs subtree. Capture is never inferred from a registry
/// component key path, and no captured executable is launched here.
fn execute_current_user_msi_capture_profile(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<CurrentUserMsiCaptureNativeOutcome, GuestMsiExecutionError> {
    use crate::{
        guest_assessment::{self, CaptureInstallerStage, Directories},
        guest_msi_capture::{
            InstalledCaptureAnchor, finish_installed_capture, hold_installed_payload_at,
            measured_candidates, measured_candidates_for_scope,
        },
        guest_standard_user::StandardUserSession,
    };
    use MsiMachineProductState::{Installed, NotRegistered};
    use aiw_provider_wsb::{GENERIC_MSI_LOCAL_ROOT, exe_install_capture::ExeInstallCaptureScope};
    use aiw_token::{IntegrityLevel, TokenType};
    use std::path::Path;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};
    let native = |error: String| GuestMsiExecutionError::Process(error);
    if !(operation.is_current_user_capture() || operation.is_current_user_x86_capture())
        || operation.validate().is_err()
    {
        return Err(failure("current-user capture contract", ERROR_INVALID_DATA));
    }
    let intel_contract = operation.current_user_x86_capture.as_ref();
    let relative = if let Some(contract) = intel_contract {
        contract.root_relative_path.as_str()
    } else {
        operation
            .capture_root_relative_path
            .as_deref()
            .ok_or_else(|| failure("reviewed current-user capture root", ERROR_INVALID_DATA))?
    };
    guest_assessment::guard_no_impersonation().map_err(native)?;
    let agent =
        aiw_token::collect_current_process_token().map_err(|error| native(error.to_string()))?;
    if !agent.is_elevated
        || agent.is_app_container
        || agent.token_type != TokenType::Primary
        || !matches!(
            agent.integrity.level,
            IntegrityLevel::High | IntegrityLevel::System
        )
    {
        return Err(native("a native elevated interactive setup guest is required for the fresh ordinary MSI account".into()));
    }
    let (agent_session_id, _) =
        guest_assessment::session_ids(unsafe { GetCurrentProcess() }, unsafe {
            GetCurrentProcessId()
        })
        .map_err(native)?;
    let local = stage_generic_msi(operation, expected_bytes)?;
    let stage = Directories::hold(Path::new(GENERIC_MSI_LOCAL_ROOT)).map_err(native)?;
    if let Some(contract) = intel_contract {
        read_reviewed_intel_msi_template(&local, contract)?;
    }
    let capture = ProductCapture::before_install()?;
    if capture.before_install != NotRegistered {
        return Err(failure(
            "expected fresh machine registration before current-user capture",
            ERROR_INVALID_DATA,
        ));
    }
    let session = StandardUserSession::establish_assessment().map_err(|(error, cleanup)| {
        native(format!(
            "ordinary MSI account establishment: {error}; partial account cleanup={cleanup:?}"
        ))
    })?;
    let mut launch_unsettled = false;
    // Keep the exact fresh account/profile and ordinary ancestry alive through
    // file capture; every profile/process/capture handle drops at closure end.
    let result = (|| {
        let context = session.context();
        context.validate().map_err(native)?;
        if context.user_sid == agent.user_sid {
            return Err(native(
                "fresh ordinary MSI account matches the elevated guest agent".into(),
            ));
        }
        guest_assessment::protect_current_user_installer_stage(
            CaptureInstallerStage::Msi,
            &session,
            &local,
        )
        .map_err(native)?;
        let anchor_hold = Directories::hold(session.local_app_data()).map_err(native)?;
        let anchor = InstalledCaptureAnchor::CurrentUserPrograms(session.local_app_data());
        let guard = CurrentUserCaptureGuard {
            anchor,
            anchor_hold: &anchor_hold,
            stage: &stage,
            relative,
            agent_session_id,
            intel_contract,
        };
        let installed = execute_current_user_msi_install_in_session(
            operation,
            &local,
            capture,
            &session,
            Some(&guard),
            None,
            &mut launch_unsettled,
        )?;
        (|| {
        let client = installed.observed_client.ok_or_else(|| native("ordinary MSI client observation missing".into()))?;
        let discovery = installed.discovery;
        let job_empty = installed.job_empty;
        if !job_empty { return Err(native("ordinary MSI owned job is not verified empty".into())); }
        anchor_hold.revalidate().map_err(native)?;
        stage.revalidate().map_err(native)?;
        let (held, manifest) = hold_installed_payload_at(anchor, relative)?;
        let candidates = if intel_contract.is_some() {
            measured_candidates_for_scope(
                &held,
                &manifest,
                ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
            ).map_err(native)?
        } else {
            measured_candidates(&held, &manifest).map_err(native)?
        };
        if candidates.is_empty() {
            return Err(native(if intel_contract.is_some() {
                "captured current-user MSI subtree has no measured x86 or x64 executable candidates"
            } else {
                "captured current-user MSI subtree has no measured x64 executable candidates"
            }.into()));
        }
        let (payload, archive) = finish_installed_capture(&held, manifest, relative, Path::new(GENERIC_MSI_LOCAL_ROOT))?;
        // The same actual ProductCode/context still exists after capture;
        // no machine or managed registration is accepted in its place.
        let ordinary = scoped_product_state(&discovery.product_code, Some(&context.user_sid), MSIINSTALLCONTEXT_USERUNMANAGED);
        let managed = scoped_product_state(&discovery.product_code, Some(&context.user_sid), MSIINSTALLCONTEXT_USERMANAGED);
        let machine = machine_state(&discovery.product_code);
        if ordinary != Installed || managed != NotRegistered || machine != NotRegistered {
            return Err(native(format!("ordinary registration changed during capture: ordinary={ordinary:?}, managed={managed:?}, machine={machine:?}")));
        }
        refuse_elevated_installer_policy(context)?;
        anchor_hold.revalidate().map_err(native)?;
        stage.revalidate().map_err(native)?;
        local.revalidate().map_err(|error| native(error.to_string()))?;
        archive.revalidate().map_err(|error| native(error.to_string()))?;
        if let Some(contract) = intel_contract {
            read_reviewed_intel_msi_template(&local, contract)?;
        }
        Ok((discovery, payload, candidates, archive, client, job_empty, installed.intel_client_lifetime))
        })().map_err(|error: GuestMsiExecutionError| native(format!("ordinary MSI registration and natural client exit verified, selected file capture failed: {error}")))
    })();
    let cleanup = if launch_unsettled {
        session.defer_assessment_cleanup()
    } else {
        session.cleanup_assessment()
    };
    let complete = cleanup.environment_destroyed == Some(true)
        && cleanup.profile_unloaded == Some(true)
        && cleanup.account_deleted == Some(true)
        && cleanup.errors.is_empty();
    let (
        discovery,
        captured_payload,
        candidates,
        archive,
        client,
        job_empty,
        intel_client_lifetime,
    ) = result.map_err(|error: GuestMsiExecutionError| {
        native(format!("{error}; ordinary MSI account cleanup={cleanup:?}"))
    })?;
    if !complete {
        return Err(native(format!(
            "ordinary MSI account/profile/environment cleanup was not fully verified: {cleanup:?}"
        )));
    }
    archive
        .revalidate()
        .map_err(|error| native(error.to_string()))?;
    local
        .revalidate()
        .map_err(|error| native(error.to_string()))?;
    stage.revalidate().map_err(native)?;
    let intel = if let Some(contract) = intel_contract {
        let package_template = read_reviewed_intel_msi_template(&local, contract)?;
        let (pid, birth) = intel_client_lifetime.ok_or_else(|| {
            native(
                "held ordinary Intel MSI client architecture/lifetime observation missing".into(),
            )
        })?;
        Some(IntelMsiClientMeasurement {
            package_template,
            pid,
            birth,
            agent_user_sid: agent.user_sid,
        })
    } else {
        None
    };
    Ok(CurrentUserMsiCaptureNativeOutcome {
        discovery,
        captured_payload,
        archive,
        candidates,
        client,
        job_empty,
        cleanup,
        intel,
    })
}

pub struct MachineX86MsiCaptureOutcome {
    pub discovery: aiw_provider_wsb::MsiInstallDiscovery,
    pub captured_payload: aiw_provider_wsb::MsiCapturedPayload,
    pub archive: crate::HeldApplicationFile,
    pub observation: aiw_provider_wsb::MachineX86MsiCaptureObservation,
}

/// Fresh direct machine install for one explicit Program Files (x86) child.
/// Architectures are separate facts: MSI PID_TEMPLATE is a package declaration;
/// the native System32 Windows Installer client is an observed AMD64 process;
/// each candidate is independently classified from held captured PE bytes.
pub fn execute_machine_x86_msi_capture(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<MachineX86MsiCaptureOutcome, GuestMsiExecutionError> {
    use crate::{
        guest_assessment::{self, Directories},
        guest_msi::{GuestProcess, held_process_identity},
        guest_msi_capture::{
            InstalledCaptureAnchor, finish_installed_capture, hold_installed_payload_at,
            measured_candidates_for_scope,
        },
    };
    use MsiMachineProductState::{Installed, NotRegistered};
    use aiw_provider_wsb::{
        GENERIC_MSI_LOCAL_ROOT, MachineX86MsiCaptureObservation, MsiInstallDiscovery,
        exe_install_capture::ExeInstallCaptureScope,
    };
    use aiw_schema::ApplicationArchitecture;
    use aiw_token::{IntegrityLevel, TokenEvidence, TokenType};
    use std::{
        path::Path,
        time::{Duration, Instant},
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};
    let native = |error: String| GuestMsiExecutionError::Process(error);
    let elevated = |token: &TokenEvidence| {
        token.is_elevated
            && !token.is_app_container
            && token.token_type == TokenType::Primary
            && matches!(
                token.integrity.level,
                IntegrityLevel::High | IntegrityLevel::System
            )
    };
    operation
        .validate()
        .map_err(|error| native(error.to_string()))?;
    if !operation.is_machine_x86_capture() {
        return Err(failure("machine x86 capture contract", ERROR_INVALID_DATA));
    }
    let contract = operation
        .machine_x86_capture
        .as_ref()
        .ok_or_else(|| failure("machine x86 capture scope", ERROR_INVALID_DATA))?;
    let relative = contract.root_relative_path.as_str();
    guest_assessment::guard_no_impersonation().map_err(native)?;
    let agent =
        aiw_token::collect_current_process_token().map_err(|error| native(error.to_string()))?;
    if !elevated(&agent) {
        return Err(native(
            "a native elevated interactive machine MSI guest is required".into(),
        ));
    }
    let (agent_session_id, _) =
        guest_assessment::session_ids(unsafe { GetCurrentProcess() }, unsafe {
            GetCurrentProcessId()
        })
        .map_err(native)?;
    let local = stage_generic_msi(operation, expected_bytes)?;
    let stage = Directories::hold(Path::new(GENERIC_MSI_LOCAL_ROOT)).map_err(native)?;
    let read_template = || read_reviewed_intel_msi_template(&local, contract);
    let package_template = read_template()?;
    let capture = ProductCapture::before_install()?;
    if capture.before_install != NotRegistered {
        return Err(failure(
            "expected fresh machine x86 registration",
            ERROR_INVALID_DATA,
        ));
    }
    let anchor = InstalledCaptureAnchor::MachineProgramFilesX86;
    let anchor_hold = Directories::hold(Path::new(r"C:\Program Files (x86)")).map_err(native)?;
    anchor.require_absent(relative)?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(
            operation.install_timeout_seconds.into(),
        ))
        .ok_or_else(|| native("machine MSI installer deadline overflow".into()))?;
    let mut measured = None;
    let process =
        GuestProcess::start_checked(MSI_CLIENT, &operation.install_arguments, |handle| {
            guest_assessment::guard_no_impersonation().map_err(native)?;
            let client = observe_fixed_msi_client(handle, agent_session_id)?;
            let (pid, birth) = observe_native_amd64_msi_client_lifetime(handle, &client)?;
            if !elevated(&client.token) || client.token.user_sid != agent.user_sid {
                return Err(native(
                    "held MSI client must be native AMD64 in the same elevated guest identity"
                        .into(),
                ));
            }
            stage.revalidate().map_err(native)?;
            read_template()?;
            anchor_hold.revalidate().map_err(native)?;
            anchor.require_absent(relative)?;
            if machine_state(&capture.product_code) != NotRegistered || Instant::now() >= deadline {
                return Err(native(
                    "machine registration changed or installer deadline elapsed before resume"
                        .into(),
                ));
            }
            measured = Some((client, pid, birth));
            Ok(())
        })?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let exit = process.wait_for_exit(remaining);
    let cleanup = if exit.is_ok() {
        process.verify_empty_after_success()
    } else {
        process.cleanup()
    };
    let code = complete_install_wait(false, exit, cleanup, || None)?;
    if code != 0 {
        return Err(native(format!("machine x86 MSI client exited with {code}")));
    }
    process.verify_held_root_signaled()?;
    let (client, pid, birth) =
        measured.ok_or_else(|| native("held machine MSI client observation missing".into()))?;
    if held_process_identity(process.held_process())? != (pid, birth) {
        return Err(native("held machine MSI client lifetime changed".into()));
    }
    let registration = capture.after_install();
    if registration.after_install != Installed {
        return Err(failure(
            "completed machine x86 registration",
            ERROR_INVALID_DATA,
        ));
    }
    anchor_hold.revalidate().map_err(native)?;
    stage.revalidate().map_err(native)?;
    let (held, manifest) = hold_installed_payload_at(anchor, relative)?;
    let candidates = measured_candidates_for_scope(
        &held,
        &manifest,
        ExeInstallCaptureScope::MachineProgramFilesX86,
    )
    .map_err(native)?;
    if candidates.is_empty() {
        return Err(native(
            "captured machine MSI subtree has no measured x86 or x64 executable candidates".into(),
        ));
    }
    let (captured_payload, archive) =
        finish_installed_capture(&held, manifest, relative, Path::new(GENERIC_MSI_LOCAL_ROOT))?;
    if machine_state(&registration.product_code) != Installed {
        return Err(failure(
            "machine registration changed during capture",
            ERROR_INVALID_DATA,
        ));
    }
    anchor_hold.revalidate().map_err(native)?;
    stage.revalidate().map_err(native)?;
    read_template()?;
    archive
        .revalidate()
        .map_err(|error| native(error.to_string()))?;
    let discovery = MsiInstallDiscovery {
        product_code: registration.product_code,
        before_install: registration.before_install,
        after_install: registration.after_install,
        candidates: Vec::new(),
        candidate_scan_complete: false,
        reported_executable_outside_launch_root: false,
        current_user: None,
    };
    Ok(MachineX86MsiCaptureOutcome {
        discovery,
        captured_payload,
        archive,
        observation: MachineX86MsiCaptureObservation {
            package_template,
            installer_image_path: client.image_path,
            installer_process_id: pid,
            installer_lifetime_id: birth.to_string(),
            installer_token: client.token,
            process_session_id: client.process_session_id,
            token_session_id: client.token_session_id,
            agent_session_id,
            agent_user_sid: agent.user_sid,
            client_architecture: ApplicationArchitecture::X64,
            job_empty: true,
            root_absent_before: true,
            candidate_scan_complete: true,
            candidates,
        },
    })
}
pub struct CurrentUserMsiInstalledOperatorOutcome {
    pub discovery: aiw_provider_wsb::MsiInstallDiscovery,
    pub observation: aiw_provider_wsb::CurrentUserMsiInstalledOperatorObservation,
}

/// Repeat the exact reviewed per-user MSI capture in one fresh ordinary
/// account, verify fresh ProductCode/registration and selected held image,
/// then use the same ordinary logon through the already admitted fixed broker.
/// No captured ZIP is created or used; no different account or elevation.
pub fn execute_current_user_msi_installed_operator(
    request: &aiw_provider_wsb::ImportedMsiGuestRequest,
) -> Result<CurrentUserMsiInstalledOperatorOutcome, GuestMsiExecutionError> {
    use crate::{
        guest_assessment::{self, CaptureInstallerStage, Directories, InstalledBroker},
        guest_installed_operator::{
            InstalledOperatorArchitecturePolicy, InstalledOperatorContext,
            execute_installed_operator_in_session, hold_reviewed_installed_entry,
            hold_reviewed_installed_entry_for_architecture,
        },
        guest_msi_capture::{
            InstalledCaptureAnchor, hold_installed_payload_at, measured_candidates,
            measured_candidates_for_scope,
        },
        guest_standard_user::StandardUserSession,
    };
    use MsiMachineProductState::{Installed, NotRegistered};
    use aiw_provider_wsb::exe_install_capture::{
        ExeInstallCaptureScope, InstalledExeOperatorObservation,
    };
    use aiw_provider_wsb::{CurrentUserMsiInstalledOperatorObservation, GENERIC_MSI_LOCAL_ROOT};
    use aiw_token::{IntegrityLevel, TokenType};
    use std::path::Path;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};
    let native = GuestMsiExecutionError::Process;
    request.validate().map_err(|e| native(e.to_string()))?;
    let operation = &request.scenario;
    let contract = operation
        .current_user_installed_operator
        .as_ref()
        .filter(|_| operation.is_current_user_installed_operator())
        .ok_or_else(|| {
            native("reviewed current-user MSI installed operator contract required".into())
        })?;
    let relative = contract.root_relative_path.as_str();
    let intel_contract = contract.intel_capture.as_ref();
    guest_assessment::guard_no_impersonation().map_err(native)?;
    let agent = aiw_token::collect_current_process_token().map_err(|e| native(e.to_string()))?;
    if !agent.is_elevated
        || agent.is_app_container
        || agent.token_type != TokenType::Primary
        || !matches!(
            agent.integrity.level,
            IntegrityLevel::High | IntegrityLevel::System
        )
    {
        return Err(native(
            "native elevated interactive setup agent required for fresh ordinary MSI".into(),
        ));
    }
    let (agent_session_id, _) =
        guest_assessment::session_ids(unsafe { GetCurrentProcess() }, unsafe {
            GetCurrentProcessId()
        })
        .map_err(native)?;
    let mut agent_hold = guest_assessment::hold_agent(&request.agent_sha256).map_err(native)?;
    let local = stage_generic_msi(operation, request.installer_size_bytes)?;
    if local.observation().sha256 != request.installer_sha256
        || local.observation().sha256 != contract.source_installer_sha256
    {
        return Err(native(
            "fresh staged MSI differs from prior verified capture".into(),
        ));
    }
    if let Some(intel) = intel_contract {
        read_reviewed_intel_msi_template(&local, intel)?;
    }
    let stage = Directories::hold(Path::new(GENERIC_MSI_LOCAL_ROOT)).map_err(native)?;
    let capture = ProductCapture::before_install()?;
    if capture.before_install != NotRegistered
        || capture.product_code != contract.source_product_code
    {
        return Err(native(
            "fresh MSI ProductCode or machine registration differs from prior verified capture"
                .into(),
        ));
    }
    let session = StandardUserSession::establish_assessment().map_err(|(error, cleanup)| {
        native(format!(
            "ordinary MSI account establishment: {error}; partial account cleanup={cleanup:?}"
        ))
    })?;
    let mut launch_unsettled = false;
    let mut broker: Option<InstalledBroker> = None;
    let mut result = (|| {
        let context = session.context();
        context.validate().map_err(native)?;
        if context.user_sid == agent.user_sid {
            return Err(native(
                "fresh ordinary MSI account matches elevated setup agent".into(),
            ));
        }
        guest_assessment::protect_current_user_installer_stage(
            CaptureInstallerStage::Msi,
            &session,
            &local,
        )
        .map_err(native)?;
        let anchor_hold = Directories::hold(session.local_app_data()).map_err(native)?;
        let anchor = InstalledCaptureAnchor::CurrentUserPrograms(session.local_app_data());
        let guard = CurrentUserCaptureGuard {
            anchor,
            anchor_hold: &anchor_hold,
            stage: &stage,
            relative,
            agent_session_id,
            intel_contract,
        };
        let installed = execute_current_user_msi_install_in_session(
            operation,
            &local,
            capture,
            &session,
            Some(&guard),
            Some(CurrentUserBrokerLaunch {
                request,
                agent: &mut agent_hold,
                broker: &mut broker,
            }),
            &mut launch_unsettled,
        )?;
        let client = installed
            .observed_client
            .ok_or_else(|| native("actual ordinary MSI client observation absent".into()))?;
        let installer = installed
            .retained_installer
            .ok_or_else(|| native("actual held ordinary MSI installer job absent".into()))?;
        let (birth, authentication_id) = installed
            .installer_logon
            .ok_or_else(|| native("actual MSI installer logon absent".into()))?;
        if !installed.job_empty {
            return Err(native("ordinary MSI installer owned job unresolved".into()));
        }
        let intel_client = if let Some(intel) = intel_contract {
            let package_template = read_reviewed_intel_msi_template(&local, intel)?;
            let (pid, measured_birth) = installed
                .intel_client_lifetime
                .ok_or_else(|| native("held native Intel MSI client lifetime missing".into()))?;
            if pid != client.token.process_id || measured_birth.to_string() != birth {
                return Err(native(
                    "Intel MSI client lifetime differs from admitted ordinary installer".into(),
                ));
            }
            Some(aiw_provider_wsb::IntelMsiInstalledClientObservation {
                package_template,
                client_architecture: aiw_schema::ApplicationArchitecture::X64,
            })
        } else {
            None
        };
        let discovery = installed.discovery;
        // Recheck the actual registration/policy before the fixed stage2 GO
        // and again after application use, in the same admitted user context.
        let require_registration = || -> Result<(), GuestMsiExecutionError> {
            let ordinary = scoped_product_state(
                &discovery.product_code,
                Some(&context.user_sid),
                MSIINSTALLCONTEXT_USERUNMANAGED,
            );
            let managed = scoped_product_state(
                &discovery.product_code,
                Some(&context.user_sid),
                MSIINSTALLCONTEXT_USERMANAGED,
            );
            let machine = machine_state(&discovery.product_code);
            if ordinary != Installed || managed != NotRegistered || machine != NotRegistered {
                return Err(native(format!(
                    "ordinary MSI registration differs in installed context: ordinary={ordinary:?}, managed={managed:?}, machine={machine:?}"
                )));
            }
            refuse_elevated_installer_policy(context)
        };
        require_registration()?;
        anchor_hold.revalidate().map_err(native)?;
        stage.revalidate().map_err(native)?;
        let (held, manifest) = hold_installed_payload_at(anchor, relative)?;
        let scope = ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe;
        let candidates = if intel_contract.is_some() {
            measured_candidates_for_scope(&held, &manifest, scope).map_err(native)?
        } else {
            measured_candidates(&held, &manifest).map_err(native)?
        };
        let root = session.local_app_data().join("Programs").join(relative);
        let (entry_parent, selected) = if intel_contract.is_some() {
            hold_reviewed_installed_entry_for_architecture(
                &held,
                &candidates,
                &root,
                &contract.operator.selected,
                contract.operator.selected.architecture,
            )
            .map_err(native)?
        } else {
            hold_reviewed_installed_entry(&held, &candidates, &root, &contract.operator.selected)
                .map_err(native)?
        };
        let architecture_policy = if intel_contract.is_some() {
            InstalledOperatorArchitecturePolicy::for_exe_scope(
                scope,
                contract.operator.selected.architecture,
            )
            .map_err(native)?
        } else {
            InstalledOperatorArchitecturePolicy::LegacyX64
        };
        drop(held);
        let broker = broker
            .as_mut()
            .ok_or_else(|| native("admitted MSI broker absent".into()))?;
        let mut observed = InstalledExeOperatorObservation::empty();
        observed.selected = Some(contract.operator.selected.clone());
        let mut child_unsettled = false;
        require_registration()?;
        let used = execute_installed_operator_in_session(
            &contract.operator,
            &mut observed,
            &entry_parent,
            &selected,
            InstalledOperatorContext {
                user: &session,
                broker: Some((broker, &installer)),
                installer_authentication_id: Some(&authentication_id),
                architecture_policy,
                agent_session_id,
                agent_user_sid: &agent.user_sid,
            },
            &mut child_unsettled,
        );
        launch_unsettled = child_unsettled;
        used.map_err(|e| native(format!("ordinary MSI installer registration and selected image verified; installed app use: {e}")))?;
        require_registration()?;
        selected.revalidate().map_err(|e| native(e.to_string()))?;
        entry_parent.revalidate().map_err(native)?;
        local.revalidate().map_err(|e| native(e.to_string()))?;
        if let Some(intel) = intel_contract {
            read_reviewed_intel_msi_template(&local, intel)?;
        }
        anchor_hold.revalidate().map_err(native)?;
        stage.revalidate().map_err(native)?;
        agent_hold.revalidate().map_err(native)?;
        Ok((
            discovery,
            CurrentUserMsiInstalledOperatorObservation {
                intel_client,
                installer_creation_time_100ns: birth,
                installer_authentication_id: authentication_id,
                installer_image_path: client.image_path,
                process_session_id: client.process_session_id,
                token_session_id: client.token_session_id,
                agent_session_id: client.agent_session_id,
                agent_user_sid: agent.user_sid.clone(),
                job_empty: installed.job_empty,
                root_absent_before: true,
                candidate_scan_complete: true,
                operator: observed,
                account_cleanup: Default::default(),
            },
        ))
    })();
    if let Some(broker) = broker.take() {
        match broker.settle(result.is_ok()) {
            Ok(()) => launch_unsettled = false,
            Err(error) => {
                launch_unsettled = !error.cleanup_proven;
                result = Err(match result {
                    Ok(_) => native(format!(
                        "installed MSI broker settlement: {}",
                        error.message
                    )),
                    Err(prior) => native(format!(
                        "{prior}; installed MSI broker settlement: {}",
                        error.message
                    )),
                });
            }
        }
    }
    let cleanup = if launch_unsettled {
        session.defer_assessment_cleanup()
    } else {
        session.cleanup_assessment()
    };
    let (discovery, mut observation) = result.map_err(|e: GuestMsiExecutionError| {
        native(format!("{e}; one ordinary MSI account cleanup={cleanup:?}"))
    })?;
    if cleanup.environment_destroyed != Some(true)
        || cleanup.profile_unloaded != Some(true)
        || cleanup.account_deleted != Some(true)
        || !cleanup.errors.is_empty()
    {
        return Err(native(format!(
            "one ordinary MSI account cleanup not verified: {cleanup:?}"
        )));
    }
    observation.account_cleanup = cleanup;
    local.revalidate().map_err(|e| native(e.to_string()))?;
    stage.revalidate().map_err(native)?;
    Ok(CurrentUserMsiInstalledOperatorOutcome {
        discovery,
        observation,
    })
}
fn complete_install_wait(
    install_only: bool,
    mut exit: Result<i32, GuestMsiExecutionError>,
    cleanup: Result<(), GuestMsiExecutionError>,
    read_hint: impl FnOnce() -> Option<&'static str>,
) -> Result<i32, GuestMsiExecutionError> {
    if install_only
        && cleanup.is_ok()
        && let Err(GuestMsiExecutionError::ProcessTimeout { diagnostic, .. }) = &mut exit
    {
        *diagnostic = format!(
            ". Unverified installer log: {}",
            read_hint().unwrap_or("unavailable")
        );
    }
    crate::guest_msi::complete_process_operation(exit, cleanup)
}

fn discovery_log_hint() -> Option<&'static str> {
    use aiw_provider_wsb::{
        GENERIC_MSI_LOCAL_LOG, GENERIC_MSI_LOCAL_ROOT,
        msi_diagnostics::{MAX_MSI_INSTALL_LOG_BYTES, MsiInstallLogSummary},
    };
    use std::path::Path;

    let parents =
        crate::guest_assessment::Directories::hold(Path::new(GENERIC_MSI_LOCAL_ROOT)).ok()?;
    let limit = MAX_MSI_INSTALL_LOG_BYTES as u64;
    let log =
        crate::HeldApplicationFile::open_bounded(Path::new(GENERIC_MSI_LOCAL_LOG), limit).ok()?;
    let observed = log.observation();
    let final_path = observed
        .canonical_path
        .strip_prefix(r"\\?\")
        .unwrap_or(&observed.canonical_path);
    if observed.link_count != 1 || !final_path.eq_ignore_ascii_case(GENERIC_MSI_LOCAL_LOG) {
        return None;
    }
    let bytes = log.read_bounded(limit).ok()?;
    parents.revalidate().ok()?;
    Some(
        MsiInstallLogSummary::from_bytes(&bytes)
            .ok()?
            .discovery_timeout_hint(),
    )
}

/// Retain the ordinary directory chain as well as the executable. In
/// particular the fixed path cannot be rebound by renaming a directory after
/// the file is hashed. Inventory holds are read-only and never dispatch.
struct HeldInstalledMsiCandidate {
    image: crate::HeldApplicationFile,
    parents: crate::guest_assessment::Directories,
}

impl HeldInstalledMsiCandidate {
    fn open(path: &std::path::Path) -> Result<Self, GuestMsiExecutionError> {
        use std::path::{Component, Path};

        let root = Path::new(r"C:\Program Files");
        let relative = path
            .strip_prefix(root)
            .map_err(|_| failure("candidate outside Program Files", ERROR_INVALID_DATA))?;
        let parent = path
            .parent()
            .filter(|_| {
                !relative.as_os_str().is_empty()
                    && relative
                        .components()
                        .all(|part| matches!(part, Component::Normal(_)))
            })
            .ok_or_else(|| failure("candidate path", ERROR_INVALID_DATA))?;
        let parents = crate::guest_assessment::Directories::hold(parent)
            .map_err(GuestMsiExecutionError::Process)?;
        let image = crate::HeldApplicationFile::open_bounded(
            path,
            aiw_provider_wsb::MAX_MSI_CANDIDATE_BYTES,
        )
        .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
        let observation = image.observation();
        let actual = observation
            .canonical_path
            .strip_prefix(r"\\?\")
            .unwrap_or(&observation.canonical_path);
        if !path
            .to_str()
            .is_some_and(|path| actual.eq_ignore_ascii_case(path))
            || observation.link_count != 1
            || !image.has_msi_candidate_pe_signature()
        {
            return Err(failure("candidate file identity", ERROR_INVALID_DATA));
        }
        parents
            .revalidate()
            .map_err(GuestMsiExecutionError::Process)?;
        Ok(Self { parents, image })
    }
}

/// Evidence returned only after the observed process exits and its job is
/// confirmed empty. Provider teardown remains a separate gate.
pub struct ReviewedMsiNativeOutcome {
    pub discovery: aiw_provider_wsb::MsiInstallDiscovery,
    pub application_token: aiw_token::TokenEvidence,
    pub operator_context: Option<aiw_provider_wsb::StandardUserRuntimeContext>,
    pub process_id: u32,
    pub exit_code: i32,
    pub graceful_close_requested: bool,
    pub document_edit: Option<aiw_provider_wsb::ReviewedMsiDocumentEdit>,
    pub operator_artifact: Option<(aiw_provider_wsb::OperatorArtifactContract, Vec<u8>)>,
}

/// Runs only inside the already approved disposable worker. The selected
/// image stays held from fresh measurement through suspended verification,
/// window observation and job cleanup.
pub fn execute_reviewed_msi_launch(
    operation: &aiw_provider_wsb::CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<ReviewedMsiNativeOutcome, GuestMsiExecutionError> {
    use crate::{
        guest_msi::{GuestProcess, complete_process_operation, require_visible_process_window},
        guest_standard_user::StandardUserSession,
    };
    use std::{
        os::windows::io::AsRawHandle,
        path::Path,
        time::{Duration, Instant},
    };
    use windows::Win32::{
        Foundation::HANDLE,
        System::Threading::{PROCESS_NAME_WIN32, QueryFullProcessImageNameW},
    };

    if !operation.is_reviewed_launch() || operation.validate().is_err() {
        return Err(failure("reviewed launch contract", ERROR_INVALID_DATA));
    }
    let reviewed = operation
        .reviewed_entry_point
        .as_ref()
        .ok_or_else(|| failure("missing reviewed launch selection", ERROR_INVALID_DATA))?;
    let discovery = execute_generic_msi_install(operation, expected_bytes)?;
    let matched = discovery
        .match_reviewed_candidate(&reviewed.product_code, &reviewed.candidate)
        .ok_or_else(|| {
            failure(
                "fresh registration differs from reviewed candidate",
                ERROR_INVALID_DATA,
            )
        })?;
    let held = HeldInstalledMsiCandidate::open(Path::new(&operation.launch_path))?;
    let image = held.image.observation();
    if image.size_bytes != matched.size_bytes || image.sha256 != matched.sha256 {
        return Err(failure(
            "held executable differs from reviewed candidate",
            ERROR_INVALID_DATA,
        ));
    }
    let ordinary = StandardUserSession::establish()?;
    let document = if operation.is_reviewed_document_edit() {
        Some(ordinary.impersonate(|| {
            crate::FixedGuestDocument::prepare_at(ordinary.document_root())
                .map_err(GuestMsiExecutionError::Process)
        })?)
    } else {
        None
    };
    let artifact = operation
        .operator_artifact
        .as_ref()
        .map(|contract| {
            let input = contract
                .input
                .as_ref()
                .map(crate::guest_msi::read_reviewed_operator_input)
                .transpose()?;
            ordinary.impersonate(|| {
                crate::guest_document::OperatorGuestArtifact::prepare_at(
                    ordinary.document_root(),
                    contract,
                    input.as_deref(),
                )
                .map_err(GuestMsiExecutionError::Process)
            })
        })
        .transpose()?;
    let mut reviewed_input = None;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(
            operation.process_wait_timeout_seconds.into(),
        ))
        .ok_or_else(|| failure("launch deadline", ERROR_INVALID_DATA))?;
    let (application, application_token) = GuestProcess::start_standard_user_checked(
        &operation.launch_path,
        &operation.effective_launch_arguments(),
        &ordinary,
        |process| {
            let mut path = [0u16; 1024];
            let mut len = path.len() as u32;
            // SAFETY: process is the still-suspended owned handle; path is
            // writable for the specified length.
            unsafe {
                QueryFullProcessImageNameW(
                    HANDLE(process.as_raw_handle()),
                    PROCESS_NAME_WIN32,
                    PWSTR(path.as_mut_ptr()),
                    &mut len,
                )
            }
            .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
            let observed = path
                .get(..len as usize)
                .and_then(|chars| String::from_utf16(chars).ok())
                .ok_or_else(|| failure("suspended image path", ERROR_INVALID_DATA))?;
            if !observed
                .strip_prefix(r"\\?\")
                .unwrap_or(&observed)
                .eq_ignore_ascii_case(&operation.launch_path)
            {
                return Err(failure("suspended image path differs", ERROR_INVALID_DATA));
            }
            held.parents
                .revalidate()
                .map_err(GuestMsiExecutionError::Process)?;
            held.image
                .revalidate()
                .map_err(|error| GuestMsiExecutionError::Process(error.to_string()))?;
            if let Some(document) = &document {
                let initial_sha256 = ordinary.impersonate(|| {
                    document
                        .observe_initial()
                        .map_err(GuestMsiExecutionError::Process)
                })?;
                reviewed_input = Some((document, initial_sha256));
            }
            if let Some(artifact) = &artifact {
                ordinary.impersonate(|| {
                    artifact
                        .verify_initial()
                        .map_err(GuestMsiExecutionError::Process)
                })?;
            }
            if Instant::now() >= deadline {
                return Err(failure(
                    "launch deadline exceeded before resume",
                    ERROR_INVALID_DATA,
                ));
            }
            Ok(())
        },
    )?;
    let result = (|| {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(failure("window deadline exceeded", ERROR_INVALID_DATA));
        }
        let window = application.wait_for_window(remaining)?;
        if Instant::now() >= deadline {
            return Err(failure(
                "window observed after deadline",
                ERROR_INVALID_DATA,
            ));
        }
        if application.collect_token()? != application_token {
            return Err(failure(
                "application token changed after launch",
                ERROR_INVALID_DATA,
            ));
        }
        let (exit_code, graceful_close_requested) =
            if let Some(seconds) = operation.interactive_session_seconds {
                require_visible_process_window(
                    window,
                    application.process_id(),
                    "reviewed application window",
                )?;
                let exit_code = application
                    .wait_for_exit(Duration::from_secs(seconds.into()))
                    .map_err(|error| {
                        GuestMsiExecutionError::Process(format!(
                            "reviewed operator session did not complete: {error}"
                        ))
                    })?;
                (exit_code, false)
            } else if operation.closes_reviewed_window_sequence() {
                let exit_code = application.close_reviewed_windows(Duration::from_secs(
                    operation.graceful_close_timeout_seconds.into(),
                ))?;
                (exit_code, true)
            } else {
                application.request_visible_window_close(window)?;
                let exit_code = application.wait_for_exit(Duration::from_secs(
                    operation.graceful_close_timeout_seconds.into(),
                ))?;
                (exit_code, true)
            };
        if exit_code != operation.expected_exit_code {
            return Err(GuestMsiExecutionError::Process(format!(
                "reviewed application exited with {exit_code}"
            )));
        }
        Ok((exit_code, graceful_close_requested))
    })();
    let cleanup = if result.is_ok() {
        application.verify_empty_after_success()
    } else {
        application.cleanup()
    };
    let (exit_code, graceful_close_requested) = complete_process_operation(result, cleanup)?;
    let document_edit = reviewed_input
        .map(|(document, initial_sha256)| {
            let saved_sha256 = ordinary.impersonate(|| {
                document
                    .observe_expected()
                    .map_err(GuestMsiExecutionError::Process)?
                    .ok_or_else(|| {
                        GuestMsiExecutionError::Process(
                            "saved guest document differs from the approved edit".into(),
                        )
                    })
            })?;
            Ok::<_, GuestMsiExecutionError>(aiw_provider_wsb::ReviewedMsiDocumentEdit {
                initial_sha256,
                saved_sha256,
            })
        })
        .transpose()?;
    let operator_artifact = artifact
        .map(|artifact| {
            let bytes = ordinary.impersonate(|| {
                artifact
                    .observe_output()
                    .map_err(GuestMsiExecutionError::Process)
            })?;
            let contract = operation.operator_artifact.clone().ok_or_else(|| {
                failure("operator artifact contract disappeared", ERROR_INVALID_DATA)
            })?;
            Ok::<_, GuestMsiExecutionError>((contract, bytes))
        })
        .transpose()?;
    Ok(ReviewedMsiNativeOutcome {
        document_edit,
        operator_artifact,
        discovery,
        application_token,
        operator_context: operation
            .is_reviewed_operator_session()
            .then(|| ordinary.context().clone()),
        process_id: application.process_id(),
        exit_code,
        graceful_close_requested,
    })
}

// INSTALLSTATE values from the Windows SDK msi.h.
const INSTALLSTATE_NOTUSED: i32 = -7;
const INSTALLSTATE_ABSENT: i32 = 2;
const INSTALLSTATE_LOCAL: i32 = 3;
const INSTALLSTATE_SOURCE: i32 = 4;

/// A successful nonlocal result is not a candidate. Unexpected lookup results
/// and malformed local paths leave the inventory incomplete.
fn decode_component_path(state: i32, buffer: &[u16], length: u32) -> Result<Option<String>, ()> {
    match state {
        INSTALLSTATE_NOTUSED | INSTALLSTATE_ABSENT | INSTALLSTATE_SOURCE => Ok(None),
        INSTALLSTATE_LOCAL => {
            let length = length as usize;
            // On insufficient space MSI reports the required count excluding
            // the terminator; a complete result must include room for it.
            if length == 0 || buffer.get(length) != Some(&0) || buffer[..length].contains(&0) {
                return Err(());
            }
            String::from_utf16(&buffer[..length])
                .map(Some)
                .map_err(|_| ())
        }
        _ => Err(()),
    }
}

/// This is a lexical observation only. Never open an outside path or report
/// its name. Ignore ambiguous paths rather than misclassifying them.
fn executable_outside_launch_root(text: &str) -> bool {
    let bytes = text.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphabetic)
        || bytes.get(1..3) != Some(b":\\")
        || !text.to_ascii_lowercase().ends_with(".exe")
    {
        return false;
    }
    if !text[3..].split('\\').all(|part| {
        !part.is_empty()
            && !part.ends_with(['.', ' '])
            && !part.contains([':', '/', '"', '<', '>', '|', '*', '?'])
            && !part.chars().any(char::is_control)
    }) {
        return false;
    }
    let root = r"C:\Program Files\";
    !text
        .get(..root.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(root))
}

fn component_candidates(
    product_code: &str,
) -> (Vec<aiw_provider_wsb::MsiLaunchCandidate>, bool, bool) {
    use aiw_provider_wsb::{MAX_MSI_LAUNCH_CANDIDATES, MsiLaunchCandidate};
    use std::path::Path;

    fn text(record: &MsiHandle, field: u32) -> Option<String> {
        let mut buffer = [0u16; 260];
        let mut length = buffer.len() as u32;
        // SAFETY: a live fetched record, fixed column, and a writable bounded buffer.
        let result = unsafe {
            MsiRecordGetStringW(record.0, field, PWSTR(buffer.as_mut_ptr()), &mut length)
        };
        let text = buffer.get(..length as usize)?;
        (result == ERROR_SUCCESS)
            .then(|| String::from_utf16(text).ok())
            .flatten()
    }
    let mut database = 0;
    // SAFETY: fixed, read-only file and live output.
    let code = unsafe {
        MsiOpenDatabaseW(
            w!(r"C:\AIW\Tools\application.msi"),
            PCWSTR::null(),
            &mut database,
        )
    };
    let Ok(database) = handle_result(code, database, "component database open") else {
        return (Vec::new(), false, false);
    };
    let mut view = 0;
    // SAFETY: a live database and a fixed read-only join over component key files.
    let code = unsafe {
        MsiDatabaseOpenViewW(
            database.0,
            w!(
                "SELECT `Component`.`ComponentId`, `File`.`FileName` FROM `Component`, `File` WHERE `Component`.`Component` = `File`.`Component_` AND `Component`.`KeyPath` = `File`.`File`"
            ),
            &mut view,
        )
    };
    let Ok(view) = handle_result(code, view, "component view open") else {
        return (Vec::new(), false, false);
    };
    // SAFETY: valid view with no parameter record.
    if unsafe { MsiViewExecute(view.0, 0) } != ERROR_SUCCESS {
        return (Vec::new(), false, false);
    }
    let product: Vec<u16> = product_code.encode_utf16().chain(Some(0)).collect();
    let mut candidates: Vec<MsiLaunchCandidate> = Vec::new();
    let mut hits = 0;
    let mut complete = true;
    let mut outside_launch_root = false;
    for _ in 0..4096 {
        let mut record = 0;
        // SAFETY: live executed view and writable record handle.
        let code = unsafe { MsiViewFetch(view.0, &mut record) };
        if code == ERROR_NO_MORE_ITEMS {
            return (candidates, complete, outside_launch_root);
        }
        let Ok(record) = handle_result(code, record, "component fetch") else {
            break;
        };
        let (Some(component), Some(file_name)) = (text(&record, 1), text(&record, 2)) else {
            complete = false;
            continue;
        };
        if component.is_empty() || !file_name.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        hits += 1;
        if hits > MAX_MSI_LAUNCH_CANDIDATES {
            break;
        }
        let component = component.to_ascii_uppercase();
        if validate_msi_product_code(&component).is_err() {
            complete = false;
            continue;
        }
        let identifier: Vec<u16> = component.encode_utf16().chain(Some(0)).collect();
        let mut buffer = [0u16; 260];
        let mut length = buffer.len() as u32;
        // SAFETY: terminated canonical identities, explicit machine context with
        // null SID, and a fixed writable path buffer.
        let state = unsafe {
            MsiGetComponentPathExW(
                PCWSTR(product.as_ptr()),
                PCWSTR(identifier.as_ptr()),
                PCWSTR::null(),
                MSIINSTALLCONTEXT_MACHINE,
                PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        };
        let text = match decode_component_path(state, &buffer, length) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(()) => {
                complete = false;
                continue;
            }
        };
        let path = Path::new(&text);
        let Ok(relative) = path.strip_prefix(r"C:\Program Files") else {
            outside_launch_root |= executable_outside_launch_root(&text);
            continue;
        };
        let Some(relative) = relative.to_str() else {
            continue;
        };
        if relative.is_empty()
            || relative.len() > 240
            || !relative.to_ascii_lowercase().ends_with(".exe")
        {
            continue;
        }
        let Ok(held) = HeldInstalledMsiCandidate::open(path) else {
            complete = false;
            continue;
        };
        let observation = held.image.observation();
        if !candidates
            .iter()
            .any(|item| item.relative_path.eq_ignore_ascii_case(relative))
        {
            candidates.push(MsiLaunchCandidate {
                relative_path: relative.into(),
                component_code: component,
                sha256: observation.sha256.clone(),
                size_bytes: observation.size_bytes,
            });
        }
    }
    (candidates, false, outside_launch_root)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_only_timeout_adds_a_hint_only_after_successful_cleanup() {
        let timeout = || {
            Err(GuestMsiExecutionError::ProcessTimeout {
                process_id: 17,
                seconds: 300,
                diagnostic: String::new(),
            })
        };
        let original = "fixed guest process operation failed: fixed guest process 17 timed out after 300 seconds";
        for hint in [None, Some("last parsed action start was InstallFiles")] {
            let failure = complete_install_wait(true, timeout(), Ok(()), || hint).unwrap_err();
            assert_eq!(
                failure.to_string(),
                format!(
                    "{original}. Unverified installer log: {}",
                    hint.unwrap_or("unavailable")
                )
            );
        }
        let no_capture = || -> Option<&'static str> { panic!("unexpected log read") };
        assert_eq!(
            complete_install_wait(false, timeout(), Ok(()), no_capture)
                .unwrap_err()
                .to_string(),
            original
        );
        assert_eq!(
            complete_install_wait(true, Ok(0), Ok(()), no_capture).unwrap(),
            0
        );
        assert_eq!(
            complete_install_wait(true, Ok(1603), Ok(()), no_capture).unwrap(),
            1603
        );
        let wait_error = GuestMsiExecutionError::Process("wait failed".into());
        let expected_error = wait_error.to_string();
        assert_eq!(
            complete_install_wait(true, Err(wait_error), Ok(()), no_capture)
                .unwrap_err()
                .to_string(),
            expected_error
        );
        let cleanup_error = GuestMsiExecutionError::Process("cleanup failed".into());
        let failed = complete_install_wait(true, timeout(), Err(cleanup_error), no_capture)
            .unwrap_err()
            .to_string();
        assert!(failed.contains(original) && failed.contains("containment cleanup also failed"));
    }

    #[test]
    fn component_path_distinguishes_nonlocal_candidates_from_incomplete_lookup() {
        let path = r"C:\Program Files\Example\example.exe";
        let buffer: Vec<_> = path.encode_utf16().chain(Some(0)).collect();
        let length = (buffer.len() - 1) as u32;
        assert_eq!(
            decode_component_path(INSTALLSTATE_LOCAL, &buffer, length),
            Ok(Some(path.to_owned()))
        );
        for state in [
            INSTALLSTATE_NOTUSED,
            INSTALLSTATE_ABSENT,
            INSTALLSTATE_SOURCE,
        ] {
            assert_eq!(decode_component_path(state, &[], 0), Ok(None));
        }
        for state in [-6, -4, -3, -2, -1, 0] {
            assert!(decode_component_path(state, &buffer, length).is_err());
        }
        assert!(decode_component_path(INSTALLSTATE_LOCAL, &buffer, 0).is_err());
        assert!(decode_component_path(INSTALLSTATE_LOCAL, &buffer, length + 1).is_err());
        assert!(decode_component_path(INSTALLSTATE_LOCAL, &buffer, length + 2).is_err());
        assert!(decode_component_path(INSTALLSTATE_LOCAL, &[65, 66], 1).is_err());
        assert!(decode_component_path(INSTALLSTATE_LOCAL, &[65, 0, 66, 0], 3).is_err());
        assert!(decode_component_path(INSTALLSTATE_LOCAL, &[0xd800, 0], 1).is_err());
    }

    #[test]
    fn outside_launch_root_is_a_bounded_path_free_observation() {
        assert!(executable_outside_launch_root(
            r"C:\Users\Example\AppData\Local\Vendor\tool.EXE"
        ));
        assert!(executable_outside_launch_root(r"D:\Apps\tool.exe"));
        assert!(executable_outside_launch_root(
            r"C:\Program Files (x86)\Tool\tool.exe"
        ));
        for path in [
            r"c:\program files\Tool\tool.exe",
            r"C:\Program Files\Tool\tool.exe",
            r"C:\Apps\..\Tool\tool.exe",
            r"C:\Apps\.\tool.exe",
            r"C:\Apps\\tool.exe",
            r"C:\Apps\tool.exe:stream.exe",
            r"C:\Apps\not-an-executable.dll",
            r"C:tool.exe",
            r"\\server\share\tool.exe",
            r"\\?\C:\Apps\tool.exe",
        ] {
            assert!(!executable_outside_launch_root(path), "{path}");
        }
    }

    #[test]
    fn installed_candidate_rejects_outside_and_parent_traversal_paths() {
        use std::path::Path;
        for path in [
            r"C:\Windows\System32\notepad.exe",
            r"C:\Program Files\..\Windows\System32\notepad.exe",
            r"C:\Program Files",
            r"relative.exe",
        ] {
            assert!(HeldInstalledMsiCandidate::open(Path::new(path)).is_err());
        }
    }

    #[test]
    fn product_identity_requires_one_complete_guid() {
        let text = "{a1234567-89ab-cdef-0123-456789abcdef}";
        let value: Vec<_> = text.encode_utf16().chain(Some(0)).collect();
        assert_eq!(
            canonical_product_code(&value, 38).unwrap(),
            text.to_ascii_uppercase()
        );
        assert!(canonical_product_code(&value, 37).is_err());
        assert!(canonical_product_code(&value[..38], 38).is_err());
        let mut invalid = value.clone();
        invalid[4] = 0;
        assert!(canonical_product_code(&invalid, 38).is_err());
        invalid[4] = 0xd800;
        assert!(canonical_product_code(&invalid, 38).is_err());
    }

    #[test]
    fn registration_errors_are_never_installed_or_not_registered() {
        assert_eq!(
            decode_machine_state(1605, &[], 0),
            MsiMachineProductState::NotRegistered
        );
        assert_eq!(
            decode_machine_state(0, &[49, 0], 1),
            MsiMachineProductState::Advertised
        );
        assert_eq!(
            decode_machine_state(0, &[53, 0], 1),
            MsiMachineProductState::Installed
        );
        for (code, value, length) in [
            (5, vec![53, 0], 1),
            (234, vec![53, 0], 9),
            (0, vec![53, 53], 1),
            (0, vec![50, 0], 1),
            (0, vec![], 0),
        ] {
            assert!(matches!(
                decode_machine_state(code, &value, length),
                MsiMachineProductState::Unavailable { .. }
            ));
        }
    }
}

#[cfg(test)]
mod template_tests {
    use super::{decode_msi_template, read_msi_template};

    #[test]
    #[ignore = "requires exact reviewed local harmless MSI test fixture"]
    fn held_msi_summary_template_from_reviewed_fixture() {
        let path = std::env::var_os("AIW_MSI_TEMPLATE_FIXTURE").expect("fixture path");
        let expected_sha =
            std::env::var("AIW_MSI_TEMPLATE_FIXTURE_SHA256").expect("fixture SHA-256");
        let expected_template =
            std::env::var("AIW_MSI_TEMPLATE_FIXTURE_VALUE").expect("fixture template");
        let held =
            crate::HeldApplicationFile::open_bounded(std::path::Path::new(&path), 16 * 1024 * 1024)
                .unwrap();
        assert_eq!(held.observation().sha256, expected_sha);
        assert_eq!(read_msi_template(&held).unwrap(), expected_template);
        held.revalidate().unwrap();
    }

    #[test]
    fn msi_summary_template_requires_exact_bounded_string() {
        let value: Vec<u16> = "Intel;1033".encode_utf16().chain(Some(0)).collect();
        assert_eq!(decode_msi_template(30, &value, 10).unwrap(), "Intel;1033");
        assert!(decode_msi_template(3, &value, 10).is_err());
        assert!(decode_msi_template(30, &value, 9).is_err());
        assert!(decode_msi_template(30, &value, 257).is_err());
        assert!(decode_msi_template(30, &[0], 0).is_err());
    }
}
