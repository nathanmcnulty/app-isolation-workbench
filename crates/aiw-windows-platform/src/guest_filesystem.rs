//! Bounded read-only filesystem evidence for reviewed guest profile scopes.
//!
//! Callers resolve typed scopes below the independently measured user profile.
//! Historical fixed-profile wrappers retain their original scope. Every directory and
//! file is opened relative to a retained parent handle with write and delete
//! sharing excluded, and reparse points are recorded as incomplete evidence
//! rather than traversed.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::mem::size_of;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aiw_provider_wsb::{
    ApplicationFileEntry, ApplicationFileRoot, ApplicationFilesystemSnapshot,
    FilesystemCaptureIssue, FilesystemCaptureIssueReason,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA, FILE_SHARE_READ, READ_CONTROL, SYNCHRONIZE,
};

use crate::exact_dispose::{
    basic_info, file_size, filesystem_capture_directory_entries, hash_file,
    reject_case_sensitive_directory, stable_id, standard_info,
};
use crate::workspace::raw_handle;

const INSTALLATION_ROOT: &str = r"C:\Program Files\Notepad++";
const APPLICATION_DIRECTORY: &str = "Notepad++";
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(30);
const MAXIMUM_FILES: usize = 4096;
const MAXIMUM_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAXIMUM_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_RELATIVE_PATH_BYTES: usize = 1024;
const MAXIMUM_DIRECTORY_DEPTH: u8 = 64;
const FILE_DIRECTORY_OPEN_OPTION: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_OPEN_OPTION: u32 = 0x0000_0040;
const FILE_SYNCHRONOUS_IO_NONALERT_OPTION: u32 = 0x0000_0020;
const FILE_OPEN_DISPOSITION: u32 = 0x0000_0001;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;

const FIXED_ROOTS: [ApplicationFileRoot; 3] = [
    ApplicationFileRoot::Installation,
    ApplicationFileRoot::RoamingAppData,
    ApplicationFileRoot::LocalAppData,
];

#[repr(C)]
struct NtUnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct NtObjectAttributes {
    length: u32,
    root_directory: *mut c_void,
    object_name: *mut NtUnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct NtIoStatusBlock {
    status: i32,
    information: usize,
}

enum OpenChildError {
    NotFound,
    Other,
}

unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut *mut c_void,
        desired_access: u32,
        object_attributes: *mut NtObjectAttributes,
        io_status_block: *mut NtIoStatusBlock,
        allocation_size: *mut i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> i32;
}

#[derive(Clone, Copy)]
struct CaptureLimits {
    maximum_files: usize,
    maximum_total_bytes: u64,
    maximum_file_bytes: u64,
    maximum_path_bytes: usize,
    maximum_nodes: usize,
    strict_operator_scope: bool,
    timeout: Duration,
}

const FIXED_LIMITS: CaptureLimits = CaptureLimits {
    maximum_files: MAXIMUM_FILES,
    maximum_total_bytes: MAXIMUM_TOTAL_BYTES,
    maximum_file_bytes: MAXIMUM_FILE_BYTES,
    maximum_path_bytes: MAXIMUM_RELATIVE_PATH_BYTES,
    maximum_nodes: usize::MAX,
    strict_operator_scope: false,
    timeout: SNAPSHOT_TIMEOUT,
};

const OPERATOR_LIMITS: CaptureLimits = CaptureLimits {
    maximum_files: aiw_provider_wsb::operator_state::OPERATOR_STATE_MAX_FILES,
    maximum_total_bytes: aiw_provider_wsb::operator_state::OPERATOR_STATE_MAX_TOTAL_FILE_BYTES,
    maximum_file_bytes: aiw_provider_wsb::operator_state::OPERATOR_STATE_MAX_FILE_BYTES,
    maximum_path_bytes: aiw_provider_wsb::operator_state::OPERATOR_STATE_MAX_METADATA_PATH,
    maximum_nodes: 256,
    strict_operator_scope: true,
    timeout: Duration::from_secs(10),
};

struct CaptureState {
    started: Instant,
    limits: CaptureLimits,
    entries: Vec<ApplicationFileEntry>,
    issues: BTreeSet<(ApplicationFileRoot, FilesystemCaptureIssueReason)>,
    total_bytes: u64,
    visited_nodes: usize,
}

impl CaptureState {
    fn new(limits: CaptureLimits) -> Self {
        Self {
            started: Instant::now(),
            limits,
            entries: Vec::new(),
            issues: BTreeSet::new(),
            total_bytes: 0,
            visited_nodes: 0,
        }
    }

    fn incomplete(&mut self, root: ApplicationFileRoot, reason: FilesystemCaptureIssueReason) {
        self.issues.insert((root, reason));
    }

    fn expired(&self) -> bool {
        self.started.elapsed() > self.limits.timeout
    }

    fn finish(mut self, roots: &[ApplicationFileRoot]) -> ApplicationFilesystemSnapshot {
        self.entries.sort_by(|left, right| {
            (left.root, left.path.to_ascii_lowercase())
                .cmp(&(right.root, right.path.to_ascii_lowercase()))
        });
        let issues = self
            .issues
            .into_iter()
            .map(|(root, reason)| FilesystemCaptureIssue { root, reason })
            .collect();
        let snapshot = ApplicationFilesystemSnapshot {
            entries: self.entries,
            issues,
        };
        if snapshot.validate().is_ok() {
            snapshot
        } else {
            // The collector must never turn a validation discrepancy into a
            // guest-agent panic or silently emit invalid authority.  A bounded
            // all-incomplete snapshot preserves the fail-closed meaning.
            ApplicationFilesystemSnapshot {
                entries: Vec::new(),
                issues: roots
                    .iter()
                    .copied()
                    .map(|root| FilesystemCaptureIssue {
                        root,
                        reason: FilesystemCaptureIssueReason::Unreadable,
                    })
                    .collect(),
            }
        }
    }
}

/// Captures the three fixed Notepad++ roots in the guest.  An unavailable,
/// malformed, reparse-backed, changing, or over-limit root is represented in
/// `issues`; missing Notepad++ roots are ordinary empty observations.
#[must_use]
pub fn snapshot_fixed_notepad_files() -> ApplicationFilesystemSnapshot {
    let roots = [
        (
            ApplicationFileRoot::Installation,
            Ok(PathBuf::from(INSTALLATION_ROOT)),
        ),
        (
            ApplicationFileRoot::RoamingAppData,
            application_data_root("APPDATA"),
        ),
        (
            ApplicationFileRoot::LocalAppData,
            application_data_root("LOCALAPPDATA"),
        ),
    ];
    snapshot_roots(&roots, FIXED_LIMITS)
}

/// Captures the fixed installation root and the two profile roots selected by
/// the standard-user launch boundary.  Paths are native-owned and only used
/// for the reviewed Notepad++ profile.
pub(crate) fn snapshot_fixed_notepad_files_for_user(
    roaming_app_data: &Path,
    local_app_data: &Path,
) -> ApplicationFilesystemSnapshot {
    let roots = [
        (
            ApplicationFileRoot::Installation,
            Ok(PathBuf::from(INSTALLATION_ROOT)),
        ),
        (
            ApplicationFileRoot::RoamingAppData,
            Ok(roaming_app_data.join(APPLICATION_DIRECTORY)),
        ),
        (
            ApplicationFileRoot::LocalAppData,
            Ok(local_app_data.join(APPLICATION_DIRECTORY)),
        ),
    ];
    snapshot_roots(&roots, FIXED_LIMITS)
}

fn application_data_root(variable: &str) -> Result<PathBuf, ()> {
    let value = std::env::var_os(variable).ok_or(())?;
    let path = PathBuf::from(value);
    if !safe_guest_absolute_path(&path) {
        return Err(());
    }
    Ok(path.join(APPLICATION_DIRECTORY))
}

fn safe_guest_absolute_path(path: &Path) -> bool {
    let Some(value) = path.to_str() else {
        return false;
    };
    let bytes = value.as_bytes();
    bytes.len() >= 4
        && matches!(bytes[0], b'C' | b'c')
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && value.len() <= 32_000
        && !value.contains(['/', '\0'])
        && value.split('\\').skip(1).all(safe_leaf)
}

fn snapshot_roots(
    roots: &[(ApplicationFileRoot, Result<PathBuf, ()>)],
    limits: CaptureLimits,
) -> ApplicationFilesystemSnapshot {
    snapshot_roots_with(roots, limits, open_root)
}

#[cfg(test)]
fn snapshot_fixture_roots(
    roots: &[(ApplicationFileRoot, Result<PathBuf, ()>)],
    limits: CaptureLimits,
) -> ApplicationFilesystemSnapshot {
    snapshot_roots_with(roots, limits, open_fixture_root)
}

fn snapshot_roots_with(
    roots: &[(ApplicationFileRoot, Result<PathBuf, ()>)],
    limits: CaptureLimits,
    open: fn(&Path) -> Result<Option<File>, FilesystemCaptureIssueReason>,
) -> ApplicationFilesystemSnapshot {
    let mut state = CaptureState::new(limits);
    for (root, path) in roots {
        if state.expired() {
            state.incomplete(*root, FilesystemCaptureIssueReason::LimitExceeded);
            continue;
        }
        let Ok(path) = path else {
            state.incomplete(*root, FilesystemCaptureIssueReason::Unreadable);
            continue;
        };
        let directory = match open(path) {
            Ok(Some(directory)) => directory,
            Ok(None) => continue,
            Err(reason) => {
                state.incomplete(*root, reason);
                continue;
            }
        };
        capture_directory(*root, &directory, "", 0, &mut state);
    }
    if state.expired() {
        for (root, _) in roots {
            state.incomplete(*root, FilesystemCaptureIssueReason::LimitExceeded);
        }
    }
    state.finish(&FIXED_ROOTS)
}

/// Observe exactly the ordinary profile directory named in the reviewed
/// operator scope (including in a restricted run). This is not a discovery of
/// AppContainer redirection or all application files. The user context comes
/// from the measured standard-user session, not from environment strings or
/// an application-controlled path. Never capture a hard-linked file in this
/// generic scope.
pub(crate) fn snapshot_operator_files(
    scope: &aiw_schema::OperatorStateFileScope,
    context: &aiw_provider_wsb::StandardUserRuntimeContext,
) -> aiw_provider_wsb::OperatorFilesystemObservation {
    let root = aiw_provider_wsb::operator_state::file_root(scope.root);
    let base = match root {
        ApplicationFileRoot::RoamingAppData => &context.roaming_app_data,
        ApplicationFileRoot::LocalAppData => &context.local_app_data,
        ApplicationFileRoot::Installation => {
            unreachable!("operator file root enum is profile-only")
        }
    };
    let path = if context.validate().is_ok()
        && aiw_schema::valid_operator_state_relative_path(&scope.relative_path)
    {
        Ok(Path::new(base).join(&scope.relative_path))
    } else {
        Err(())
    };
    snapshot_operator_root(
        root,
        path.as_deref().map_err(|_| ()),
        open_reviewed_operator_root,
    )
}

pub(crate) fn unavailable_operator_files(
    scope: &aiw_schema::OperatorStateFileScope,
) -> aiw_provider_wsb::OperatorFilesystemObservation {
    snapshot_operator_root(
        aiw_provider_wsb::operator_state::file_root(scope.root),
        Err(()),
        open_reviewed_operator_root,
    )
}

fn snapshot_operator_root(
    root: ApplicationFileRoot,
    path: Result<&Path, ()>,
    open: fn(&Path) -> Result<Option<File>, FilesystemCaptureIssueReason>,
) -> aiw_provider_wsb::OperatorFilesystemObservation {
    let mut state = CaptureState::new(OPERATOR_LIMITS);
    let present = match path
        .map_err(|_| FilesystemCaptureIssueReason::Unreadable)
        .and_then(open)
    {
        Ok(Some(directory)) => {
            capture_directory(root, &directory, "", 0, &mut state);
            Some(true)
        }
        Ok(None) => Some(false),
        Err(reason) => {
            state.incomplete(root, reason);
            None
        }
    };
    if state.expired() {
        state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
    }
    let snapshot = state.finish(&[root]);
    aiw_provider_wsb::OperatorFilesystemObservation {
        root_present: if present == Some(false) && !snapshot.issues.is_empty() {
            None
        } else {
            present
        },
        snapshot,
    }
}

#[cfg(test)]
fn open_fixture_root(path: &Path) -> Result<Option<File>, FilesystemCaptureIssueReason> {
    let file = match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FilesystemCaptureIssueReason::Unreadable),
    };
    let info = basic_info(&file).map_err(|_| FilesystemCaptureIssueReason::Unreadable)?;
    if is_reparse_attributes(info.dwFileAttributes) {
        return Err(FilesystemCaptureIssueReason::ReparsePoint);
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(FilesystemCaptureIssueReason::Unreadable);
    }
    Ok(Some(file))
}

fn open_root(path: &Path) -> Result<Option<File>, FilesystemCaptureIssueReason> {
    open_root_with_policy(path, false)
}

fn open_reviewed_operator_root(path: &Path) -> Result<Option<File>, FilesystemCaptureIssueReason> {
    open_root_with_policy(path, true)
}

fn open_root_with_policy(
    path: &Path,
    require_canonical: bool,
) -> Result<Option<File>, FilesystemCaptureIssueReason> {
    if !safe_guest_absolute_path(path) {
        return Err(FilesystemCaptureIssueReason::Unreadable);
    }
    let mut directory = match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(r"C:\")
    {
        Ok(file) => file,
        Err(_) => return Err(FilesystemCaptureIssueReason::Unreadable),
    };
    let root_info = basic_info(&directory).map_err(|_| FilesystemCaptureIssueReason::Unreadable)?;
    if is_reparse_attributes(root_info.dwFileAttributes) {
        return Err(FilesystemCaptureIssueReason::ReparsePoint);
    }
    if root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(FilesystemCaptureIssueReason::Unreadable);
    }
    if require_canonical {
        reject_case_sensitive_directory(&directory)
            .map_err(|_| FilesystemCaptureIssueReason::Unreadable)?;
    }
    let value = path
        .to_str()
        .ok_or(FilesystemCaptureIssueReason::Unreadable)?;
    let mut expected = PathBuf::from(r"C:\");
    for component in value.split('\\').skip(1) {
        expected.push(component);
        directory = match open_child(&directory, component, true) {
            Ok(child) => child,
            Err(OpenChildError::NotFound) => return Ok(None),
            Err(OpenChildError::Other) => return Err(FilesystemCaptureIssueReason::Unreadable),
        };
        let info = basic_info(&directory).map_err(|_| FilesystemCaptureIssueReason::Unreadable)?;
        if is_reparse_attributes(info.dwFileAttributes) {
            return Err(FilesystemCaptureIssueReason::ReparsePoint);
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            return Err(FilesystemCaptureIssueReason::Unreadable);
        }
        // A reviewed lexical component must name its actual held long path,
        // not a short-name alias. Check before opening the next descendant.
        // Historical fixed-profile behavior remains unchanged.
        if require_canonical {
            reject_case_sensitive_directory(&directory)
                .map_err(|_| FilesystemCaptureIssueReason::Unreadable)?;
            let actual = crate::workspace::final_path(&directory)
                .map_err(|_| FilesystemCaptureIssueReason::Unreadable)?;
            if !crate::workspace::same_path(actual, &expected) {
                return Err(FilesystemCaptureIssueReason::Unreadable);
            }
        }
    }
    Ok(Some(directory))
}

fn capture_directory(
    root: ApplicationFileRoot,
    directory: &File,
    relative: &str,
    depth: u8,
    state: &mut CaptureState,
) {
    if state.expired() {
        state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
        return;
    }
    if state.limits.strict_operator_scope && reject_case_sensitive_directory(directory).is_err() {
        state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
        return;
    }
    let entries = match filesystem_capture_directory_entries(directory) {
        Ok(entries) => entries,
        Err(_) => {
            state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
            return;
        }
    };
    let mut entries = entries;
    entries.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });
    let mut names = BTreeSet::new();
    for entry in entries {
        if state.expired() {
            state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
            return;
        }
        if state.visited_nodes >= state.limits.maximum_nodes {
            state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
            return;
        }
        state.visited_nodes = state.visited_nodes.saturating_add(1);
        if !safe_leaf(&entry.name)
            || (state.limits.strict_operator_scope
                && !entry.name.bytes().all(|b| (0x20..=0x7e).contains(&b)))
            || !names.insert(entry.name.to_ascii_lowercase())
        {
            state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
            continue;
        }
        if entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            state.incomplete(root, FilesystemCaptureIssueReason::ReparsePoint);
            continue;
        }
        let path = if relative.is_empty() {
            entry.name.clone()
        } else {
            format!("{relative}/{}", entry.name)
        };
        if path.len() > state.limits.maximum_path_bytes {
            state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
            continue;
        }
        let directory_entry = entry.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
        let child = match open_child(directory, &entry.name, directory_entry) {
            Ok(file) => file,
            Err(_) => {
                state.incomplete(root, FilesystemCaptureIssueReason::ChangedDuringRead);
                continue;
            }
        };
        let child_info = match basic_info(&child) {
            Ok(info) => info,
            Err(_) => {
                state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
                continue;
            }
        };
        let child_id = match stable_id(&child) {
            Ok(id) => id,
            Err(_) => {
                state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
                continue;
            }
        };
        if is_reparse_attributes(child_info.dwFileAttributes) {
            state.incomplete(root, FilesystemCaptureIssueReason::ReparsePoint);
            continue;
        }
        if child_id.file_id != entry.file_id
            || directory_entry != (child_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0)
        {
            state.incomplete(root, FilesystemCaptureIssueReason::ChangedDuringRead);
            continue;
        }
        if directory_entry {
            if depth >= MAXIMUM_DIRECTORY_DEPTH {
                state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
            } else {
                capture_directory(root, &child, &path, depth + 1, state);
            }
        } else {
            capture_file(
                root,
                &path,
                &child,
                child_info.dwFileAttributes,
                &child_id.file_id,
                state,
            );
        }
    }
}

fn capture_file(
    root: ApplicationFileRoot,
    path: &str,
    file: &File,
    expected_attributes: u32,
    expected_id: &[u8; 16],
    state: &mut CaptureState,
) {
    if state.expired() || state.entries.len() >= state.limits.maximum_files {
        state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
        return;
    }
    let before_standard = match standard_info(file) {
        Ok(info) => info,
        Err(_) => {
            state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
            return;
        }
    };
    if state.limits.strict_operator_scope && before_standard.NumberOfLinks != 1 {
        state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
        return;
    }
    let size_bytes = match file_size(file) {
        Ok(size) => size,
        Err(_) => {
            state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
            return;
        }
    };
    if size_bytes > state.limits.maximum_file_bytes
        || state
            .total_bytes
            .checked_add(size_bytes)
            .is_none_or(|total| total > state.limits.maximum_total_bytes)
    {
        state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
        return;
    }
    let sha256 = match hash_file(file, size_bytes) {
        Ok(hash) => hex::encode(hash),
        Err(_) => {
            state.incomplete(root, FilesystemCaptureIssueReason::ChangedDuringRead);
            return;
        }
    };
    if state.expired() {
        state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
        return;
    }
    let after_info = match basic_info(file) {
        Ok(info) => info,
        Err(_) => {
            state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
            return;
        }
    };
    let after_standard = match standard_info(file) {
        Ok(info) => info,
        Err(_) => {
            state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
            return;
        }
    };
    let after_id = match stable_id(file) {
        Ok(id) => id,
        Err(_) => {
            state.incomplete(root, FilesystemCaptureIssueReason::Unreadable);
            return;
        }
    };
    if after_info.dwFileAttributes != expected_attributes
        || after_standard.EndOfFile != before_standard.EndOfFile
        || after_standard.NumberOfLinks != before_standard.NumberOfLinks
        || after_id.file_id != *expected_id
    {
        state.incomplete(root, FilesystemCaptureIssueReason::ChangedDuringRead);
        return;
    }
    if state.expired() {
        state.incomplete(root, FilesystemCaptureIssueReason::LimitExceeded);
        return;
    }
    state.total_bytes += size_bytes;
    state.entries.push(ApplicationFileEntry {
        root,
        path: path.to_owned(),
        size_bytes,
        sha256,
    });
}

fn open_child(parent: &File, leaf: &str, directory: bool) -> Result<File, OpenChildError> {
    if !safe_leaf(leaf) {
        return Err(OpenChildError::Other);
    }
    let mut name: Vec<u16> = leaf.encode_utf16().collect();
    let bytes = u16::try_from(name.len().checked_mul(2).ok_or(OpenChildError::Other)?)
        .map_err(|_| OpenChildError::Other)?;
    let mut unicode = NtUnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_mut_ptr(),
    };
    let mut attributes = NtObjectAttributes {
        length: size_of::<NtObjectAttributes>() as u32,
        root_directory: raw_handle(parent).0,
        object_name: &mut unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let desired_access = FILE_READ_ATTRIBUTES.0
        | FILE_READ_EA.0
        | READ_CONTROL.0
        | SYNCHRONIZE.0
        | if directory {
            FILE_LIST_DIRECTORY.0
        } else {
            FILE_READ_DATA.0
        };
    let options = if directory {
        FILE_DIRECTORY_OPEN_OPTION
    } else {
        FILE_NON_DIRECTORY_OPEN_OPTION
    } | FILE_SYNCHRONOUS_IO_NONALERT_OPTION
        | FILE_FLAG_OPEN_REPARSE_POINT.0;
    let mut handle = std::ptr::null_mut();
    let mut status = NtIoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: the leaf buffer and object attributes remain valid for this call;
    // a successful call returns one uniquely owned kernel handle.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &mut attributes,
            &mut status,
            std::ptr::null_mut(),
            FILE_ATTRIBUTE_NORMAL.0,
            FILE_SHARE_READ.0,
            FILE_OPEN_DISPOSITION,
            options,
            std::ptr::null_mut(),
            0,
        )
    };
    if result < 0 || handle.is_null() {
        return Err(
            if matches!(
                result,
                STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND
            ) {
                OpenChildError::NotFound
            } else {
                OpenChildError::Other
            },
        );
    }
    // SAFETY: NtCreateFile returned a uniquely owned handle on success.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn safe_leaf(value: &str) -> bool {
    !value.is_empty()
        && value.is_ascii()
        && value.len() <= 255
        && !value.ends_with([' ', '.'])
        && !value.contains(['\\', '/', ':', '\0'])
        && !value.chars().any(char::is_control)
        && !matches!(value, "." | "..")
        && !is_reserved_device_name(value)
}

fn is_reserved_device_name(value: &str) -> bool {
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                suffix.len() == 1 && suffix.as_bytes()[0].is_ascii_digit() && suffix != "0"
            })
}

fn is_reparse_attributes(attributes: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aiw-guest-filesystem-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should follow epoch")
                .as_nanos()
        ))
    }

    #[test]
    fn captures_only_canonical_relative_files_and_normalizes_missing_roots() {
        let root = fixture_root("ordinary");
        std::fs::create_dir_all(root.join("plugins")).expect("fixture directories should exist");
        std::fs::write(root.join("plugins").join("NppExport.dll"), b"fixture")
            .expect("fixture file should exist");
        let missing = root.join("missing");
        let roots = [
            (ApplicationFileRoot::Installation, Ok(root.clone())),
            (ApplicationFileRoot::LocalAppData, Ok(missing)),
        ];
        let snapshot = snapshot_fixture_roots(&roots, FIXED_LIMITS);
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].path, "plugins/NppExport.dll");
        assert!(snapshot.issues.is_empty());
        snapshot.validate().expect("captured snapshot is canonical");
        std::fs::remove_dir_all(root).expect("fixture should be removed");
    }

    #[test]
    fn operator_files_observe_absent_present_and_exact_metadata_changes() {
        let fixture = fixture_root("operator-state");
        std::fs::create_dir(&fixture).unwrap();
        let subtree = fixture.join("reviewed");
        let root = ApplicationFileRoot::LocalAppData;
        let before = snapshot_operator_root(root, Ok(&subtree), open_fixture_root);
        assert_eq!(before.root_present, Some(false));
        assert!(before.snapshot.entries.is_empty() && before.snapshot.issues.is_empty());

        std::fs::create_dir(&subtree).unwrap();
        std::fs::write(subtree.join("settings.txt"), b"synthetic state").unwrap();
        let after = snapshot_operator_root(root, Ok(&subtree), open_fixture_root);
        assert_eq!(after.root_present, Some(true));
        assert_eq!(after.snapshot.entries.len(), 1);
        let entry = &after.snapshot.entries[0];
        assert_eq!(entry.path, "settings.txt");
        assert_eq!(entry.root, root);
        assert_eq!(entry.size_bytes, 15);
        assert!(after.snapshot.issues.is_empty());
        assert_eq!(
            entry.sha256,
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"synthetic state"))
        );
        std::fs::write(subtree.join("settings.txt"), b"changed").unwrap();
        let changed = snapshot_operator_root(root, Ok(&subtree), open_fixture_root);
        assert_eq!(changed.root_present, Some(true));
        assert_eq!(changed.snapshot.entries.len(), 1);
        assert_ne!(changed.snapshot.entries[0].sha256, entry.sha256);
        std::fs::remove_file(subtree.join("settings.txt")).unwrap();
        let empty = snapshot_operator_root(root, Ok(&subtree), open_fixture_root);
        assert_eq!(empty.root_present, Some(true));
        assert!(empty.snapshot.entries.is_empty() && empty.snapshot.issues.is_empty());
        std::fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn operator_files_refuse_hardlinks_and_capture_limits_without_reading_outside_scope() {
        let fixture = fixture_root("operator-state-links");
        let subtree = fixture.join("reviewed");
        std::fs::create_dir_all(&subtree).unwrap();
        let outside = fixture.join("outside.txt");
        std::fs::write(&outside, b"outside fixture").unwrap();
        std::fs::hard_link(&outside, subtree.join("alias.txt")).unwrap();
        let root = ApplicationFileRoot::RoamingAppData;
        let partial = snapshot_operator_root(root, Ok(&subtree), open_fixture_root);
        assert_eq!(partial.root_present, Some(true));
        assert!(partial.snapshot.entries.is_empty());
        assert_eq!(
            partial.snapshot.issues,
            vec![FilesystemCaptureIssue {
                root,
                reason: FilesystemCaptureIssueReason::Unreadable
            }]
        );
        std::fs::remove_file(subtree.join("alias.txt")).unwrap();

        for index in 0..=OPERATOR_LIMITS.maximum_files {
            std::fs::write(subtree.join(format!("file-{index:03}.txt")), b"in scope").unwrap();
        }
        let bounded = snapshot_operator_root(root, Ok(&subtree), open_fixture_root);
        assert_eq!(bounded.root_present, Some(true));
        assert_eq!(
            bounded.snapshot.entries.len(),
            OPERATOR_LIMITS.maximum_files
        );
        assert!(
            bounded
                .snapshot
                .issues
                .iter()
                .any(|issue| issue.root == root
                    && issue.reason == FilesystemCaptureIssueReason::LimitExceeded)
        );
        let unknown = snapshot_operator_root(root, Err(()), open_fixture_root);
        assert_eq!(unknown.root_present, None);
        assert!(unknown.snapshot.entries.is_empty());
        assert_eq!(unknown.snapshot.issues.len(), 1);
        std::fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn reviewed_operator_root_refuses_a_real_intermediate_junction() {
        let fixture = fixture_root("operator-state-junction");
        std::fs::create_dir(&fixture).unwrap();
        let canonical = std::fs::canonicalize(&fixture).unwrap();
        let canonical = PathBuf::from(
            canonical
                .to_str()
                .unwrap()
                .strip_prefix(r"\\?\")
                .unwrap_or(canonical.to_str().unwrap()),
        );
        let ordinary = canonical.join("ordinary");
        let outside = canonical.join("outside");
        std::fs::create_dir(&ordinary).unwrap();
        std::fs::create_dir_all(outside.join("interior")).unwrap();
        std::fs::write(
            outside.join("interior").join("secret.txt"),
            b"synthetic outside",
        )
        .unwrap();
        std::fs::write(ordinary.join("state.txt"), b"synthetic inside").unwrap();
        let root = ApplicationFileRoot::LocalAppData;
        let ordinary_state =
            snapshot_operator_root(root, Ok(&ordinary), open_reviewed_operator_root);
        assert_eq!(ordinary_state.root_present, Some(true));
        assert_eq!(ordinary_state.snapshot.entries.len(), 1);
        assert!(ordinary_state.snapshot.issues.is_empty());

        let junction = canonical.join("redirect");
        let output = std::process::Command::new(r"C:\Windows\System32\cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let redirected = snapshot_operator_root(
            root,
            Ok(&junction.join("interior")),
            open_reviewed_operator_root,
        );
        std::fs::remove_dir(&junction).unwrap();
        assert_eq!(redirected.root_present, None);
        assert!(redirected.snapshot.entries.is_empty());
        assert_eq!(
            redirected.snapshot.issues,
            vec![FilesystemCaptureIssue {
                root,
                reason: FilesystemCaptureIssueReason::ReparsePoint
            }]
        );
        assert_eq!(
            std::fs::read(outside.join("interior").join("secret.txt")).unwrap(),
            b"synthetic outside"
        );
        std::fs::remove_dir_all(&fixture).unwrap();
    }

    #[test]
    fn treats_unrepresentable_names_as_incomplete_evidence() {
        let root = fixture_root("non-ascii");
        std::fs::create_dir_all(&root).expect("fixture directory should exist");
        std::fs::write(root.join("é.txt"), b"fixture").expect("fixture file should exist");
        let roots = [(ApplicationFileRoot::Installation, Ok(root.clone()))];
        let snapshot = snapshot_fixture_roots(&roots, FIXED_LIMITS);
        assert!(snapshot.entries.is_empty());
        assert!(snapshot.issues.iter().any(|issue| {
            issue.root == ApplicationFileRoot::Installation
                && issue.reason == FilesystemCaptureIssueReason::Unreadable
        }));
        std::fs::remove_dir_all(root).expect("fixture should be removed");
    }

    #[test]
    fn records_ascii_file_limit_as_incomplete_evidence() {
        let root = fixture_root("file-limit");
        std::fs::create_dir_all(&root).expect("fixture directory should exist");
        std::fs::write(root.join("oversized.txt"), b"two bytes")
            .expect("fixture file should exist");
        let roots = [(ApplicationFileRoot::Installation, Ok(root.clone()))];
        let snapshot = snapshot_fixture_roots(
            &roots,
            CaptureLimits {
                maximum_files: 1,
                maximum_total_bytes: 1024,
                maximum_file_bytes: 1,
                ..FIXED_LIMITS
            },
        );
        assert!(snapshot.entries.is_empty());
        assert!(snapshot.issues.iter().any(|issue| {
            issue.root == ApplicationFileRoot::Installation
                && issue.reason == FilesystemCaptureIssueReason::LimitExceeded
        }));
        std::fs::remove_dir_all(root).expect("fixture should be removed");
    }

    #[test]
    fn bounds_recursion_and_rejects_provider_invalid_leaf_spellings() {
        for unsafe_leaf in ["CON.txt", "Lpt1.log", "name.", "name ", "bad\u{0001}"] {
            assert!(!safe_leaf(unsafe_leaf), "{unsafe_leaf:?} must be rejected");
        }

        let root = fixture_root("depth");
        let mut leaf = root.clone();
        for index in 0..=MAXIMUM_DIRECTORY_DEPTH {
            leaf.push(format!("d{index:02}"));
        }
        std::fs::create_dir_all(&leaf).expect("deep fixture directories should exist");
        std::fs::write(leaf.join("inside.txt"), b"fixture")
            .expect("deep fixture file should exist");
        let roots = [(ApplicationFileRoot::Installation, Ok(root.clone()))];
        let snapshot = snapshot_fixture_roots(&roots, FIXED_LIMITS);
        assert!(snapshot.entries.is_empty());
        assert!(snapshot.issues.iter().any(|issue| {
            issue.root == ApplicationFileRoot::Installation
                && issue.reason == FilesystemCaptureIssueReason::LimitExceeded
        }));
        std::fs::remove_dir_all(root).expect("fixture should be removed");
    }
}
