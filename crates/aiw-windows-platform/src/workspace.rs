use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::FileExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use aiw_probe::{
    WINDOWS_SYSTEM_SID, WINDOWS_WORKSPACE_SCHEMA_VERSION, WINDOWS_WORKSPACE_SECURITY_POLICY,
    WindowsFileIdentity, WorkspaceBindingEvidence, workspace_policy_hash,
};
use thiserror::Error;
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HLOCAL, LocalFree, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
    GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation, INHERITED_ACE, IsValidAcl,
    IsValidSecurityDescriptor, IsValidSid, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_DEFAULTED, SE_DACL_PRESENT, SE_DACL_PROTECTED,
    SE_OWNER_DEFAULTED, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DELETE, FILE_ADD_FILE,
    FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_WRITE_THROUGH, FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_LIST_DIRECTORY,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA,
    FILE_REMOTE_PROTOCOL_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileIdInfo,
    FileRemoteProtocolInfo, GetDriveTypeW, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, GetVolumePathNameW, READ_CONTROL, SYNCHRONIZE,
    SetFileShortNameW,
};
use windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows::core::{PCWSTR, PWSTR};

use crate::exact_dispose::{
    ExactDisposeError, exact_directory_entry, mark_delete, rename_relative,
};
use crate::exact_dispose::{
    assessment_channel_completed_roster, assessment_channel_directory_entry,
    assessment_channel_streams_and_eas,
};

const MAX_FINAL_PATH: usize = 32_768;

// NtCreateFile is the only Windows creation primitive that returns a newly
// created directory handle.  Keep the ABI local and the wrapper below tiny;
// callers never receive an existing-object handle from this API.
const FILE_CREATE_DISPOSITION: u32 = 0x0000_0002;
const FILE_OPEN_DISPOSITION: u32 = 0x0000_0001;
const FILE_DIRECTORY_CREATE_OPTION: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_CREATE_OPTION: u32 = 0x0000_0040;
const FILE_SYNCHRONOUS_IO_NONALERT_OPTION: u32 = 0x0000_0020;
const FILE_WRITE_THROUGH_OPTION: u32 = 0x0000_0002;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043_u32 as i32;
const STATUS_FILE_LOCK_CONFLICT: i32 = 0xC000_0054_u32 as i32;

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

#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error("workspace parent is not an absolute existing local fixed-volume directory")]
    InvalidParent,
    #[error("workspace leaf is not a bounded unambiguous identifier")]
    InvalidLeaf,
    #[error("workspace leaf already exists and will not be adopted or repaired")]
    AlreadyExists,
    #[error("workspace child is absent")]
    ChildNotFound,
    #[error("workspace path is busy")]
    Busy,
    #[error("workspace path is a link, reparse point, or changed identity")]
    IdentityRejected,
    #[error("workspace ACL is not protected owner-and-SYSTEM-only full control")]
    AclRejected,
    #[error("workspace ACL is not protected owner-and-SYSTEM-only full control: {detail}")]
    AclRejectedDetail { detail: String },
    #[error("workspace native operation failed at {operation}: {detail}")]
    Native {
        operation: &'static str,
        detail: String,
    },
    #[error("new workspace requires explicit recovery at {path}: {detail}")]
    PartialWorkspace { path: String, detail: String },
}

const REPLAY_RECEIPT_MAX_BYTES: u64 = 4096;
const REPLAY_RECEIPT_LEAF: &str = "replay-package-preparation.json";
const REPLAY_RECEIPT_PENDING: &str = "replay-package-preparation.json.pending";

/// Publish a complete replay preparation receipt under the retained workspace
/// parent's identity, without reopening, replacing, or unlinking either leaf
/// by path.
pub fn publish_replay_preparation_receipt(
    expected_parent: &WindowsFileIdentity,
    bytes: &[u8],
) -> Result<(), WorkspaceError> {
    publish_replay_preparation_receipt_with(expected_parent, |file| file.write_all(bytes))
}

fn publish_replay_preparation_receipt_with(
    expected_parent: &WindowsFileIdentity,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<(), WorkspaceError> {
    let parent = open_held_parent(Path::new(&expected_parent.final_path))?;
    if directory_identity(&parent)? != *expected_parent {
        return Err(WorkspaceError::IdentityRejected);
    }

    let mut staged = create_child_handle(
        &parent,
        ChildLeaf::fixed(REPLAY_RECEIPT_PENDING)?,
        None,
        false,
        FILE_CREATE_DISPOSITION,
        true,
        true,
    )?;
    let result = (|| {
        write(&mut staged)
            .and_then(|()| staged.sync_all())
            .map_err(|error| WorkspaceError::Native {
                operation: "replay receipt write and flush",
                detail: error.to_string(),
            })?;
        rename_relative(&staged, &parent, std::ffi::OsStr::new(REPLAY_RECEIPT_LEAF))
            .map_err(rename_error)
    })();
    if let Err(error) = result {
        // The create-new handle still identifies this invocation's file.
        mark_delete(&staged).map_err(|error| WorkspaceError::Native {
            operation: "replay receipt staging cleanup",
            detail: error.to_string(),
        })?;
        return Err(error);
    }
    Ok(())
}

/// Read the fixed replay receipt from the retained workspace parent's exact
/// identity, using an ordinary, read-held file. An absent final leaf is None.
pub fn read_replay_preparation_receipt(
    expected_parent: &WindowsFileIdentity,
) -> Result<Option<Vec<u8>>, WorkspaceError> {
    let parent = open_held_parent_readonly(Path::new(&expected_parent.final_path))?;
    if directory_identity(&parent)? != *expected_parent {
        return Err(WorkspaceError::IdentityRejected);
    }
    let file = match open_child_read_authority(&parent, REPLAY_RECEIPT_LEAF, false) {
        Ok(file) => file,
        Err(WorkspaceError::ChildNotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    verify_created_child(&parent, REPLAY_RECEIPT_LEAF, &file, false)?;
    let size = file
        .metadata()
        .map_err(|error| channel_io("replay receipt metadata", error))?
        .len();
    if size == 0 || size > REPLAY_RECEIPT_MAX_BYTES {
        return Err(WorkspaceError::IdentityRejected);
    }
    let mut bytes = Vec::with_capacity(size as usize);
    (&file)
        .take(REPLAY_RECEIPT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| channel_io("replay receipt read", error))?;
    if bytes.len() as u64 != size || directory_identity(&parent)? != *expected_parent {
        return Err(WorkspaceError::IdentityRejected);
    }
    verify_created_child(&parent, REPLAY_RECEIPT_LEAF, &file, false)?;
    Ok(Some(bytes))
}

/// A newly-created workspace whose parent, root, tools, and output directory
/// identities remain held without delete sharing until this value is dropped.
/// Existing leaves are never adopted or repaired.
#[derive(Debug)]
pub struct HeldRunWorkspace {
    parent: File,
    root: File,
    tools: File,
    output: File,
    root_path: PathBuf,
    evidence: WorkspaceBindingEvidence,
}

/// Closed authenticated transport roles; raw observations grant no evidence authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssessmentChannelFile {
    Bootstrap,
    Acknowledgement,
    Terminal,
    Result,
    Evidence,
    Completion,
    Progress,
}
impl AssessmentChannelFile {
    pub const ALL: [Self; 7] = [
        Self::Bootstrap,
        Self::Acknowledgement,
        Self::Terminal,
        Self::Result,
        Self::Evidence,
        Self::Completion,
        Self::Progress,
    ];
    pub const fn leaf(self) -> &'static str {
        use aiw_provider_wsb::assessment_channel::*;
        match self {
            Self::Bootstrap => CHANNEL_BOOTSTRAP_LEAF,
            Self::Acknowledgement => CHANNEL_ACK_LEAF,
            Self::Terminal => CHANNEL_TERMINAL_LEAF,
            Self::Result => "assessment-result.json",
            Self::Evidence => "evidence.jsonl",
            Self::Completion => "completion.json",
            Self::Progress => CHANNEL_PROGRESS_LEAF,
        }
    }
    pub const fn maximum_bytes(self) -> u64 {
        use aiw_provider_wsb::assessment_channel::{
            MAX_ACK_BYTES, MAX_BOOTSTRAP_BYTES, MAX_TERMINAL_BYTES,
        };
        match self {
            Self::Bootstrap => MAX_BOOTSTRAP_BYTES as u64,
            Self::Acknowledgement => MAX_ACK_BYTES as u64,
            Self::Terminal => MAX_TERMINAL_BYTES as u64,
            Self::Result | Self::Progress => 16 * 1024 * 1024,
            Self::Evidence | Self::Completion => 1024 * 1024,
        }
    }
}

/// Immutable raw transport snapshot. Owns its workspace ancestry and file lease;
/// no path constructor, File accessor, mutation or general alias policy exists.
#[derive(Debug)]
pub struct HeldAssessmentChannelFile {
    workspace: HeldRunWorkspace,
    file: File,
    kind: AssessmentChannelFile,
    identity: WindowsFileIdentity,
    short_name: Option<String>,
    size: u64,
    sha256: [u8; 32],
}
impl HeldAssessmentChannelFile {
    pub fn identity(&self) -> &WindowsFileIdentity {
        &self.identity
    }
    pub fn observed_short_name(&self) -> Option<&str> {
        self.short_name.as_deref()
    }
    pub fn read(&self) -> Result<Vec<u8>, WorkspaceError> {
        self.workspace.revalidate()?;
        if verify_channel_entry(&self.workspace, &self.file, self.kind, &self.identity)?
            != self.short_name
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        assessment_channel_streams_and_eas(&self.file, Some(self.size))
            .map_err(channel_metadata_error)?;
        let bytes = read_channel_bytes(&self.file, self.size, self.kind.maximum_bytes())?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.sha256
            || verify_channel_entry(&self.workspace, &self.file, self.kind, &self.identity)?
                != self.short_name
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        assessment_channel_streams_and_eas(&self.file, Some(self.size))
            .map_err(channel_metadata_error)?;
        self.workspace.revalidate()?;
        Ok(bytes)
    }
    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        self.read().map(drop)
    }
}

/// Exact seven-file completed transport custody. Pending/unknown/extra names
/// refuse. Signature and local Start verification remain separate requirements.
#[derive(Debug)]
pub struct HeldAssessmentChannelOutput {
    workspace: HeldRunWorkspace,
    files: Vec<(AssessmentChannelFile, HeldAssessmentChannelFile)>,
}
impl HeldAssessmentChannelOutput {
    pub fn open_bound(evidence: &WorkspaceBindingEvidence) -> Result<Self, WorkspaceError> {
        let workspace = HeldRunWorkspace::reopen_bound(evidence)?;
        assessment_channel_completed_roster(&workspace.output).map_err(channel_metadata_error)?;
        let mut files = Vec::new();
        for kind in AssessmentChannelFile::ALL {
            files.push((kind, workspace.open_assessment_channel_file(kind)?));
        }
        let result = Self { workspace, files };
        result.revalidate()?;
        Ok(result)
    }
    pub fn read(&self, kind: AssessmentChannelFile) -> Result<Vec<u8>, WorkspaceError> {
        self.workspace.revalidate()?;
        assessment_channel_completed_roster(&self.workspace.output)
            .map_err(channel_metadata_error)?;
        let bytes = self
            .files
            .iter()
            .find(|(k, _)| *k == kind)
            .ok_or(WorkspaceError::IdentityRejected)?
            .1
            .read()?;
        assessment_channel_completed_roster(&self.workspace.output)
            .map_err(channel_metadata_error)?;
        self.workspace.revalidate()?;
        Ok(bytes)
    }
    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        self.workspace.revalidate()?;
        assessment_channel_completed_roster(&self.workspace.output)
            .map_err(channel_metadata_error)?;
        for (_, file) in &self.files {
            file.revalidate()?;
        }
        assessment_channel_completed_roster(&self.workspace.output)
            .map_err(channel_metadata_error)?;
        self.workspace.revalidate()
    }
}

fn channel_metadata_error(_error: ExactDisposeError) -> WorkspaceError {
    WorkspaceError::Native {
        operation: "closed assessment transport metadata",
        detail: "fixed transport metadata refused".into(),
    }
}

fn channel_io(operation: &'static str, error: std::io::Error) -> WorkspaceError {
    WorkspaceError::Native {
        operation,
        detail: error.to_string(),
    }
}

fn read_channel_bytes(file: &File, size: u64, cap: u64) -> Result<Vec<u8>, WorkspaceError> {
    if size == 0
        || size > cap
        || file
            .metadata()
            .map_err(|e| channel_io("channel metadata", e))?
            .len()
            != size
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    let mut bytes = vec![0; size as usize];
    let mut offset = 0;
    while offset < bytes.len() {
        let n = file
            .seek_read(&mut bytes[offset..], offset as u64)
            .map_err(|e| channel_io("channel read", e))?;
        if n == 0 {
            return Err(WorkspaceError::IdentityRejected);
        }
        offset += n;
    }
    let mut tail = [0];
    if file
        .seek_read(&mut tail, size)
        .map_err(|e| channel_io("channel EOF", e))?
        != 0
        || file
            .metadata()
            .map_err(|e| channel_io("channel metadata", e))?
            .len()
            != size
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    Ok(bytes)
}

fn verify_channel_entry(
    workspace: &HeldRunWorkspace,
    file: &File,
    kind: AssessmentChannelFile,
    expected: &WindowsFileIdentity,
) -> Result<Option<String>, WorkspaceError> {
    let owner = OwnedSid::from_string(&workspace.evidence.owner_sid)?;
    verify_owner_system_acl(file, &owner, false, false)?;
    verify_created_child(&workspace.output, kind.leaf(), file, false)?;
    // SAFETY: this file owns a live kernel handle throughout the query.
    let file_type = unsafe { GetFileType(raw_handle(file)) };
    if file_identity(file)? != *expected
        || expected.volume_serial_number != workspace.evidence.output.volume_serial_number
        || expected.volume_serial_number.bytes().all(|b| b == b'0')
        || file_type != FILE_TYPE_DISK
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    let (entry, alias, legacy_id) = assessment_channel_directory_entry(&workspace.output, kind)
        .map_err(channel_metadata_error)?;
    let mut basic = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: live held file and writable result through this query.
    unsafe { GetFileInformationByHandle(raw_handle(file), &mut basic) }
        .map_err(|e| native("channel legacy identity", e))?;
    if hex::encode(entry.file_id) != expected.file_id
        || legacy_id != ((u64::from(basic.nFileIndexHigh) << 32) | u64::from(basic.nFileIndexLow))
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    Ok(alias)
}

/// A newly-created owner-and-SYSTEM-protected workspace directory.  The
/// handle and identity come directly from the create operation; the type has
/// no path-reopen or create-or-open constructor.
#[derive(Debug)]
pub struct CreatedWorkspaceDirectory {
    file: File,
    identity: WindowsFileIdentity,
    owner_sid: String,
    acl_policy: WorkspaceAclPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceAclPolicy {
    Protected,
    Inherited,
}

impl WorkspaceAclPolicy {
    fn is_protected(self) -> bool {
        matches!(self, Self::Protected)
    }
}

impl CreatedWorkspaceDirectory {
    /// Creates one new owner-and-SYSTEM-protected directory below an existing
    /// absolute local fixed-volume parent. Existing leaves are never adopted.
    pub fn create_protected(parent: &Path, leaf: &str) -> Result<Self, WorkspaceError> {
        Self::create_protected_inner(parent, leaf, false)
    }

    /// Reports the new directory's location if validation after creation fails.
    pub fn create_protected_with_recovery(
        parent: &Path,
        leaf: &str,
    ) -> Result<Self, WorkspaceError> {
        Self::create_protected_inner(parent, leaf, true)
    }

    fn create_protected_inner(
        parent: &Path,
        leaf: &str,
        report_recovery: bool,
    ) -> Result<Self, WorkspaceError> {
        validate_leaf(leaf)?;
        if !parent.is_absolute() {
            return Err(WorkspaceError::InvalidParent);
        }
        let parent_path = parent
            .canonicalize()
            .map_err(|_| WorkspaceError::InvalidParent)?;
        if !is_fixed_volume(&parent_path)? {
            return Err(WorkspaceError::InvalidParent);
        }
        let parent_handle = open_held_parent(&parent_path)?;
        verify_local_acl_volume(&parent_handle)?;
        let parent_identity = directory_identity(&parent_handle)?;
        if !same_path(&parent_identity.final_path, &parent_path) {
            return Err(WorkspaceError::IdentityRejected);
        }
        let owner = CurrentUser::query()?;
        let recovery_path =
            report_recovery.then(|| Path::new(&parent_identity.final_path).join(leaf));
        create_directory_handle(
            &parent_handle,
            ChildLeaf::fixed(leaf)?,
            &owner.sid_string,
            true,
            recovery_path.as_deref(),
        )
    }

    pub fn identity(&self) -> &WindowsFileIdentity {
        &self.identity
    }

    pub fn final_path(&self) -> &Path {
        Path::new(&self.identity.final_path)
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    pub fn into_file(self) -> File {
        self.file
    }

    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        verify_owner_system_acl(&self.file, &owner, self.acl_policy.is_protected(), true)?;
        if directory_identity(&self.file)? != self.identity {
            return Err(WorkspaceError::IdentityRejected);
        }
        Ok(())
    }

    /// Publish this newly-created directory under a held, protected parent.
    /// The rename is relative to the destination handle and never replaces an
    /// occupied name. The same creation handle is returned after the move.
    pub fn publish_into(
        self,
        destination_parent: &File,
        destination_leaf: &str,
    ) -> Result<Self, WorkspaceError> {
        validate_leaf(destination_leaf)?;
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        let parent_identity = verify_owner_system_directory(destination_parent, &owner)?;
        if verify_owner_system_acl(&self.file, &owner, self.acl_policy.is_protected(), true)
            .is_err()
            || directory_identity(&self.file)? != self.identity
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        self.publish_into_parent(destination_parent, destination_leaf, parent_identity)
    }

    /// Publish this directory under another strict bound directory, honoring
    /// either its protected or inherited ACL policy.
    pub fn publish_into_bound(
        self,
        destination_parent: &BoundWorkspaceDirectory,
        destination_leaf: &str,
    ) -> Result<Self, WorkspaceError> {
        destination_parent.revalidate()?;
        if self.owner_sid != destination_parent.owner_sid {
            return Err(WorkspaceError::AclRejected);
        }
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        if verify_owner_system_acl(&self.file, &owner, self.acl_policy.is_protected(), true)
            .is_err()
            || directory_identity(&self.file)? != self.identity
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        self.publish_into_parent(
            destination_parent.as_file(),
            destination_leaf,
            destination_parent.identity.clone(),
        )
    }

    fn publish_into_parent(
        mut self,
        destination_parent: &File,
        destination_leaf: &str,
        parent_identity: WindowsFileIdentity,
    ) -> Result<Self, WorkspaceError> {
        validate_leaf(destination_leaf)?;
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        if verify_owner_system_acl(&self.file, &owner, self.acl_policy.is_protected(), true)
            .is_err()
            || directory_identity(&self.file)? != self.identity
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        rename_relative(
            &self.file,
            destination_parent,
            std::ffi::OsStr::new(destination_leaf),
        )
        .map_err(rename_error)?;
        clear_short_name(&self.file)?;
        let identity = file_identity(&self.file)?;
        if identity.volume_serial_number != self.identity.volume_serial_number
            || identity.file_id != self.identity.file_id
            || directory_identity(destination_parent)? != parent_identity
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        verify_owner_system_acl(&self.file, &owner, self.acl_policy.is_protected(), true)?;
        verify_created_child(destination_parent, destination_leaf, &self.file, true)?;
        verify_exact_child_entry(destination_parent, destination_leaf, &identity)?;
        self.identity = identity;
        Ok(self)
    }

    pub fn create_directory_new(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.create_directory_new_with_policy(leaf, self.acl_policy)
    }

    pub fn create_directory_new_with_policy(
        &self,
        leaf: &str,
        policy: WorkspaceAclPolicy,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.create_child_directory(ChildLeaf::fixed(leaf)?, policy)
    }

    /// Creates one literal directory entry in a reviewed portable payload.
    pub fn create_portable_payload_directory(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.create_child_directory(ChildLeaf::portable(leaf)?, self.acl_policy)
    }

    fn create_child_directory(
        &self,
        leaf: ChildLeaf<'_>,
        policy: WorkspaceAclPolicy,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        if verify_owner_system_acl(&self.file, &owner, self.acl_policy.is_protected(), true)
            .is_err()
            || directory_identity(&self.file)? != self.identity
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        create_directory_handle(
            &self.file,
            leaf,
            &self.owner_sid,
            policy.is_protected(),
            None,
        )
    }

    pub fn create_file_new(&self, leaf: &str) -> Result<CreatedWorkspaceFile, WorkspaceError> {
        self.create_child_file(ChildLeaf::fixed(leaf)?)
    }

    /// Creates one literal file entry in a reviewed portable payload.
    pub fn create_portable_payload_file(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceFile, WorkspaceError> {
        self.create_child_file(ChildLeaf::portable(leaf)?)
    }

    fn create_child_file(
        &self,
        leaf: ChildLeaf<'_>,
    ) -> Result<CreatedWorkspaceFile, WorkspaceError> {
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        if verify_owner_system_directory(&self.file, &owner)? != self.identity {
            return Err(WorkspaceError::IdentityRejected);
        }
        create_file_handle(&self.file, leaf, &self.owner_sid)
    }

    pub fn reopen_file_readonly(&self, leaf: &str) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file_readonly(&self.file, leaf, &self.owner_sid)
    }

    pub(crate) fn reopen_portable_payload_file(
        &self,
        leaf: &str,
    ) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_child_file_readonly(&self.file, ChildLeaf::portable(leaf)?, &self.owner_sid)
    }
}

/// A strict read-only binding to an existing ordinary workspace directory.
/// The handle is opened relative to an already-held directory and the
/// original identity is retained for every subsequent operation.
#[derive(Debug)]
pub struct BoundWorkspaceDirectory {
    parent: File,
    file: File,
    identity: WindowsFileIdentity,
    parent_identity: WindowsFileIdentity,
    leaf: String,
    owner_sid: String,
    acl_policy: WorkspaceAclPolicy,
}

#[derive(Debug)]
pub struct BoundWorkspaceFile {
    parent: File,
    file: File,
    identity: WindowsFileIdentity,
    parent_identity: WindowsFileIdentity,
    leaf: String,
    owner_sid: String,
}

impl BoundWorkspaceFile {
    pub fn identity(&self) -> &WindowsFileIdentity {
        &self.identity
    }

    pub fn final_path(&self) -> &Path {
        Path::new(&self.identity.final_path)
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    pub fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub fn into_file(self) -> File {
        self.file
    }

    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        if directory_identity(&self.parent)? != self.parent_identity
            || file_identity(&self.file)? != self.identity
            || !same_exact_path(
                self.final_path(),
                parent_final_path(&self.parent)?.join(&self.leaf),
            )
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        verify_owner_system_acl(&self.file, &owner, false, false)?;
        verify_created_child(&self.parent, &self.leaf, &self.file, false)?;
        verify_exact_child_entry(&self.parent, &self.leaf, &self.identity)
    }
}

impl BoundWorkspaceDirectory {
    /// Reopens an exact persisted protected directory binding for the current
    /// owner. This is observational and never creates, repairs, or adopts it.
    pub fn reopen_protected(expected: &WindowsFileIdentity) -> Result<Self, WorkspaceError> {
        let path = PathBuf::from(&expected.final_path);
        let parent_path = path.parent().ok_or(WorkspaceError::IdentityRejected)?;
        let leaf = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(WorkspaceError::IdentityRejected)?;
        validate_leaf(leaf)?;
        let parent = open_held_parent_readonly(parent_path)?;
        verify_local_acl_volume(&parent)?;
        if !is_fixed_volume(parent_path)? {
            return Err(WorkspaceError::InvalidParent);
        }
        let owner = CurrentUser::query()?;
        let bound = reopen_bound_directory_readonly(
            &parent,
            leaf,
            &owner.sid_string,
            WorkspaceAclPolicy::Protected,
        )?;
        if bound.identity != *expected {
            return Err(WorkspaceError::IdentityRejected);
        }
        bound.revalidate()?;
        Ok(bound)
    }

    pub fn identity(&self) -> &WindowsFileIdentity {
        &self.identity
    }

    pub fn final_path(&self) -> &Path {
        Path::new(&self.identity.final_path)
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    pub fn into_file(self) -> File {
        self.file
    }

    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        if directory_identity(&self.parent)? != self.parent_identity {
            return Err(WorkspaceError::IdentityRejected);
        }
        verify_owner_system_acl(&self.file, &owner, self.acl_policy.is_protected(), true)?;
        if directory_identity(&self.file)? != self.identity
            || !same_exact_path(
                self.final_path(),
                parent_final_path(&self.parent)?.join(&self.leaf),
            )
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        Ok(())
    }

    pub fn reopen_directory(
        &self,
        leaf: &str,
        acl_policy: WorkspaceAclPolicy,
    ) -> Result<Self, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_directory(&self.file, leaf, &self.owner_sid, acl_policy)
    }

    pub fn reopen_directory_readonly(
        &self,
        leaf: &str,
        acl_policy: WorkspaceAclPolicy,
    ) -> Result<Self, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_directory_readonly(&self.file, leaf, &self.owner_sid, acl_policy)
    }

    pub(crate) fn reopen_portable_payload_directory(
        &self,
        leaf: &str,
    ) -> Result<Self, WorkspaceError> {
        self.revalidate()?;
        reopen_child_directory_readonly(
            &self.file,
            ChildLeaf::portable(leaf)?,
            &self.owner_sid,
            WorkspaceAclPolicy::Protected,
        )
    }

    pub(crate) fn reopen_portable_payload_file(
        &self,
        leaf: &str,
    ) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_child_file_readonly(&self.file, ChildLeaf::portable(leaf)?, &self.owner_sid)
    }

    /// Publish a recovered directory under another strict bound directory.
    /// The recovered no-delete handle is closed only after its identity and
    /// ACL have been revalidated; a transient delete-capable handle is then
    /// opened relative to the retained parent solely for the one rename, and
    /// the result is strictly rebound to a no-delete handle.
    pub fn publish_into_bound(
        self,
        destination_parent: &BoundWorkspaceDirectory,
        destination_leaf: &str,
    ) -> Result<Self, WorkspaceError> {
        self.revalidate()?;
        destination_parent.revalidate()?;
        if self.owner_sid != destination_parent.owner_sid {
            return Err(WorkspaceError::AclRejected);
        }
        validate_leaf(destination_leaf)?;
        let BoundWorkspaceDirectory {
            parent,
            file,
            identity,
            leaf,
            owner_sid,
            acl_policy,
            ..
        } = self;
        drop(file);
        let source = create_child_handle(
            &parent,
            ChildLeaf::fixed(&leaf)?,
            None,
            true,
            FILE_OPEN_DISPOSITION,
            true,
            true,
        )?;
        let source_identity = directory_identity(&source)?;
        if source_identity != identity {
            return Err(WorkspaceError::IdentityRejected);
        }
        let owner = OwnedSid::from_string(&owner_sid)?;
        verify_owner_system_acl(&source, &owner, acl_policy.is_protected(), true)?;
        verify_created_child(&parent, &leaf, &source, true)?;
        verify_exact_child_entry(&parent, &leaf, &identity)?;
        let created = CreatedWorkspaceDirectory {
            file: source,
            identity,
            owner_sid: owner_sid.clone(),
            acl_policy,
        };
        let published = created.publish_into_bound(destination_parent, destination_leaf)?;
        let expected_identity = published.identity.clone();
        drop(published);
        let rebound = reopen_bound_directory(
            destination_parent.as_file(),
            destination_leaf,
            &owner_sid,
            acl_policy,
        )?;
        if rebound.identity != expected_identity {
            return Err(WorkspaceError::IdentityRejected);
        }
        Ok(rebound)
    }

    pub fn create_directory_new(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.create_directory_new_with_policy(leaf, self.acl_policy)
    }

    pub fn create_directory_new_with_policy(
        &self,
        leaf: &str,
        policy: WorkspaceAclPolicy,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.revalidate()?;
        create_directory_handle_with_policy(
            &self.file,
            leaf,
            &self.owner_sid,
            policy.is_protected(),
        )
    }

    pub fn create_file_new(&self, leaf: &str) -> Result<CreatedWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        create_owner_system_file_handle(&self.file, leaf, &self.owner_sid)
    }

    pub fn reopen_file(&self, leaf: &str) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file(&self.file, leaf, &self.owner_sid)
    }

    pub fn reopen_file_readonly(&self, leaf: &str) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file_readonly(&self.file, leaf, &self.owner_sid)
    }
}

/// A newly-created owner-and-SYSTEM-protected workspace file.  The returned
/// handle is retained for the caller to write and verify without reopening by
/// path.
#[derive(Debug)]
pub struct CreatedWorkspaceFile {
    file: File,
    identity: WindowsFileIdentity,
    owner_sid: String,
}

impl CreatedWorkspaceFile {
    pub fn identity(&self) -> &WindowsFileIdentity {
        &self.identity
    }

    pub fn final_path(&self) -> &Path {
        Path::new(&self.identity.final_path)
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    pub fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub fn into_file(self) -> File {
        self.file
    }

    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        verify_owner_system_acl(&self.file, &owner, false, false)?;
        if file_identity(&self.file)? != self.identity {
            return Err(WorkspaceError::IdentityRejected);
        }
        Ok(())
    }

    pub fn publish_into_bound(
        mut self,
        destination_parent: &BoundWorkspaceDirectory,
        destination_leaf: &str,
    ) -> Result<Self, WorkspaceError> {
        destination_parent.revalidate()?;
        if self.owner_sid != destination_parent.owner_sid {
            return Err(WorkspaceError::AclRejected);
        }
        let owner = OwnedSid::from_string(&self.owner_sid)?;
        if file_identity(&self.file)? != self.identity {
            return Err(WorkspaceError::IdentityRejected);
        }
        verify_owner_system_acl(&self.file, &owner, false, false)?;
        let parent_identity = destination_parent.identity.clone();
        rename_relative(
            &self.file,
            destination_parent.as_file(),
            std::ffi::OsStr::new(destination_leaf),
        )
        .map_err(rename_error)?;
        clear_short_name(&self.file)?;
        let identity = file_identity(&self.file)?;
        if identity.volume_serial_number != self.identity.volume_serial_number
            || identity.file_id != self.identity.file_id
            || directory_identity(destination_parent.as_file())? != parent_identity
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        verify_owner_system_acl(&self.file, &owner, false, false)?;
        verify_created_child(
            destination_parent.as_file(),
            destination_leaf,
            &self.file,
            false,
        )?;
        verify_exact_child_entry(destination_parent.as_file(), destination_leaf, &identity)?;
        self.identity = identity;
        Ok(self)
    }
}

impl HeldRunWorkspace {
    pub fn create(parent: &Path, leaf: &str) -> Result<Self, WorkspaceError> {
        validate_leaf(leaf)?;
        if !parent.is_absolute() {
            return Err(WorkspaceError::InvalidParent);
        }
        let parent_path = parent
            .canonicalize()
            .map_err(|_| WorkspaceError::InvalidParent)?;
        if !same_path(parent, &parent_path) {
            return Err(WorkspaceError::Native {
                operation: "supplied-parent-path",
                detail: format!(
                    "supplied {}; resolved {}",
                    parent.display(),
                    parent_path.display()
                ),
            });
        }
        let parent_handle = open_held_parent(&parent_path)?;
        let parent_identity = directory_identity(&parent_handle)?;
        if !same_path(&parent_identity.final_path, &parent_path) {
            return Err(WorkspaceError::Native {
                operation: "parent-handle-path",
                detail: format!(
                    "expected {}; observed {}",
                    parent_path.display(),
                    parent_identity.final_path
                ),
            });
        }
        if !is_fixed_volume(&parent_path)? {
            return Err(WorkspaceError::InvalidParent);
        }
        verify_local_acl_volume(&parent_handle)?;

        let owner = CurrentUser::query()?;
        let root_path = parent_path.join(leaf);
        let root =
            match create_owner_system_directory_handle(&parent_handle, leaf, &owner.sid_string) {
                Ok(value) => value,
                Err(WorkspaceError::AlreadyExists) => return Err(WorkspaceError::AlreadyExists),
                Err(error) => {
                    return Err(WorkspaceError::PartialWorkspace {
                        path: root_path.to_string_lossy().into_owned(),
                        detail: error.to_string(),
                    });
                }
            };
        let creation = (|| {
            let tools =
                create_owner_system_directory_handle(root.as_file(), "tools", &owner.sid_string)?;
            let output =
                create_owner_system_directory_handle(root.as_file(), "output", &owner.sid_string)?;

            let root_identity = root.identity.clone();
            let tools_identity = tools.identity.clone();
            let output_identity = output.identity.clone();
            let root_policy = root.acl_policy;
            let tools_policy = tools.acl_policy;
            let output_policy = output.acl_policy;
            drop(root);
            drop(tools);
            drop(output);
            let root_bound =
                reopen_bound_directory(&parent_handle, leaf, &owner.sid_string, root_policy)?;
            if root_bound.identity != root_identity {
                return Err(WorkspaceError::IdentityRejected);
            }
            let root_handle = root_bound.into_file();
            let tools_bound =
                reopen_bound_directory(&root_handle, "tools", &owner.sid_string, tools_policy)?;
            if tools_bound.identity != tools_identity {
                return Err(WorkspaceError::IdentityRejected);
            }
            let tools_handle = tools_bound.into_file();
            let output_bound =
                reopen_bound_directory(&root_handle, "output", &owner.sid_string, output_policy)?;
            if output_bound.identity != output_identity {
                return Err(WorkspaceError::IdentityRejected);
            }
            let output_handle = output_bound.into_file();

            if root_identity.volume_serial_number != tools_identity.volume_serial_number
                || root_identity.volume_serial_number != output_identity.volume_serial_number
            {
                return Err(WorkspaceError::IdentityRejected);
            }

            Ok(Self {
                parent: parent_handle,
                root: root_handle,
                tools: tools_handle,
                output: output_handle,
                root_path: root_path.clone(),
                evidence: WorkspaceBindingEvidence {
                    schema_version: WINDOWS_WORKSPACE_SCHEMA_VERSION.to_owned(),
                    policy: WINDOWS_WORKSPACE_SECURITY_POLICY.to_owned(),
                    security_policy_sha256: workspace_policy_hash(&owner.sid_string),
                    owner_sid: owner.sid_string.clone(),
                    dacl_protected: true,
                    allowed_sids: vec![WINDOWS_SYSTEM_SID.to_owned(), owner.sid_string.clone()],
                    parent: parent_identity,
                    root: root_identity,
                    tools: tools_identity,
                    output: output_identity,
                },
            })
        })();

        // On any post-creation validation failure, preserve the new path for
        // explicit recovery. Blind path deletion could remove an attacker-
        // substituted object from the same-user CreateDirectory/Open gap.
        creation.map_err(|error| WorkspaceError::PartialWorkspace {
            path: root_path.to_string_lossy().into_owned(),
            detail: error.to_string(),
        })
    }

    /// Reopens an already-created workspace only when every persisted binding
    /// still names the current owner and the exact same protected directories.
    /// This recovery path is read-only: it never creates, deletes, adopts, or
    /// repairs a directory and never changes ownership or an ACL.
    pub fn reopen_bound(expected: &WorkspaceBindingEvidence) -> Result<Self, WorkspaceError> {
        expected
            .validate()
            .map_err(|_| WorkspaceError::IdentityRejected)?;

        let owner = CurrentUser::query()?;
        if expected.owner_sid != owner.sid_string
            || expected.security_policy_sha256 != workspace_policy_hash(&owner.sid_string)
            || expected.allowed_sids.len() != 2
            || !expected
                .allowed_sids
                .iter()
                .any(|sid| sid == &owner.sid_string)
            || !expected
                .allowed_sids
                .iter()
                .any(|sid| sid == WINDOWS_SYSTEM_SID)
        {
            return Err(WorkspaceError::AclRejected);
        }

        let parent_path = PathBuf::from(&expected.parent.final_path);
        let root_path = PathBuf::from(&expected.root.final_path);
        let tools_path = PathBuf::from(&expected.tools.final_path);
        let output_path = PathBuf::from(&expected.output.final_path);
        if !parent_path.is_absolute()
            || !root_path.is_absolute()
            || !tools_path.is_absolute()
            || !output_path.is_absolute()
            || root_path
                .parent()
                .is_none_or(|path| !same_path(path, &parent_path))
            || !same_path(&tools_path, root_path.join("tools"))
            || !same_path(&output_path, root_path.join("output"))
        {
            return Err(WorkspaceError::IdentityRejected);
        }

        let parent = open_held_directory(&parent_path)?;
        verify_local_acl_volume(&parent)?;
        if !is_fixed_volume(&parent_path)? || directory_identity(&parent)? != expected.parent {
            return Err(WorkspaceError::IdentityRejected);
        }

        let root = open_held_directory(&root_path)?;
        let tools = open_held_directory(&tools_path)?;
        let output = open_held_directory(&output_path)?;
        if verify_owner_system_directory(&root, &owner.sid)? != expected.root
            || verify_owner_system_directory(&tools, &owner.sid)? != expected.tools
            || verify_owner_system_directory(&output, &owner.sid)? != expected.output
            || expected.root.volume_serial_number != expected.parent.volume_serial_number
            || expected.tools.volume_serial_number != expected.parent.volume_serial_number
            || expected.output.volume_serial_number != expected.parent.volume_serial_number
        {
            return Err(WorkspaceError::IdentityRejected);
        }

        let workspace = Self {
            parent,
            root,
            tools,
            output,
            root_path,
            evidence: expected.clone(),
        };
        workspace.revalidate()?;
        Ok(workspace)
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Sample the caller-available bytes on this held local workspace volume.
    /// This is a preflight/watchdog observation, never a quota or reservation.
    pub fn available_volume_bytes(&self) -> Result<u64, WorkspaceError> {
        self.revalidate()?;
        let path: Vec<u16> = self
            .root_path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut available = 0_u64;
        // SAFETY: held ordinary local ancestry, terminated path and valid output.
        unsafe {
            windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                PCWSTR(path.as_ptr()),
                Some(&mut available),
                None,
                None,
            )
        }
        .map_err(|error| WorkspaceError::Native {
            operation: "workspace free-space sample",
            detail: error.to_string(),
        })?;
        self.revalidate()?;
        Ok(available)
    }

    /// Open one closed role under a separately owned bound-workspace lease.
    /// Captured bytes remain untrusted until the signed protocol admits them.
    pub fn open_assessment_channel_file(
        &self,
        kind: AssessmentChannelFile,
    ) -> Result<HeldAssessmentChannelFile, WorkspaceError> {
        let workspace = Self::reopen_bound(&self.evidence)?;
        let file = open_child_read_authority(&workspace.output, kind.leaf(), false)?;
        let identity = file_identity(&file)?;
        let short_name = verify_channel_entry(&workspace, &file, kind, &identity)?;
        let size = file
            .metadata()
            .map_err(|e| channel_io("channel open size", e))?
            .len();
        assessment_channel_streams_and_eas(&file, Some(size)).map_err(channel_metadata_error)?;
        let bytes = read_channel_bytes(&file, size, kind.maximum_bytes())?;
        let result = HeldAssessmentChannelFile {
            workspace,
            file,
            kind,
            identity,
            short_name,
            size,
            sha256: Sha256::digest(&bytes).into(),
        };
        result.revalidate()?;
        Ok(result)
    }

    /// Live fixed progress prefix only. Read/write sharing permits append;
    /// callers authenticate complete lines and reject prior-prefix rewrites.
    pub fn read_assessment_channel_progress_prefix(&self) -> Result<Vec<u8>, WorkspaceError> {
        use aiw_provider_wsb::assessment_channel::{CHANNEL_PROGRESS_LEAF, MAX_PROGRESS_BYTES};
        self.revalidate()?;
        let file = open_child_read_authority_with_sharing(
            &self.output,
            ChildLeaf::fixed(CHANNEL_PROGRESS_LEAF)?,
            false,
            FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0,
        )?;
        let owner = OwnedSid::from_string(&self.evidence.owner_sid)?;
        verify_owner_system_acl(&file, &owner, false, false)?;
        let identity = file_identity(&file)?;
        verify_created_child(&self.output, CHANNEL_PROGRESS_LEAF, &file, false)?;
        verify_channel_entry(self, &file, AssessmentChannelFile::Progress, &identity)?;
        assessment_channel_streams_and_eas(&file, None).map_err(channel_metadata_error)?;
        let length = file
            .metadata()
            .map_err(|e| WorkspaceError::Native {
                operation: "channel prefix length",
                detail: e.to_string(),
            })?
            .len();
        if length > MAX_PROGRESS_BYTES as u64 {
            return Err(WorkspaceError::IdentityRejected);
        }
        let mut bytes = Vec::with_capacity(length as usize);
        (&file)
            .take(length)
            .read_to_end(&mut bytes)
            .map_err(|e| WorkspaceError::Native {
                operation: "channel prefix read",
                detail: e.to_string(),
            })?;
        let after_length = file
            .metadata()
            .map_err(|e| WorkspaceError::Native {
                operation: "channel prefix recheck",
                detail: e.to_string(),
            })?
            .len();
        if bytes.len() as u64 != length
            || file_identity(&file)? != identity
            || after_length < length
            || after_length > MAX_PROGRESS_BYTES as u64
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        verify_channel_entry(self, &file, AssessmentChannelFile::Progress, &identity)?;
        assessment_channel_streams_and_eas(&file, None).map_err(channel_metadata_error)?;
        self.revalidate()?;
        Ok(bytes)
    }

    /// Closed, create-only host acknowledgement publication before guest app
    /// creation. The writer is closed before the final name becomes visible.
    pub fn publish_assessment_channel_ack(&self, bytes: &[u8]) -> Result<(), WorkspaceError> {
        use aiw_provider_wsb::assessment_channel::{CHANNEL_ACK_LEAF, MAX_ACK_BYTES};
        use windows::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        if bytes.is_empty() || bytes.len() > MAX_ACK_BYTES {
            return Err(WorkspaceError::IdentityRejected);
        }
        self.revalidate()?;
        let pending = "assessment-channel-ack.json.pending";
        let created = self.create_output_file_new(pending)?;
        let mut file = created.into_file();
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| WorkspaceError::Native {
                operation: "channel ACK flush",
                detail: e.to_string(),
            })?;
        drop(file);
        self.revalidate()?;
        let source: Vec<u16> = self
            .output_path()
            .join(pending)
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let target: Vec<u16> = self
            .output_path()
            .join(CHANNEL_ACK_LEAF)
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: held local ordinary parent and two fixed immediate names;
        // WRITE_THROUGH does not request REPLACE_EXISTING or cross-volume copy.
        unsafe {
            MoveFileExW(
                PCWSTR(source.as_ptr()),
                PCWSTR(target.as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )
        }
        .map_err(|e| WorkspaceError::Native {
            operation: "channel ACK publication",
            detail: e.to_string(),
        })?;
        let published =
            self.open_assessment_channel_file(AssessmentChannelFile::Acknowledgement)?;
        let actual = published.read()?;
        if actual != bytes {
            return Err(WorkspaceError::IdentityRejected);
        }
        published.revalidate()?;
        self.revalidate()
    }

    pub fn tools_path(&self) -> PathBuf {
        self.root_path.join("tools")
    }

    pub fn output_path(&self) -> PathBuf {
        self.root_path.join("output")
    }

    /// Create a new protected file directly below the held workspace root.
    pub fn create_root_file_new(&self, leaf: &str) -> Result<CreatedWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        create_owner_system_file_handle(&self.root, leaf, &self.evidence.owner_sid)
    }

    pub fn create_root_directory_new(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.create_root_directory_new_with_policy(leaf, WorkspaceAclPolicy::Protected)
    }

    pub fn create_root_directory_new_with_policy(
        &self,
        leaf: &str,
        policy: WorkspaceAclPolicy,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.revalidate()?;
        create_directory_handle_with_policy(
            &self.root,
            leaf,
            &self.evidence.owner_sid,
            policy.is_protected(),
        )
    }

    /// Create a new protected file directly below the held tools directory.
    pub fn create_tools_file_new(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        create_owner_system_file_handle(&self.tools, leaf, &self.evidence.owner_sid)
    }

    pub fn create_tools_directory_new(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.create_tools_directory_new_with_policy(leaf, WorkspaceAclPolicy::Protected)
    }

    pub fn create_tools_directory_new_with_policy(
        &self,
        leaf: &str,
        policy: WorkspaceAclPolicy,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.revalidate()?;
        create_directory_handle_with_policy(
            &self.tools,
            leaf,
            &self.evidence.owner_sid,
            policy.is_protected(),
        )
    }

    /// Create a new protected file directly below the held output directory.
    pub fn create_output_file_new(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        create_owner_system_file_handle(&self.output, leaf, &self.evidence.owner_sid)
    }

    pub fn create_output_directory_new(
        &self,
        leaf: &str,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.create_output_directory_new_with_policy(leaf, WorkspaceAclPolicy::Protected)
    }

    pub fn create_output_directory_new_with_policy(
        &self,
        leaf: &str,
        policy: WorkspaceAclPolicy,
    ) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
        self.revalidate()?;
        create_directory_handle_with_policy(
            &self.output,
            leaf,
            &self.evidence.owner_sid,
            policy.is_protected(),
        )
    }

    /// Strictly reopen an existing immediate child below the workspace root.
    /// `protected_acl` selects the fixed ACL form expected for that child.
    pub fn reopen_root_directory(
        &self,
        leaf: &str,
        acl_policy: WorkspaceAclPolicy,
    ) -> Result<BoundWorkspaceDirectory, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_directory(&self.root, leaf, &self.evidence.owner_sid, acl_policy)
    }

    pub fn reopen_root_file_readonly(
        &self,
        leaf: &str,
    ) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file_readonly(&self.root, leaf, &self.evidence.owner_sid)
    }

    pub fn reopen_root_file(&self, leaf: &str) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file(&self.root, leaf, &self.evidence.owner_sid)
    }

    pub fn reopen_tools_directory(
        &self,
        leaf: &str,
        acl_policy: WorkspaceAclPolicy,
    ) -> Result<BoundWorkspaceDirectory, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_directory(&self.tools, leaf, &self.evidence.owner_sid, acl_policy)
    }

    pub fn reopen_tools_file(&self, leaf: &str) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file(&self.tools, leaf, &self.evidence.owner_sid)
    }

    pub fn reopen_tools_file_readonly(
        &self,
        leaf: &str,
    ) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file_readonly(&self.tools, leaf, &self.evidence.owner_sid)
    }

    pub fn reopen_output_directory(
        &self,
        leaf: &str,
        acl_policy: WorkspaceAclPolicy,
    ) -> Result<BoundWorkspaceDirectory, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_directory(&self.output, leaf, &self.evidence.owner_sid, acl_policy)
    }

    pub fn reopen_output_file(&self, leaf: &str) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file(&self.output, leaf, &self.evidence.owner_sid)
    }

    /// Read-only held output authority, compatible with external script readers.
    pub fn reopen_output_file_readonly(
        &self,
        leaf: &str,
    ) -> Result<BoundWorkspaceFile, WorkspaceError> {
        self.revalidate()?;
        reopen_bound_file_readonly(&self.output, leaf, &self.evidence.owner_sid)
    }

    pub fn evidence(&self) -> &WorkspaceBindingEvidence {
        &self.evidence
    }

    /// Revalidates every held handle immediately before a privileged or
    /// provider mutation. The comparison is handle-based, not path-only.
    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        let owner = CurrentUser::query()?;
        let root = verify_owner_system_directory(&self.root, &owner.sid)?;
        let tools = verify_owner_system_directory(&self.tools, &owner.sid)?;
        let output = verify_owner_system_directory(&self.output, &owner.sid)?;
        if root != self.evidence.root
            || tools != self.evidence.tools
            || output != self.evidence.output
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        let parent = directory_identity(&self.parent)?;
        if parent != self.evidence.parent {
            return Err(WorkspaceError::IdentityRejected);
        }
        if Path::new(&root.final_path)
            .parent()
            .is_none_or(|value| !same_path(&parent.final_path, value))
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        let current_root = open_held_directory(&self.root_path)
            .and_then(|file| verify_owner_system_directory(&file, &owner.sid))?;
        let current_parent_path = self
            .root_path
            .parent()
            .ok_or(WorkspaceError::IdentityRejected)?;
        let current_parent =
            open_held_directory(current_parent_path).and_then(|file| directory_identity(&file))?;
        let current_tools = open_held_directory(&self.tools_path())
            .and_then(|file| verify_owner_system_directory(&file, &owner.sid))?;
        let current_output = open_held_directory(&self.output_path())
            .and_then(|file| verify_owner_system_directory(&file, &owner.sid))?;
        if current_parent != self.evidence.parent
            || current_root != self.evidence.root
            || current_tools != self.evidence.tools
            || current_output != self.evidence.output
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        Ok(())
    }
}

fn validate_leaf(leaf: &str) -> Result<(), WorkspaceError> {
    if leaf.is_empty()
        || leaf.len() > 80
        || !leaf
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || !leaf.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(WorkspaceError::InvalidLeaf);
    }
    let upper = leaf.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'))
    {
        return Err(WorkspaceError::InvalidLeaf);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ChildLeaf<'a>(&'a str);

impl<'a> ChildLeaf<'a> {
    fn fixed(leaf: &'a str) -> Result<Self, WorkspaceError> {
        validate_new_child_leaf(leaf, false)?;
        Ok(Self(leaf))
    }

    fn portable(leaf: &'a str) -> Result<Self, WorkspaceError> {
        validate_portable_payload_leaf(leaf)?;
        Ok(Self(leaf))
    }
}

pub(crate) fn validate_portable_payload_leaf(leaf: &str) -> Result<(), WorkspaceError> {
    validate_new_child_leaf(leaf, true)
}

fn validate_new_child_leaf(leaf: &str, allow_at_sign: bool) -> Result<(), WorkspaceError> {
    if leaf.is_empty()
        || leaf.len() > 255
        || leaf.ends_with(['.', ' '])
        || !leaf.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.')
                || (allow_at_sign && byte == b'@')
        })
        || !(leaf.as_bytes()[0].is_ascii_alphanumeric() || leaf.as_bytes()[0] == b'.')
    {
        return Err(WorkspaceError::InvalidLeaf);
    }
    let stem = leaf.split('.').next().unwrap_or_default();
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'))
    {
        return Err(WorkspaceError::InvalidLeaf);
    }
    Ok(())
}

/// Validate an ordinary single Windows path component before an open.
fn validate_ordinary_component(leaf: &str) -> Result<(), WorkspaceError> {
    let stem = leaf
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    if leaf.is_empty()
        || leaf.encode_utf16().count() > 255
        || leaf.ends_with(['.', ' '])
        || leaf
            .chars()
            .any(|character| character.is_control() || "<>:\"/\\|?*".contains(character))
        || matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
    {
        return Err(WorkspaceError::InvalidLeaf);
    }
    Ok(())
}

/// Retain every ordinary ancestor and the selected regular file. Check the
/// drive itself before opening any pathname; walk children relative to their
/// held local directory handles, never through a junction or mapped drive.
pub struct HeldExistingFixedFile {
    location: HeldLocalLocation,
}

impl HeldExistingFixedFile {
    fn sibling_parent(&self) -> Result<&File, WorkspaceError> {
        self.revalidate()?;
        self.location
            .chain
            .get(
                self.location
                    .chain
                    .len()
                    .checked_sub(2)
                    .ok_or(WorkspaceError::InvalidParent)?,
            )
            .ok_or(WorkspaceError::InvalidParent)
    }

    pub(crate) fn create_new_sibling_file(&self, leaf: &str) -> Result<File, WorkspaceError> {
        create_new_file_relative(self.sibling_parent()?, leaf)
    }

    /// The compiled script requires a measured file ID immediately at
    /// creation. Keep ordinary receipt writes on their existing narrow handle.
    pub(crate) fn create_owned_sibling_file(&self, leaf: &str) -> Result<File, WorkspaceError> {
        create_measured_file_relative(self.sibling_parent()?, leaf)
    }

    /// Create the fixed empty worker candidate, retaining a read/write handle.
    /// The worker may fill the same ordinary object, but neither replacement
    /// nor deletion is shared while this exact handle remains alive.
    pub(crate) fn create_owned_mutable_sibling_file(
        &self,
        leaf: &str,
    ) -> Result<File, WorkspaceError> {
        validate_ordinary_component(leaf)?;
        open_child_handle(
            self.sibling_parent()?,
            leaf,
            None,
            FILE_READ_DATA.0
                | FILE_READ_ATTRIBUTES.0
                | FILE_READ_EA.0
                | READ_CONTROL.0
                | FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0,
            FILE_CREATE_DISPOSITION,
            FILE_NON_DIRECTORY_CREATE_OPTION
                | FILE_SYNCHRONOUS_IO_NONALERT_OPTION
                | FILE_FLAG_OPEN_REPARSE_POINT.0,
        )
    }

    /// Identity of the exact held ordinary file, for binding an independently
    /// measured read handle without releasing this retained native path.
    pub fn identity(&self) -> Result<WindowsFileIdentity, WorkspaceError> {
        self.revalidate()?;
        file_identity(
            self.location
                .chain
                .last()
                .ok_or(WorkspaceError::InvalidParent)?,
        )
    }

    /// Delete only the exact file this run created, even if the leaf has been
    /// replaced after a read handle closed. The parent remains held.
    pub(crate) fn remove_owned_sibling_file(
        &self,
        leaf: &str,
        expected: &WindowsFileIdentity,
    ) -> Result<(), WorkspaceError> {
        validate_ordinary_component(leaf)?;
        let parent = self.sibling_parent()?;
        let opened = open_child_handle(
            parent,
            leaf,
            None,
            DELETE.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | SYNCHRONIZE.0,
            FILE_SHARE_READ.0,
            FILE_OPEN_DISPOSITION,
            FILE_NON_DIRECTORY_CREATE_OPTION
                | FILE_SYNCHRONOUS_IO_NONALERT_OPTION
                | FILE_FLAG_OPEN_REPARSE_POINT.0,
        )?;
        if basic_attributes(&opened)?
            & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)
            != 0
            || file_identity(&opened)? != *expected
        {
            return Err(WorkspaceError::IdentityRejected);
        }
        crate::exact_dispose::mark_delete(&opened).map_err(|error| WorkspaceError::Native {
            operation: "remove exact owned worker sibling",
            detail: error.to_string(),
        })?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.location.path
    }

    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        self.location.revalidate()
    }
}

pub fn hold_existing_fixed_file(path: &Path) -> Result<HeldExistingFixedFile, WorkspaceError> {
    let parts = FixedLocalPath::parse(path)?;
    if parts.components.is_empty() {
        return Err(WorkspaceError::InvalidLeaf);
    }
    Ok(HeldExistingFixedFile {
        location: HeldLocalLocation::open(parts, LocalLocationPurpose::CustodyFile)?,
    })
}

/// Existing local output parent and a validated new leaf. The full ancestry
/// stays held without delete sharing; directory writes remain possible.
/// Resolve short aliases only after the root-to-leaf non-reparse walk.
pub struct HeldFixedOutputParent {
    location: HeldLocalLocation,
    output: PathBuf,
}

impl HeldFixedOutputParent {
    pub fn output(&self) -> &Path {
        &self.output
    }

    pub fn parent(&self) -> &Path {
        &self.location.path
    }

    pub fn revalidate(&self) -> Result<(), WorkspaceError> {
        self.location.revalidate()
    }
}

pub fn hold_fixed_output_parent(output: &Path) -> Result<HeldFixedOutputParent, WorkspaceError> {
    let mut parts = FixedLocalPath::parse(output)?;
    let leaf = parts.components.pop().ok_or(WorkspaceError::InvalidLeaf)?;
    let location = HeldLocalLocation::open(parts, LocalLocationPurpose::OutputParent)?;
    let output = location.path.join(leaf);
    Ok(HeldFixedOutputParent { location, output })
}

// Closed purposes: existing fixed custody keeps exact spelling and denies
// writes; an output directory permits directory write sharing, not deletion.
// The source profile permits writes to ordinary ancestors, retaining the
// exact original read-only source directory lease at the leaf. Results
// read-only/export deliberately do not inherit fixed-volume restrictions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalLocationPurpose {
    CustodyFile,
    OutputParent,
    SourceDirectory,
}

struct FixedLocalPath {
    root: PathBuf,
    components: Vec<String>,
}

impl FixedLocalPath {
    fn parse(path: &Path) -> Result<Self, WorkspaceError> {
        // Inspect the raw spelling: Path::components normalizes some dot and
        // separator components, which must be refused before any drive probe.
        let text = path.to_str().ok_or(WorkspaceError::InvalidParent)?;
        Self::parse_dos(text, false, false)
    }

    fn parse_source(path: &Path) -> Result<Self, WorkspaceError> {
        let text = path.to_str().ok_or(WorkspaceError::InvalidParent)?;
        if let Some(verbatim) = text.strip_prefix(r"\\?\") {
            // Only the local DOS form, never UNC, volumes or device paths.
            // Retain literal verbatim components, including legal trailing
            // periods and spaces, without DOS normalization.
            Self::parse_dos(verbatim, true, true)
        } else {
            // Win32 ordinary DOS directory paths also accept slash and a
            // trailing directory separator. Do not normalize traversal.
            Self::parse_dos(&text.replace('/', "\\"), true, false)
        }
    }

    fn parse_dos(text: &str, directory: bool, verbatim: bool) -> Result<Self, WorkspaceError> {
        let bytes = text.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
        {
            return Err(WorkspaceError::InvalidParent);
        }
        let tail = if directory {
            text[3..].trim_end_matches('\\')
        } else {
            &text[3..]
        };
        let components = if tail.is_empty() {
            Vec::new()
        } else {
            tail.split('\\')
                .map(|name| {
                    // An actual verbatim name may end in a dot or space.
                    // Validate its ordinary stem without changing the name
                    // passed to the relative NT open. Dot/.. alone remain
                    // invalid and no separator or device is permitted.
                    let validated = if verbatim {
                        name.trim_end_matches(['.', ' '])
                    } else {
                        name
                    };
                    validate_ordinary_component(validated)?;
                    if name.encode_utf16().count() > 255 {
                        return Err(WorkspaceError::InvalidLeaf);
                    }
                    Ok(name.to_owned())
                })
                .collect::<Result<Vec<_>, WorkspaceError>>()?
        };
        Ok(Self {
            root: PathBuf::from(&text[..3]),
            components,
        })
    }

    fn require_fixed(&self, drive_type: impl FnOnce(&Path) -> u32) -> Result<(), WorkspaceError> {
        if drive_type(&self.root) != DRIVE_FIXED {
            return Err(WorkspaceError::InvalidParent);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct HeldLocalLocation {
    path: PathBuf,
    chain: Vec<File>,
    purpose: LocalLocationPurpose,
}

fn source_directory_access(leaf: bool) -> u32 {
    let traversal = FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0;
    if leaf {
        traversal | FILE_LIST_DIRECTORY.0 | FILE_READ_EA.0 | READ_CONTROL.0
    } else {
        traversal
    }
}

fn source_directory_share(leaf: bool) -> u32 {
    if leaf {
        FILE_SHARE_READ.0
    } else {
        FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0
    }
}

impl HeldLocalLocation {
    fn open(parts: FixedLocalPath, purpose: LocalLocationPurpose) -> Result<Self, WorkspaceError> {
        let wide = wide_path(&parts.root)?;
        // SAFETY: NUL-terminated ordinary DOS drive root, before any file open.
        parts.require_fixed(|_| unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) })?;
        let custody = purpose == LocalLocationPurpose::CustodyFile;
        let source = purpose == LocalLocationPurpose::SourceDirectory;
        let root_handle = if custody {
            open_held_parent_readonly(&parts.root)?
        } else if source {
            let leaf = parts.components.is_empty();
            let file = OpenOptions::new()
                .access_mode(source_directory_access(leaf))
                .share_mode(source_directory_share(leaf))
                .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                .open(&parts.root)
                .map_err(|error| match error.raw_os_error() {
                    Some(32 | 33) => WorkspaceError::Busy,
                    _ => WorkspaceError::Native {
                        operation: "CreateFileW(source-drive)",
                        detail: error.to_string(),
                    },
                })?;
            ensure_directory_handle(&file)?;
            file
        } else {
            open_held_directory(&parts.root)?
        };
        verify_local_acl_volume(&root_handle)?;
        if !same_path(final_path(&root_handle)?, &parts.root) {
            return Err(WorkspaceError::IdentityRejected);
        }
        let mut spelling = parts.root;
        let mut chain = vec![root_handle];
        for (index, component) in parts.components.iter().enumerate() {
            let leaf = index + 1 == parts.components.len();
            let file_leaf = custody && leaf;
            let (access, kind) = if file_leaf {
                (
                    FILE_READ_DATA.0 | FILE_READ_EA.0,
                    FILE_NON_DIRECTORY_CREATE_OPTION,
                )
            } else if source {
                (source_directory_access(leaf), FILE_DIRECTORY_CREATE_OPTION)
            } else {
                (FILE_LIST_DIRECTORY.0, FILE_DIRECTORY_CREATE_OPTION)
            };
            let share = if custody {
                FILE_SHARE_READ.0
            } else if source {
                source_directory_share(leaf)
            } else {
                FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0
            };
            let access = if source {
                access
            } else {
                access | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | SYNCHRONIZE.0
            };
            let file = open_child_handle(
                chain.last().ok_or(WorkspaceError::InvalidParent)?,
                component,
                None,
                access,
                share,
                FILE_OPEN_DISPOSITION,
                kind | FILE_SYNCHRONOUS_IO_NONALERT_OPTION | FILE_FLAG_OPEN_REPARSE_POINT.0,
            )?;
            if file_leaf {
                if basic_attributes(&file)?
                    & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)
                    != 0
                {
                    return Err(WorkspaceError::IdentityRejected);
                }
            } else {
                ensure_directory_handle(&file)?;
            }
            verify_local_acl_volume(&file)?;
            chain.push(file);
            spelling.push(component);
        }
        let path = final_path(chain.last().ok_or(WorkspaceError::InvalidParent)?)?;
        if custody && !same_path(&path, spelling) {
            return Err(WorkspaceError::IdentityRejected);
        }
        let held = Self {
            path,
            chain,
            purpose,
        };
        held.revalidate()?;
        Ok(held)
    }

    fn revalidate(&self) -> Result<(), WorkspaceError> {
        for (index, file) in self.chain.iter().enumerate() {
            if self.purpose == LocalLocationPurpose::CustodyFile && index + 1 == self.chain.len() {
                if basic_attributes(file)?
                    & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)
                    != 0
                {
                    return Err(WorkspaceError::IdentityRejected);
                }
            } else {
                ensure_directory_handle(file)?;
            }
        }
        if !same_path(
            final_path(self.chain.last().ok_or(WorkspaceError::InvalidParent)?)?,
            &self.path,
        ) {
            return Err(WorkspaceError::IdentityRejected);
        }
        Ok(())
    }
}

/// The source root itself remains read-only with no write/delete sharing.
/// Retain all validated ordinary fixed-volume ancestors for the inventory's
/// lifetime. Duplicate the already-held leaf handle, never reopen its path.
#[derive(Debug)]
pub(crate) struct HeldFixedSourceDirectory(HeldLocalLocation);

impl HeldFixedSourceDirectory {
    pub(crate) fn open(path: &Path) -> Result<Self, WorkspaceError> {
        HeldLocalLocation::open(
            FixedLocalPath::parse_source(path)?,
            LocalLocationPurpose::SourceDirectory,
        )
        .map(Self)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0.path
    }

    pub(crate) fn duplicate_root(&self) -> Result<File, WorkspaceError> {
        self.0
            .chain
            .last()
            .ok_or(WorkspaceError::InvalidParent)?
            .try_clone()
            .map_err(|error| WorkspaceError::Native {
                operation: "DuplicateHandle(source-root)",
                detail: error.to_string(),
            })
    }

    pub(crate) fn revalidate(&self) -> Result<(), WorkspaceError> {
        self.0.revalidate()
    }
}
/// Create a new regular file under a caller-held ordinary directory. The
/// file inherits the directory's permissions and is held against replacement
/// or competing writers. Only one ordinary Unicode filename is accepted.
pub fn create_new_file_relative(parent: &File, leaf: &str) -> Result<File, WorkspaceError> {
    validate_ordinary_component(leaf)?;
    ensure_directory_handle(parent)?;
    open_child_handle(
        parent,
        leaf,
        None,
        FILE_GENERIC_WRITE.0,
        FILE_SHARE_READ.0,
        FILE_CREATE_DISPOSITION,
        FILE_NON_DIRECTORY_CREATE_OPTION
            | FILE_SYNCHRONOUS_IO_NONALERT_OPTION
            | FILE_FLAG_OPEN_REPARSE_POINT.0,
    )
}

/// Local create-new output whose exact native identity must be measured
/// before its write handle closes (installer staging, capture or fixed script).
pub(crate) fn create_measured_file_relative(
    parent: &File,
    leaf: &str,
) -> Result<File, WorkspaceError> {
    validate_ordinary_component(leaf)?;
    ensure_directory_handle(parent)?;
    open_child_handle(
        parent,
        leaf,
        None,
        FILE_GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0,
        FILE_SHARE_READ.0,
        FILE_CREATE_DISPOSITION,
        FILE_NON_DIRECTORY_CREATE_OPTION
            | FILE_SYNCHRONOUS_IO_NONALERT_OPTION
            | FILE_FLAG_OPEN_REPARSE_POINT.0,
    )
}

#[cfg(test)]
fn create_directory(path: &Path, descriptor: &SecurityDescriptor) -> Result<(), WorkspaceError> {
    let wide = wide_path(path)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `wide` is NUL-terminated and lives through the call. The security
    // descriptor is a LocalAlloc-owned self-relative descriptor held by
    // `descriptor`; SECURITY_ATTRIBUTES is initialized and non-inheritable.
    match unsafe {
        windows::Win32::Storage::FileSystem::CreateDirectoryW(
            PCWSTR(wide.as_ptr()),
            Some(&attributes),
        )
    } {
        Ok(()) => Ok(()),
        Err(error) if matches!(error.code().0 as u32, 0x8007_00b7 | 0x8007_0050) => {
            Err(WorkspaceError::AlreadyExists)
        }
        Err(error) => Err(native("CreateDirectoryW", error)),
    }
}

/// Create one new owner/SYSTEM-protected directory relative to a held parent
/// and return the creation handle.  This is intentionally not an
/// create-or-open helper: an existing name is always a conflict.
fn create_owner_system_directory_handle(
    parent: &File,
    leaf: &str,
    owner_sid: &str,
) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
    create_directory_handle_with_policy(parent, leaf, owner_sid, true)
}

fn create_directory_handle_with_policy(
    parent: &File,
    leaf: &str,
    owner_sid: &str,
    protected_acl: bool,
) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
    create_directory_handle(
        parent,
        ChildLeaf::fixed(leaf)?,
        owner_sid,
        protected_acl,
        None,
    )
}

fn create_directory_handle(
    parent: &File,
    leaf: ChildLeaf<'_>,
    owner_sid: &str,
    protected_acl: bool,
    recovery_path: Option<&Path>,
) -> Result<CreatedWorkspaceDirectory, WorkspaceError> {
    let descriptor = if protected_acl {
        SecurityDescriptor::owner_system_only(owner_sid, true)?
    } else {
        SecurityDescriptor::owner_only(owner_sid)?
    };
    let file = create_child_handle(
        parent,
        leaf,
        Some(&descriptor),
        true,
        FILE_CREATE_DISPOSITION,
        true,
        true,
    )?;
    let validation = (|| {
        clear_short_name(&file)?;
        let owner = OwnedSid::from_string(owner_sid)?;
        verify_owner_system_acl(&file, &owner, protected_acl, true)?;
        let identity = directory_identity(&file)?;
        verify_created_child(parent, leaf.0, &file, true)?;
        Ok(identity)
    })();
    let identity = validation.map_err(|error: WorkspaceError| match recovery_path {
        Some(path) => WorkspaceError::PartialWorkspace {
            path: path.to_string_lossy().into_owned(),
            detail: error.to_string(),
        },
        None => error,
    })?;
    Ok(CreatedWorkspaceDirectory {
        file,
        identity,
        owner_sid: owner_sid.to_owned(),
        acl_policy: if protected_acl {
            WorkspaceAclPolicy::Protected
        } else {
            WorkspaceAclPolicy::Inherited
        },
    })
}

/// Create one new owner/SYSTEM-protected file relative to a held parent and
/// return the creation handle.  The handle is opened without delete sharing;
/// callers can write and flush it without a path reopen or adoption race.
fn create_owner_system_file_handle(
    parent: &File,
    leaf: &str,
    owner_sid: &str,
) -> Result<CreatedWorkspaceFile, WorkspaceError> {
    create_file_handle(parent, ChildLeaf::fixed(leaf)?, owner_sid)
}

fn create_file_handle(
    parent: &File,
    leaf: ChildLeaf<'_>,
    owner_sid: &str,
) -> Result<CreatedWorkspaceFile, WorkspaceError> {
    // Set the exact token user as owner even when TokenOwner defaults to an
    // administrator group. Omit the DACL so the held parent's two ACEs inherit
    // unchanged, preserving the fixed workspace ACL contract.
    let descriptor = SecurityDescriptor::owner_only(owner_sid)?;
    let file = create_child_handle(
        parent,
        leaf,
        Some(&descriptor),
        false,
        FILE_CREATE_DISPOSITION,
        true,
        true,
    )?;
    clear_short_name(&file)?;
    let owner = OwnedSid::from_string(owner_sid)?;
    verify_owner_system_acl(&file, &owner, false, false)?;
    let identity = file_identity(&file)?;
    verify_created_child(parent, leaf.0, &file, false)?;
    Ok(CreatedWorkspaceFile {
        file,
        identity,
        owner_sid: owner_sid.to_owned(),
    })
}

fn reopen_bound_directory(
    parent: &File,
    leaf: &str,
    owner_sid: &str,
    acl_policy: WorkspaceAclPolicy,
) -> Result<BoundWorkspaceDirectory, WorkspaceError> {
    let child = ChildLeaf::fixed(leaf)?;
    let owner = OwnedSid::from_string(owner_sid)?;
    let parent_identity = directory_identity(parent)?;
    let file = create_child_handle(
        parent,
        child,
        None,
        true,
        FILE_OPEN_DISPOSITION,
        false,
        false,
    )?;
    verify_owner_system_acl(&file, &owner, acl_policy.is_protected(), true)?;
    let identity = directory_identity(&file)?;
    verify_created_child(parent, leaf, &file, true)?;
    verify_exact_child_entry(parent, leaf, &identity)?;
    if directory_identity(parent)? != parent_identity {
        return Err(WorkspaceError::IdentityRejected);
    }
    let parent_handle = parent.try_clone().map_err(|error| WorkspaceError::Native {
        operation: "DuplicateHandle(bound-directory-parent)",
        detail: error.to_string(),
    })?;
    Ok(BoundWorkspaceDirectory {
        parent: parent_handle,
        file,
        identity,
        parent_identity,
        leaf: leaf.to_owned(),
        owner_sid: owner_sid.to_owned(),
        acl_policy,
    })
}

fn reopen_bound_file(
    parent: &File,
    leaf: &str,
    owner_sid: &str,
) -> Result<BoundWorkspaceFile, WorkspaceError> {
    let child = ChildLeaf::fixed(leaf)?;
    let owner = OwnedSid::from_string(owner_sid)?;
    let parent_identity = directory_identity(parent)?;
    let file = create_child_handle(
        parent,
        child,
        None,
        false,
        FILE_OPEN_DISPOSITION,
        false,
        true,
    )?;
    verify_owner_system_acl(&file, &owner, false, false)?;
    let identity = file_identity(&file)?;
    verify_created_child(parent, leaf, &file, false)?;
    verify_exact_child_entry(parent, leaf, &identity)?;
    if directory_identity(parent)? != parent_identity {
        return Err(WorkspaceError::IdentityRejected);
    }
    let parent_handle = parent.try_clone().map_err(|error| WorkspaceError::Native {
        operation: "DuplicateHandle(bound-file-parent)",
        detail: error.to_string(),
    })?;
    Ok(BoundWorkspaceFile {
        parent: parent_handle,
        file,
        identity,
        parent_identity,
        leaf: leaf.to_owned(),
        owner_sid: owner_sid.to_owned(),
    })
}

fn reopen_bound_directory_readonly(
    parent: &File,
    leaf: &str,
    owner_sid: &str,
    acl_policy: WorkspaceAclPolicy,
) -> Result<BoundWorkspaceDirectory, WorkspaceError> {
    reopen_child_directory_readonly(parent, ChildLeaf::fixed(leaf)?, owner_sid, acl_policy)
}

fn reopen_child_directory_readonly(
    parent: &File,
    child: ChildLeaf<'_>,
    owner_sid: &str,
    acl_policy: WorkspaceAclPolicy,
) -> Result<BoundWorkspaceDirectory, WorkspaceError> {
    let leaf = child.0;
    let owner = OwnedSid::from_string(owner_sid)?;
    let parent_identity = directory_identity(parent)?;
    let file = open_child_read_authority_with_sharing(parent, child, true, FILE_SHARE_READ.0)?;
    verify_owner_system_acl(&file, &owner, acl_policy.is_protected(), true)?;
    let identity = directory_identity(&file)?;
    verify_created_child(parent, leaf, &file, true)?;
    verify_exact_child_entry(parent, leaf, &identity)?;
    if directory_identity(parent)? != parent_identity {
        return Err(WorkspaceError::IdentityRejected);
    }
    let parent_handle = parent.try_clone().map_err(|error| WorkspaceError::Native {
        operation: "DuplicateHandle(readonly-bound-directory-parent)",
        detail: error.to_string(),
    })?;
    Ok(BoundWorkspaceDirectory {
        parent: parent_handle,
        file,
        identity,
        parent_identity,
        leaf: leaf.to_owned(),
        owner_sid: owner_sid.to_owned(),
        acl_policy,
    })
}

fn reopen_bound_file_readonly(
    parent: &File,
    leaf: &str,
    owner_sid: &str,
) -> Result<BoundWorkspaceFile, WorkspaceError> {
    reopen_child_file_readonly(parent, ChildLeaf::fixed(leaf)?, owner_sid)
}

fn reopen_child_file_readonly(
    parent: &File,
    child: ChildLeaf<'_>,
    owner_sid: &str,
) -> Result<BoundWorkspaceFile, WorkspaceError> {
    let leaf = child.0;
    let owner = OwnedSid::from_string(owner_sid)?;
    let parent_identity = directory_identity(parent)?;
    let file = open_child_read_authority_with_sharing(parent, child, false, FILE_SHARE_READ.0)?;
    verify_owner_system_acl(&file, &owner, false, false)?;
    let identity = file_identity(&file)?;
    verify_created_child(parent, leaf, &file, false)?;
    verify_exact_child_entry(parent, leaf, &identity)?;
    if directory_identity(parent)? != parent_identity {
        return Err(WorkspaceError::IdentityRejected);
    }
    let parent_handle = parent.try_clone().map_err(|error| WorkspaceError::Native {
        operation: "DuplicateHandle(readonly-bound-file-parent)",
        detail: error.to_string(),
    })?;
    Ok(BoundWorkspaceFile {
        parent: parent_handle,
        file,
        identity,
        parent_identity,
        leaf: leaf.to_owned(),
        owner_sid: owner_sid.to_owned(),
    })
}

fn verify_exact_child_entry(
    parent: &File,
    leaf: &str,
    identity: &WindowsFileIdentity,
) -> Result<(), WorkspaceError> {
    let mut last_error = None;
    let entry = (0..4)
        .find_map(|_| match exact_directory_entry(parent, leaf) {
            Ok(entry) => Some(entry),
            Err(error) => {
                last_error = Some(error);
                std::thread::yield_now();
                None
            }
        })
        .ok_or_else(|| WorkspaceError::Native {
            operation: "GetFileInformationByHandleEx(exact-child-entry)",
            detail: last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "exact child entry was not observed".to_owned()),
        })?;
    let expected_file_id =
        hex::decode(&identity.file_id).map_err(|_| WorkspaceError::IdentityRejected)?;
    if expected_file_id.as_slice() != entry.file_id
        || entry.name != leaf
        || entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    Ok(())
}

fn open_child_read_authority(
    parent: &File,
    leaf: &str,
    directory: bool,
) -> Result<File, WorkspaceError> {
    open_child_read_authority_with_sharing(
        parent,
        ChildLeaf::fixed(leaf)?,
        directory,
        FILE_SHARE_READ.0,
    )
}

fn open_child_read_authority_with_sharing(
    parent: &File,
    leaf: ChildLeaf<'_>,
    directory: bool,
    sharing: u32,
) -> Result<File, WorkspaceError> {
    let mut name: Vec<u16> = leaf.0.encode_utf16().collect();
    let mut unicode = NtUnicodeString {
        length: u16::try_from(name.len() * 2).map_err(|_| WorkspaceError::InvalidLeaf)?,
        maximum_length: u16::try_from(name.len() * 2).map_err(|_| WorkspaceError::InvalidLeaf)?,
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
    let create_options = if directory {
        FILE_DIRECTORY_CREATE_OPTION
    } else {
        FILE_NON_DIRECTORY_CREATE_OPTION
    } | FILE_SYNCHRONOUS_IO_NONALERT_OPTION
        | FILE_FLAG_OPEN_REPARSE_POINT.0;
    let mut handle = std::ptr::null_mut();
    let mut io_status = NtIoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: all pointers reference local buffers valid through the call;
    // successful NtCreateFile returns one uniquely owned handle.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &mut attributes,
            &mut io_status,
            std::ptr::null_mut(),
            FILE_ATTRIBUTE_NORMAL.0,
            sharing,
            FILE_OPEN_DISPOSITION,
            create_options,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_NOT_FOUND.0 {
        return Err(WorkspaceError::ChildNotFound);
    }
    if status == STATUS_FILE_IS_A_DIRECTORY.0 {
        return Err(WorkspaceError::IdentityRejected);
    }
    if status < 0 || handle.is_null() {
        return Err(WorkspaceError::Native {
            operation: "NtCreateFile(relative-read-authority)",
            detail: format!("ntstatus=0x{:08x}", status as u32),
        });
    }
    // SAFETY: NtCreateFile returned a uniquely owned kernel handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn create_child_handle(
    parent: &File,
    leaf: ChildLeaf<'_>,
    descriptor: Option<&SecurityDescriptor>,
    directory: bool,
    disposition: u32,
    mutating: bool,
    writable: bool,
) -> Result<File, WorkspaceError> {
    let desired_access = if !mutating && directory {
        FILE_LIST_DIRECTORY.0
            | FILE_READ_ATTRIBUTES.0
            | FILE_READ_EA.0
            | READ_CONTROL.0
            | SYNCHRONIZE.0
    } else if !mutating && writable {
        FILE_READ_DATA.0
            | FILE_WRITE_DATA.0
            | FILE_READ_ATTRIBUTES.0
            | READ_CONTROL.0
            | SYNCHRONIZE.0
    } else if !mutating {
        FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | SYNCHRONIZE.0
    } else if directory {
        FILE_LIST_DIRECTORY.0
            | FILE_ADD_SUBDIRECTORY.0
            | FILE_READ_ATTRIBUTES.0
            | FILE_READ_EA.0
            | FILE_WRITE_ATTRIBUTES.0
            | DELETE.0
            | READ_CONTROL.0
            | SYNCHRONIZE.0
    } else {
        FILE_READ_DATA.0
            | FILE_WRITE_DATA.0
            | FILE_READ_EA.0
            | FILE_WRITE_EA.0
            | FILE_READ_ATTRIBUTES.0
            | FILE_WRITE_ATTRIBUTES.0
            | DELETE.0
            | READ_CONTROL.0
            | SYNCHRONIZE.0
    };
    let share_access = if !mutating {
        FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0
    } else if directory {
        FILE_SHARE_DELETE.0 | FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0
    } else {
        FILE_SHARE_READ.0
    };
    let create_options = if directory {
        FILE_DIRECTORY_CREATE_OPTION
    } else {
        FILE_NON_DIRECTORY_CREATE_OPTION
    } | FILE_SYNCHRONOUS_IO_NONALERT_OPTION
        | FILE_WRITE_THROUGH_OPTION
        | FILE_FLAG_OPEN_REPARSE_POINT.0;
    open_child_handle(
        parent,
        leaf.0,
        descriptor,
        desired_access,
        share_access,
        disposition,
        create_options,
    )
}

fn open_child_handle(
    parent: &File,
    leaf: &str,
    descriptor: Option<&SecurityDescriptor>,
    desired_access: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
) -> Result<File, WorkspaceError> {
    let mut name: Vec<u16> = leaf.encode_utf16().collect();
    let length = u16::try_from(name.len() * 2).map_err(|_| WorkspaceError::InvalidLeaf)?;
    let mut unicode = NtUnicodeString {
        length,
        maximum_length: length,
        buffer: name.as_mut_ptr(),
    };
    let mut attributes = NtObjectAttributes {
        length: size_of::<NtObjectAttributes>() as u32,
        root_directory: raw_handle(parent).0,
        object_name: &mut unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: descriptor.map_or(std::ptr::null_mut(), |value| value.0.0),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut handle = std::ptr::null_mut();
    let mut io_status = NtIoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: all pointers reference stack/local buffers valid through the
    // call; NtCreateFile returns ownership of a new handle only on success.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &mut attributes,
            &mut io_status,
            std::ptr::null_mut(),
            FILE_ATTRIBUTE_NORMAL.0,
            share_access,
            disposition,
            create_options,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_COLLISION {
        return Err(WorkspaceError::AlreadyExists);
    }
    if matches!(status, STATUS_SHARING_VIOLATION | STATUS_FILE_LOCK_CONFLICT) {
        return Err(WorkspaceError::Busy);
    }
    if status < 0 || handle.is_null() {
        return Err(WorkspaceError::Native {
            operation: "NtCreateFile(relative-create-new)",
            detail: format!("ntstatus=0x{:08x}", status as u32),
        });
    }
    // SAFETY: NtCreateFile returned a uniquely owned kernel handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn clear_short_name(file: &File) -> Result<(), WorkspaceError> {
    let empty = [0_u16];
    unsafe { SetFileShortNameW(raw_handle(file), PCWSTR(empty.as_ptr())) }
        .map_err(|error| native("SetFileShortNameW(clear)", error))
}

fn verify_created_child(
    parent: &File,
    leaf: &str,
    file: &File,
    directory: bool,
) -> Result<(), WorkspaceError> {
    let attributes = basic_attributes(file)?;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || (directory && attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0)
        || (!directory && attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0)
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    if !same_exact_path(final_path(file)?, parent_final_path(parent)?.join(leaf)) {
        return Err(WorkspaceError::IdentityRejected);
    }
    if basic_link_count(file)? != 1 {
        return Err(WorkspaceError::IdentityRejected);
    }
    Ok(())
}

fn parent_final_path(parent: &File) -> Result<PathBuf, WorkspaceError> {
    final_path(parent)
}

fn basic_attributes(file: &File) -> Result<u32, WorkspaceError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns a valid handle and `info` is writable.
    unsafe { GetFileInformationByHandle(raw_handle(file), &mut info) }
        .map_err(|error| native("GetFileInformationByHandle(child)", error))?;
    Ok(info.dwFileAttributes)
}

fn basic_link_count(file: &File) -> Result<u32, WorkspaceError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns a valid handle and `info` is writable.
    unsafe { GetFileInformationByHandle(raw_handle(file), &mut info) }
        .map_err(|error| native("GetFileInformationByHandle(link-count)", error))?;
    Ok(info.nNumberOfLinks)
}

#[cfg(test)]
pub(crate) fn create_owner_system_directory(
    path: &Path,
    owner_sid: &str,
) -> Result<(), WorkspaceError> {
    let descriptor = SecurityDescriptor::owner_system_only(owner_sid, true)?;
    create_directory(path, &descriptor)
}

pub(crate) fn create_owner_system_file(
    path: &Path,
    owner_sid: &str,
) -> Result<File, WorkspaceError> {
    let descriptor = SecurityDescriptor::owner_system_only(owner_sid, false)?;
    let wide = wide_path(path)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: path and descriptor remain valid through this non-inheritable
    // CREATE_NEW call. A successful handle owns the newly created exact file.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_DATA.0
                | FILE_WRITE_DATA.0
                | FILE_READ_EA.0
                | FILE_WRITE_EA.0
                | FILE_READ_ATTRIBUTES.0
                | READ_CONTROL.0
                | DELETE.0
                | SYNCHRONIZE.0,
            FILE_SHARE_READ,
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            None,
        )
    };
    match handle {
        Ok(handle) => {
            // SAFETY: CreateFileW returned a uniquely owned kernel handle.
            Ok(unsafe { File::from_raw_handle(handle.0) })
        }
        Err(error) if matches!(error.code().0 as u32, 0x8007_00b7 | 0x8007_0050) => {
            Err(WorkspaceError::AlreadyExists)
        }
        Err(error) => Err(native("CreateFileW(owner-system-file)", error)),
    }
}

fn open_held_directory(path: &Path) -> Result<File, WorkspaceError> {
    // Workspace reopen and revalidation only observe this directory. Requesting
    // child-creation rights here conflicts with a held intake's read-only parent
    // lease, even though the observation itself needs no write authority.
    let file = OpenOptions::new()
        .access_mode(
            FILE_READ_ATTRIBUTES.0 | FILE_LIST_DIRECTORY.0 | READ_CONTROL.0 | SYNCHRONIZE.0,
        )
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .map_err(|error| WorkspaceError::Native {
            operation: "CreateFileW(directory)",
            detail: error.to_string(),
        })?;
    ensure_directory_handle(&file)?;
    Ok(file)
}

fn open_held_parent(path: &Path) -> Result<File, WorkspaceError> {
    let file = OpenOptions::new()
        .access_mode(
            FILE_READ_ATTRIBUTES.0
                | FILE_LIST_DIRECTORY.0
                | FILE_ADD_FILE.0
                | FILE_ADD_SUBDIRECTORY.0
                | READ_CONTROL.0
                | SYNCHRONIZE.0,
        )
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .map_err(|error| WorkspaceError::Native {
            operation: "CreateFileW(parent-directory)",
            detail: error.to_string(),
        })?;
    ensure_directory_handle(&file)?;
    Ok(file)
}

fn open_held_parent_readonly(path: &Path) -> Result<File, WorkspaceError> {
    let file = OpenOptions::new()
        .access_mode(
            FILE_READ_ATTRIBUTES.0 | FILE_LIST_DIRECTORY.0 | READ_CONTROL.0 | SYNCHRONIZE.0,
        )
        // Exclude existing and future write/delete authorities while the
        // persisted child binding is verified relative to this parent.
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .map_err(|error| WorkspaceError::Native {
            operation: "CreateFileW(readonly-parent-directory)",
            detail: error.to_string(),
        })?;
    ensure_directory_handle(&file)?;
    Ok(file)
}

fn ensure_directory_handle(file: &File) -> Result<(), WorkspaceError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns a valid directory handle and `info` is writable.
    unsafe { GetFileInformationByHandle(raw_handle(file), &mut info) }
        .map_err(|error| native("GetFileInformationByHandle", error))?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    Ok(())
}

pub(crate) fn verify_local_acl_volume(file: &File) -> Result<(), WorkspaceError> {
    let mut flags = 0_u32;
    // SAFETY: the held handle is valid and the requested flags output is writable.
    unsafe {
        GetVolumeInformationByHandleW(raw_handle(file), None, None, None, Some(&mut flags), None)
    }
    .map_err(|error| native("GetVolumeInformationByHandleW", error))?;
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(WorkspaceError::InvalidParent);
    }
    let mut remote = FILE_REMOTE_PROTOCOL_INFO::default();
    // A successful FileRemoteProtocolInfo query identifies a remote handle.
    // Local handles normally reject the information class.
    if unsafe {
        GetFileInformationByHandleEx(
            raw_handle(file),
            FileRemoteProtocolInfo,
            (&mut remote as *mut FILE_REMOTE_PROTOCOL_INFO).cast(),
            size_of::<FILE_REMOTE_PROTOCOL_INFO>() as u32,
        )
    }
    .is_ok()
    {
        return Err(WorkspaceError::InvalidParent);
    }
    Ok(())
}

fn directory_identity(file: &File) -> Result<WindowsFileIdentity, WorkspaceError> {
    let identity = file_identity(file)?;
    let attributes = basic_attributes(file)?;
    if attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0
        || attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return Err(WorkspaceError::IdentityRejected);
    }
    Ok(identity)
}

pub(crate) fn file_identity(file: &File) -> Result<WindowsFileIdentity, WorkspaceError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns a valid held handle and `info` is writable.
    unsafe { GetFileInformationByHandle(raw_handle(file), &mut info) }
        .map_err(|error| native("GetFileInformationByHandle", error))?;
    let mut file_id = FILE_ID_INFO::default();
    // SAFETY: the held handle is valid and `file_id` is a correctly sized,
    // writable FILE_ID_INFO buffer.
    unsafe {
        GetFileInformationByHandleEx(
            raw_handle(file),
            FileIdInfo,
            (&mut file_id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    }
    .map_err(|error| native("GetFileInformationByHandleEx(FileIdInfo)", error))?;
    Ok(WindowsFileIdentity {
        final_path: final_path(file)?.to_string_lossy().into_owned(),
        volume_serial_number: format!("{:016x}", file_id.VolumeSerialNumber),
        file_id: hex::encode(file_id.FileId.Identifier),
    })
}

pub(crate) fn verify_owner_system_directory(
    file: &File,
    expected_owner: &OwnedSid,
) -> Result<WindowsFileIdentity, WorkspaceError> {
    verify_owner_system_acl(file, expected_owner, true, true)?;
    directory_identity(file)
}

pub(crate) fn verify_owner_system_acl(
    file: &File,
    expected_owner: &OwnedSid,
    require_protected: bool,
    directory: bool,
) -> Result<(), WorkspaceError> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: output pointers are valid and GetSecurityInfo returns one
    // LocalAlloc-owned descriptor which backs `owner` and `dacl`.
    let result = unsafe {
        GetSecurityInfo(
            raw_handle(file),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut descriptor),
        )
    };
    if result.0 != 0 {
        return Err(WorkspaceError::Native {
            operation: "GetSecurityInfo",
            detail: format!("win32={}", result.0),
        });
    }
    let descriptor = SecurityDescriptor(descriptor);
    // SAFETY: descriptor was returned by GetSecurityInfo and remains owned.
    if !unsafe { IsValidSecurityDescriptor(descriptor.0) }.as_bool()
        || !unsafe { IsValidSid(owner) }.as_bool()
        || !unsafe { IsValidSid(expected_owner.0) }.as_bool()
    {
        return Err(WorkspaceError::AclRejectedDetail {
            detail: "security descriptor, owner SID, or expected owner SID is invalid".to_owned(),
        });
    }
    // SAFETY: both SIDs are valid for the lifetime of their owning buffers.
    if unsafe { EqualSid(owner, expected_owner.0) }.is_err() {
        return Err(WorkspaceError::AclRejectedDetail {
            detail: "object owner does not match the current user SID".to_owned(),
        });
    }
    verify_acl(
        descriptor.0,
        dacl,
        expected_owner,
        require_protected,
        directory,
    )
}

fn verify_acl(
    descriptor: PSECURITY_DESCRIPTOR,
    dacl: *mut ACL,
    expected_owner: &OwnedSid,
    require_protected: bool,
    directory: bool,
) -> Result<(), WorkspaceError> {
    if dacl.is_null() {
        return Err(WorkspaceError::AclRejectedDetail {
            detail: "DACL is absent".to_owned(),
        });
    }
    // SAFETY: dacl points into the still-owned security descriptor.
    if !unsafe { IsValidAcl(dacl) }.as_bool() {
        return Err(WorkspaceError::AclRejectedDetail {
            detail: "DACL is invalid".to_owned(),
        });
    }
    let mut control = 0_u16;
    let mut revision = 0_u32;
    // SAFETY: descriptor is valid and both outputs are writable.
    unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }
        .map_err(|error| native("GetSecurityDescriptorControl", error))?;
    if (require_protected != (control & SE_DACL_PROTECTED.0 != 0))
        || control & SE_DACL_PRESENT.0 == 0
        || control & SE_DACL_DEFAULTED.0 != 0
        || control & SE_OWNER_DEFAULTED.0 != 0
    {
        return Err(WorkspaceError::AclRejectedDetail {
            detail: format!("security descriptor control flags are 0x{control:04x}"),
        });
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl and output buffer are valid for the call.
    unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    }
    .map_err(|error| native("GetAclInformation", error))?;
    if info.AceCount != 2 {
        return Err(WorkspaceError::AclRejectedDetail {
            detail: format!("DACL contains {} ACEs instead of 2", info.AceCount),
        });
    }
    let system = OwnedSid::from_string(WINDOWS_SYSTEM_SID)?;
    let mut owner_seen = false;
    let mut system_seen = false;
    for index in 0..info.AceCount {
        let mut raw_ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: index is bounded by the queried AceCount and output is valid.
        unsafe { GetAce(dacl, index, &mut raw_ace) }.map_err(|error| native("GetAce", error))?;
        if raw_ace.is_null() {
            return Err(WorkspaceError::AclRejectedDetail {
                detail: format!("ACE {index} is null"),
            });
        }
        // SAFETY: IsValidAcl established that every ACE includes a valid common
        // header within the DACL allocation.
        let header = unsafe { &*raw_ace.cast::<ACE_HEADER>() };
        let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || usize::from(header.AceSize) < sid_offset + 8
        {
            return Err(WorkspaceError::AclRejectedDetail {
                detail: format!(
                    "ACE {index} has unsupported type {} or size {}",
                    header.AceType, header.AceSize
                ),
            });
        }
        // SAFETY: the type and IsValidAcl-backed size checks above establish
        // that the fixed ACCESS_ALLOWED_ACE fields are present.
        let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
        let flags = u32::from(ace.Header.AceFlags);
        let inheritance = if directory {
            (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE).0
        } else {
            0
        };
        let flags_valid = flags
            == if require_protected {
                inheritance
            } else {
                inheritance | INHERITED_ACE.0
            };
        if !flags_valid || ace.Mask != FILE_ALL_ACCESS.0 {
            return Err(WorkspaceError::AclRejectedDetail {
                detail: format!(
                    "ACE {index} has flags 0x{flags:02x} and mask 0x{:08x}",
                    ace.Mask
                ),
            });
        }
        let sid = PSID((&ace.SidStart as *const u32).cast_mut().cast());
        let sid_bytes = unsafe {
            std::slice::from_raw_parts(
                (&ace.SidStart as *const u32).cast::<u8>(),
                usize::from(header.AceSize) - sid_offset,
            )
        };
        let expected_sid_size = 8_usize + 4_usize * usize::from(sid_bytes[1]);
        // SAFETY: the SID pointer is within the IsValidAcl-validated ACE, and
        // the byte-derived length has been bounded by AceSize first.
        if expected_sid_size > sid_bytes.len()
            || !unsafe { IsValidSid(sid) }.as_bool()
            || unsafe { GetLengthSid(sid) } as usize != expected_sid_size
        {
            return Err(WorkspaceError::AclRejectedDetail {
                detail: format!("ACE {index} contains an invalid SID"),
            });
        }
        // SAFETY: the SID lies inside the ACE returned by GetAce.
        if unsafe { EqualSid(sid, expected_owner.0) }.is_ok() {
            owner_seen = true;
        } else if unsafe { EqualSid(sid, system.0) }.is_ok() {
            system_seen = true;
        } else {
            return Err(WorkspaceError::AclRejectedDetail {
                detail: format!("ACE {index} names neither the owner nor SYSTEM"),
            });
        }
    }
    if !owner_seen || !system_seen {
        return Err(WorkspaceError::AclRejectedDetail {
            detail: "DACL does not contain distinct owner and SYSTEM ACEs".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn is_fixed_volume(path: &Path) -> Result<bool, WorkspaceError> {
    let wide = wide_path(path)?;
    let mut volume = vec![0_u16; MAX_FINAL_PATH];
    // SAFETY: both strings are valid and the output slice is writable.
    unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut volume) }
        .map_err(|error| native("GetVolumePathNameW", error))?;
    let length = volume
        .iter()
        .position(|value| *value == 0)
        .ok_or(WorkspaceError::InvalidParent)?;
    volume.truncate(length + 1);
    // SAFETY: volume is a NUL-terminated root path returned by Windows.
    Ok(unsafe { GetDriveTypeW(PCWSTR(volume.as_ptr())) } == DRIVE_FIXED)
}

pub(crate) fn final_path(file: &File) -> Result<PathBuf, WorkspaceError> {
    let value = held_file_final_path(file)?
        .into_os_string()
        .into_string()
        .map_err(|_| WorkspaceError::IdentityRejected)?;
    Ok(PathBuf::from(
        value.strip_prefix("\\\\?\\").unwrap_or(&value),
    ))
}

/// Resolve the canonical path from an existing handle, preserving verbatim
/// Windows path syntax. Callers should retain the handle during its use.
pub fn held_file_final_path(file: &File) -> Result<PathBuf, WorkspaceError> {
    let mut buffer = vec![0_u16; MAX_FINAL_PATH];
    // SAFETY: the handle is valid and buffer is writable for its full length.
    let count =
        unsafe { GetFinalPathNameByHandleW(raw_handle(file), &mut buffer, FILE_NAME_NORMALIZED) };
    if count == 0 || count as usize >= buffer.len() {
        return Err(WorkspaceError::IdentityRejected);
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(
        &buffer[..count as usize],
    )))
}

pub(crate) fn same_path(left: impl AsRef<Path>, right: impl AsRef<Path>) -> bool {
    normalized_path(left.as_ref()).eq_ignore_ascii_case(&normalized_path(right.as_ref()))
}

fn same_exact_path(left: impl AsRef<Path>, right: impl AsRef<Path>) -> bool {
    normalized_path(left.as_ref()) == normalized_path(right.as_ref())
}

fn normalized_path(path: &Path) -> String {
    let value = path.to_string_lossy();
    value
        .strip_prefix("\\\\?\\")
        .unwrap_or(&value)
        .trim_end_matches(['\\', '/'])
        .to_owned()
}

fn wide_path(path: &Path) -> Result<Vec<u16>, WorkspaceError> {
    let mut value: Vec<u16> = path.as_os_str().encode_wide().collect();
    if value.is_empty() || value.contains(&0) || value.len() >= MAX_FINAL_PATH {
        return Err(WorkspaceError::IdentityRejected);
    }
    value.push(0);
    Ok(value)
}

fn wide_string(value: &str) -> Result<Vec<u16>, WorkspaceError> {
    if value.is_empty() || value.encode_utf16().any(|unit| unit == 0) {
        return Err(WorkspaceError::AclRejected);
    }
    Ok(value.encode_utf16().chain(std::iter::once(0)).collect())
}

pub(crate) fn raw_handle(file: &File) -> HANDLE {
    HANDLE(file.as_raw_handle())
}

fn native(operation: &'static str, error: windows::core::Error) -> WorkspaceError {
    WorkspaceError::Native {
        operation,
        detail: error.to_string(),
    }
}

fn rename_error(error: ExactDisposeError) -> WorkspaceError {
    WorkspaceError::Native {
        operation: "NtSetInformationFile(FileRenameInformation)",
        detail: error.to_string(),
    }
}

struct CurrentUser {
    _token: OwnedHandle,
    _buffer: Vec<usize>,
    sid: OwnedSid,
    sid_string: String,
}

impl CurrentUser {
    fn query() -> Result<Self, WorkspaceError> {
        let token = OwnedHandle::current_process_token()?;
        let mut required = 0_u32;
        // SAFETY: the first call intentionally supplies no buffer to obtain its size.
        let first = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut required) };
        if first.is_ok() || required < size_of::<TOKEN_USER>() as u32 {
            return Err(WorkspaceError::AclRejected);
        }
        let words = (required as usize).div_ceil(size_of::<usize>());
        let mut buffer = vec![0_usize; words];
        // SAFETY: the aligned buffer is at least `required` bytes and writable.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                required,
                &mut required,
            )
        }
        .map_err(|error| native("GetTokenInformation(TokenUser)", error))?;
        // SAFETY: GetTokenInformation initialized a TOKEN_USER at the aligned buffer start.
        let token_user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        let sid_string = sid_to_string(token_user.User.Sid)?;
        let sid = OwnedSid::from_string(&sid_string)?;
        Ok(Self {
            _token: token,
            _buffer: buffer,
            sid,
            sid_string,
        })
    }
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn current_process_token() -> Result<Self, WorkspaceError> {
        let mut handle = HANDLE::default();
        // SAFETY: output pointer is valid and GetCurrentProcess is always valid.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) }
            .map_err(|error| native("OpenProcessToken", error))?;
        Ok(Self(handle))
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this value exclusively owns the token handle.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

pub(crate) struct OwnedSid(PSID);

impl OwnedSid {
    pub(crate) fn from_string(value: &str) -> Result<Self, WorkspaceError> {
        let wide = wide_string(value)?;
        let mut sid = PSID::default();
        // SAFETY: input is NUL-terminated and output pointer is valid.
        unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut sid) }
            .map_err(|error| native("ConvertStringSidToSidW", error))?;
        Ok(Self(sid))
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSidToSidW allocated this SID with LocalAlloc.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0.cast()))) };
    }
}

fn sid_to_string(sid: PSID) -> Result<String, WorkspaceError> {
    let mut output = PWSTR::null();
    // SAFETY: sid comes from a validated TOKEN_USER and output pointer is valid.
    unsafe { ConvertSidToStringSidW(sid, &mut output) }
        .map_err(|error| native("ConvertSidToStringSidW", error))?;
    // SAFETY: successful conversion returns a NUL-terminated LocalAlloc string.
    let value = unsafe { output.to_string() }.map_err(|_| WorkspaceError::AclRejected)?;
    // SAFETY: output was allocated by ConvertSidToStringSidW.
    let _ = unsafe { LocalFree(Some(HLOCAL(output.0.cast()))) };
    Ok(value)
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn owner_system_only(owner_sid: &str, directory: bool) -> Result<Self, WorkspaceError> {
        let inheritance = if directory { "OICI" } else { "" };
        let sddl =
            format!("O:{owner_sid}D:P(A;{inheritance};FA;;;{owner_sid})(A;{inheritance};FA;;;SY)");
        Self::from_sddl(&sddl)
    }

    fn owner_only(owner_sid: &str) -> Result<Self, WorkspaceError> {
        Self::from_sddl(&format!("O:{owner_sid}"))
    }

    fn from_sddl(sddl: &str) -> Result<Self, WorkspaceError> {
        let wide = wide_string(sddl)?;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: input is NUL-terminated and output pointer is valid.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|error| {
            native(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                error,
            )
        })?;
        Ok(Self(descriptor))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: conversion allocated this descriptor with LocalAlloc.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0.cast()))) };
    }
}

#[cfg(test)]
pub(crate) mod owner_context_test {
    use super::*;
    use std::mem::size_of_val;
    use windows::Win32::Security::{TOKEN_ELEVATION, TokenElevation};

    fn read_owner(file: &File) -> String {
        let mut owner = PSID::default();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the handle is live and the two output buffers are writable.
        let result = unsafe {
            GetSecurityInfo(
                raw_handle(file),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                Some(&mut descriptor),
            )
        };
        assert_eq!(result.0, 0, "owner readback failed");
        let _descriptor = SecurityDescriptor(descriptor);
        // SAFETY: the descriptor owns this SID for the remainder of the readback.
        assert!(unsafe { IsValidSid(owner) }.as_bool());
        sid_to_string(owner).unwrap()
    }

    fn read_process_token() -> (String, bool) {
        let token = OwnedHandle::current_process_token().unwrap();
        // A Windows SID has at most 15 subauthorities. This aligned buffer
        // accommodates TOKEN_USER and the maximum SID independently of creation.
        let mut user = [0_usize; 16];
        let mut written = 0;
        // SAFETY: the token is queryable and both output buffers are writable.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(user.as_mut_ptr().cast()),
                size_of_val(&user) as u32,
                &mut written,
            )
        }
        .unwrap();
        // SAFETY: the successful query initialized TOKEN_USER in the aligned buffer.
        let token_user = unsafe { &*user.as_ptr().cast::<TOKEN_USER>() };
        let token_sid = sid_to_string(token_user.User.Sid).unwrap();
        let mut elevation = TOKEN_ELEVATION::default();
        // SAFETY: elevation is a correctly sized writable output buffer.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut written,
            )
        }
        .unwrap();
        (token_sid, elevation.TokenIsElevated != 0)
    }

    fn prove_owner(fixture: Option<&str>, role: &str, file: &File) {
        let (token_sid, elevated) = read_process_token();
        let owner_sid = read_owner(file);
        assert_eq!(owner_sid, token_sid, "{role}");
        if let Some(fixture) = fixture {
            println!(
                "aiw-owner-context {fixture}/{role} tokenUser={token_sid} objectOwner={owner_sid} elevated={elevated}"
            );
        }
    }

    // The caller has verified the import and dropped its leases. Preflight the
    // entire receipt roster, then dispose the opened objects child-first.
    pub(crate) fn prove_and_dispose_import<'a>(
        label: &str,
        root: &'a WindowsFileIdentity,
        payload: &'a WindowsFileIdentity,
        objects: impl IntoIterator<Item = &'a WindowsFileIdentity>,
    ) {
        dispose_verified_import(root, payload, objects, Some(label));
    }

    pub(crate) fn dispose_verified_import<'a>(
        root: &'a WindowsFileIdentity,
        payload: &'a WindowsFileIdentity,
        objects: impl IntoIterator<Item = &'a WindowsFileIdentity>,
        proof_label: Option<&str>,
    ) {
        let mut objects: Vec<_> = objects.into_iter().chain([root, payload]).collect();
        let root_path = Path::new(&root.final_path);
        objects.sort_by_key(|identity| {
            std::cmp::Reverse(Path::new(&identity.final_path).components().count())
        });
        let files: Vec<_> = objects
            .into_iter()
            .map(|expected| {
                let path = Path::new(&expected.final_path);
                assert!(path.starts_with(root_path));
                let file = OpenOptions::new()
                    .access_mode(
                        READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0 | FILE_READ_DATA.0 | DELETE.0,
                    )
                    .share_mode(FILE_SHARE_READ.0)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
                    .open(path)
                    .unwrap();
                let attributes = basic_attributes(&file).unwrap();
                assert_eq!(attributes & FILE_ATTRIBUTE_REPARSE_POINT.0, 0);
                assert_eq!(&file_identity(&file).unwrap(), expected);
                if expected == root {
                    prove_owner(proof_label, "intake", &file);
                }
                if expected == payload {
                    prove_owner(proof_label, "payload", &file);
                }
                (path, file, attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0)
            })
            .collect();
        for (path, file, directory) in &files {
            if *directory {
                let mut expected: Vec<_> = files
                    .iter()
                    .filter(|(child, _, _)| child.parent() == Some(*path))
                    .map(|(child, _, _)| child.file_name().unwrap().to_str().unwrap().to_owned())
                    .collect();
                let mut actual: Vec<_> = crate::exact_dispose::directory_entries(file)
                    .unwrap()
                    .into_iter()
                    .map(|entry| entry.name)
                    .collect();
                expected.sort();
                actual.sort();
                assert_eq!(actual, expected, "fixture roster changed at {path:?}");
            } else {
                assert_eq!(basic_link_count(file).unwrap(), 1, "{path:?}");
            }
        }
        for (_, file, _) in files {
            mark_delete(&file).unwrap();
        }
        assert!(!root_path.try_exists().unwrap());
    }

    pub(super) fn prove_administrators_mismatch(file: &File, workspace: &Path) {
        const ADMINISTRATORS: &str = "S-1-5-32-544";
        prove_owner(Some("workspace"), "inherited-file", file);
        let (token_sid, elevated) = read_process_token();
        assert_ne!(token_sid, ADMINISTRATORS);
        if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
            // The hosted runner can assign its Administrators group as owner.
            // This inert negative control uses the real TokenUser as the expected SID.
            assert!(
                elevated,
                "hosted owner-mismatch control requires an elevated token"
            );
            let path = workspace.join("wrong-owner-control");
            let control = create_owner_system_file(&path, ADMINISTRATORS).unwrap();
            let actual = read_owner(&control);
            assert_eq!(actual, ADMINISTRATORS);
            assert_owner_mismatch(&control, &token_sid, true);
            mark_delete(&control).unwrap();
            drop(control);
            assert!(!path.try_exists().unwrap());
            println!(
                "aiw-owner-context mismatch tokenUser={token_sid} objectOwner={actual} rejected=owner-mismatch"
            );
        } else {
            // A standard local user can exercise the same comparison without
            // requiring permission to assign a group as the actual owner.
            assert_owner_mismatch(file, ADMINISTRATORS, false);
        }
    }

    fn assert_owner_mismatch(file: &File, expected_owner: &str, protected: bool) {
        let expected_owner = OwnedSid::from_string(expected_owner).unwrap();
        let error = verify_owner_system_acl(file, &expected_owner, protected, false).unwrap_err();
        assert!(matches!(
            error,
            WorkspaceError::AclRejectedDetail { ref detail }
                if detail == "object owner does not match the current user SID"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn fixed_location_rejects_ambiguous_spelling_before_drive_probe() {
        for path in [
            r"\\server\share\file.msix",
            r"\\?\UNC\server\share\file.msix",
            r"\\.\C:\file.msix",
            r"\\?\C:\file.msix",
            r"C:relative.msix",
            r"C:\before\..\file.msix",
            r"C:\before\.\file.msix",
            r"C:\before\\file.msix",
            r"C:\before/after\file.msix",
            r"C:\before\file.msix:stream",
            r"C:\before\NUL.txt",
        ] {
            assert!(FixedLocalPath::parse(Path::new(path)).is_err(), "{path}");
        }
        let remote = FixedLocalPath::parse(Path::new(r"Z:\folder\file.msix")).unwrap();
        assert!(matches!(
            remote.require_fixed(|root| {
                assert_eq!(root, Path::new(r"Z:\"));
                4 // DRIVE_REMOTE; no SMB mapping or file probe.
            }),
            Err(WorkspaceError::InvalidParent)
        ));
    }

    #[test]
    fn fixed_source_location_parses_only_local_dos_before_probe() {
        for path in [
            r"\\server\share\source",
            r"\\?\UNC\server\share\source",
            r"\\.\C:\source",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\source",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\source",
            r"C:source",
            r"C:\before\..\source",
            r"C:\before\.\source",
            r"\\?\C:\before\..\source",
            r"\\?\C:\before\.\source",
            r"\\?\C:\before\.. \source",
            r"\\?\C:\before/after\source",
            r"C:\before\source:stream",
            r"\\?\C:\before\source:stream",
            r"C:\before\NUL",
        ] {
            assert!(
                FixedLocalPath::parse_source(Path::new(path)).is_err(),
                "{path}"
            );
        }
        for path in [r"C:\one\two\", "C:/one/two/", r"\\?\C:\one\two\"] {
            let parsed = FixedLocalPath::parse_source(Path::new(path)).unwrap();
            assert_eq!(parsed.root, Path::new(r"C:\"));
            assert_eq!(parsed.components, ["one", "two"]);
        }
        let parsed = FixedLocalPath::parse_source(Path::new(r"\\?\C:\one. \two")).unwrap();
        assert_eq!(parsed.components, ["one. ", "two"]);
        let remote = FixedLocalPath::parse_source(Path::new(r"\\?\Z:\folder\source")).unwrap();
        assert!(matches!(
            remote.require_fixed(|root| {
                assert_eq!(root, Path::new(r"Z:\"));
                4 // DRIVE_REMOTE: reject before any root/child open; no SMB mapping.
            }),
            Err(WorkspaceError::InvalidParent)
        ));
    }

    #[test]
    fn fixed_location_output_retains_ancestors_without_blocking_child_creation() {
        let owned = std::env::temp_dir().join(leaf("held-output-parent"));
        let dir = owned.join("child");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("candidate.msix");
        let held = hold_fixed_output_parent(&file).unwrap();
        assert!(same_path(held.parent(), &dir));
        assert!(same_path(held.output(), &file));
        assert!(std::fs::rename(&owned, owned.with_extension("moved")).is_err());
        assert!(std::fs::rename(&dir, owned.join("moved")).is_err());
        std::fs::create_dir(dir.join("scratch")).unwrap();
        std::fs::write(dir.join("scratch").join("data"), b"inert").unwrap();
        held.revalidate().unwrap();
        assert!(!file.exists());
        assert!(hold_fixed_output_parent(&dir.join("missing").join("file.msix")).is_err());
        drop(held);
        std::fs::remove_dir_all(owned).unwrap();
    }

    #[test]
    fn fixed_location_resolves_existing_short_directory_alias_when_available() {
        use windows::Win32::Storage::FileSystem::GetShortPathNameW;
        let folder = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap();
        let wide = wide_path(&folder).unwrap();
        let mut short = vec![0_u16; MAX_FINAL_PATH];
        // SAFETY: valid NUL-terminated input and writable output buffer; this
        // probes only the known local installed Program Files directory.
        let size = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut short)) };
        if size == 0 || size as usize >= short.len() {
            return;
        }
        let alias = PathBuf::from(std::ffi::OsString::from_wide(&short[..size as usize]));
        if same_path(&alias, &folder) {
            return; // The volume need not enable short names.
        }
        let held = hold_fixed_output_parent(&alias.join("aiw-inert-never-written.msix")).unwrap();
        assert!(same_path(held.parent(), &folder));
        assert!(same_path(
            held.output(),
            folder.join("aiw-inert-never-written.msix")
        ));
    }
    fn with_channel_fixture(test: impl FnOnce(&HeldRunWorkspace)) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let owned = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "{}-{}",
            leaf("closed-channel"),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&owned).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let workspace = HeldRunWorkspace::create(&owned, "worker").unwrap();
            test(&workspace);
        }));
        std::fs::remove_dir_all(owned).unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    fn publish_channel_fixture(
        workspace: &HeldRunWorkspace,
        kind: AssessmentChannelFile,
        bytes: &[u8],
    ) {
        // Explicit owner-bound creation is required on elevated CI as well as
        // ordinary desktops. Distinct short staging names avoid alias reuse.
        let staging = format!("s{}.tmp", kind as u8);
        let mut file = workspace
            .create_output_file_new(&staging)
            .unwrap()
            .into_file();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(!workspace.output_path().join(kind.leaf()).exists());
        std::fs::rename(
            workspace.output_path().join(staging),
            workspace.output_path().join(kind.leaf()),
        )
        .unwrap();
    }

    #[test]
    fn replay_receipt_blocks_staged_replacement_during_write_and_cleanup() {
        with_channel_fixture(|workspace| {
            let expected = &workspace.evidence().parent;
            let root = Path::new(&expected.final_path);
            let staged = root.join(REPLAY_RECEIPT_PENDING);
            let published = root.join(REPLAY_RECEIPT_LEAF);
            let replacement = root.join("replacement.txt");
            std::fs::write(&replacement, b"foreign").unwrap();

            let result = publish_replay_preparation_receipt_with(expected, |file| {
                file.write_all(b"partial")?;
                assert!(!published.exists());
                assert!(std::fs::rename(&staged, root.join("displaced.txt")).is_err());
                assert!(std::fs::remove_file(&staged).is_err());
                assert!(std::fs::rename(&replacement, &staged).is_err());
                Err(std::io::Error::other("injected write failure"))
            });
            assert!(result.is_err());
            assert!(!staged.exists());
            assert!(!published.exists());
            assert_eq!(std::fs::read(&replacement).unwrap(), b"foreign");

            publish_replay_preparation_receipt_with(expected, |file| {
                file.write_all(b"complete")?;
                assert!(!published.exists());
                assert!(std::fs::write(&staged, b"replacement").is_err());
                assert!(std::fs::rename(&replacement, &staged).is_err());
                Ok(())
            })
            .unwrap();
            assert!(!staged.exists());
            assert_eq!(std::fs::read(&published).unwrap(), b"complete");
            assert!(publish_replay_preparation_receipt(expected, b"collision").is_err());
            assert!(!staged.exists());
            assert_eq!(std::fs::read(&published).unwrap(), b"complete");
            assert_eq!(std::fs::read(replacement).unwrap(), b"foreign");
        });
    }

    #[test]
    fn replay_receipt_reader_requires_bounded_ordinary_single_link_file() {
        with_channel_fixture(|workspace| {
            let root = Path::new(&workspace.evidence().parent.final_path).join("receipt-evidence");
            std::fs::create_dir(&root).unwrap();
            let expected = directory_identity(&open_held_parent(&root).unwrap()).unwrap();
            let receipt = root.join(REPLAY_RECEIPT_LEAF);
            let alias = root.join("other-name");
            assert_eq!(read_replay_preparation_receipt(&expected).unwrap(), None);

            std::fs::create_dir(&receipt).unwrap();
            let rejects_identity = || {
                assert!(matches!(
                    read_replay_preparation_receipt(&expected),
                    Err(WorkspaceError::IdentityRejected)
                ));
            };
            rejects_identity();
            std::fs::remove_dir(&receipt).unwrap();

            std::fs::write(&receipt, vec![b'x'; REPLAY_RECEIPT_MAX_BYTES as usize + 1]).unwrap();
            rejects_identity();
            std::fs::remove_file(&receipt).unwrap();

            publish_replay_preparation_receipt(&expected, b"fixture").unwrap();
            std::fs::hard_link(&receipt, &alias).unwrap();
            rejects_identity();
            std::fs::remove_file(alias).unwrap();
            assert_eq!(
                read_replay_preparation_receipt(&expected)
                    .unwrap()
                    .as_deref(),
                Some(b"fixture".as_slice())
            );
        });
    }

    #[test]
    fn replay_receipt_refuses_replaced_parent_identity() {
        with_channel_fixture(|workspace| {
            let root = Path::new(&workspace.evidence().parent.final_path);
            let original = root.join("evidence");
            std::fs::create_dir(&original).unwrap();
            let expected = directory_identity(&open_held_parent(&original).unwrap()).unwrap();
            std::fs::rename(&original, root.join("moved")).unwrap();
            std::fs::create_dir(&original).unwrap();

            assert!(matches!(
                publish_replay_preparation_receipt(&expected, b"complete"),
                Err(WorkspaceError::IdentityRejected)
            ));
            assert!(matches!(
                read_replay_preparation_receipt(&expected),
                Err(WorkspaceError::IdentityRejected)
            ));
            assert_eq!(std::fs::read_dir(original).unwrap().count(), 0);
            assert_eq!(std::fs::read_dir(root.join("moved")).unwrap().count(), 0);
        });
    }

    #[test]
    fn closed_channel_holds_exact_roster_without_granting_generic_alias_authority() {
        with_channel_fixture(|workspace| {
            // Normal guest-style creation may acquire an OS-generated short name.
            // No alias, volume policy, security descriptor or privilege is changed.
            for kind in AssessmentChannelFile::ALL {
                publish_channel_fixture(workspace, kind, b"raw");
            }
            let held = HeldAssessmentChannelOutput::open_bound(workspace.evidence()).unwrap();
            for kind in AssessmentChannelFile::ALL {
                assert_eq!(held.read(kind).unwrap(), b"raw");
            }
            let single = workspace
                .open_assessment_channel_file(AssessmentChannelFile::Bootstrap)
                .unwrap();
            if let Some(alias) = single.observed_short_name() {
                eprintln!("actual transport short-name observation: {alias}");
                assert!(
                    workspace
                        .reopen_output_file_readonly(AssessmentChannelFile::Bootstrap.leaf())
                        .is_err()
                );
            } else {
                eprintln!(
                    "short-name positive branch unmeasured: host produced no alias; synthetic alias controls cover selection only"
                );
            }
            assert!(
                std::fs::write(
                    workspace
                        .output_path()
                        .join(AssessmentChannelFile::Result.leaf()),
                    b"change"
                )
                .is_err()
            );
            assert!(
                std::fs::remove_file(
                    workspace
                        .output_path()
                        .join(AssessmentChannelFile::Result.leaf())
                )
                .is_err()
            );
            std::fs::write(workspace.output_path().join("unknown.json"), b"unknown").unwrap();
            assert!(held.revalidate().is_err());
            assert!(HeldAssessmentChannelOutput::open_bound(workspace.evidence()).is_err());
            std::fs::remove_file(workspace.output_path().join("unknown.json")).unwrap();
            held.revalidate().unwrap();
            drop(single);
            drop(held);
            std::fs::remove_file(
                workspace
                    .output_path()
                    .join(AssessmentChannelFile::Terminal.leaf()),
            )
            .unwrap();
            assert!(HeldAssessmentChannelOutput::open_bound(workspace.evidence()).is_err());
        });
    }

    #[test]
    fn closed_channel_refuses_hardlinks_streams_oversize_and_directory_targets() {
        with_channel_fixture(|workspace| {
            let path = workspace
                .output_path()
                .join(AssessmentChannelFile::Bootstrap.leaf());
            publish_channel_fixture(workspace, AssessmentChannelFile::Bootstrap, b"raw");
            let link = workspace.root_path().join("extra-link");
            std::fs::hard_link(&path, &link).unwrap();
            assert!(
                workspace
                    .open_assessment_channel_file(AssessmentChannelFile::Bootstrap)
                    .is_err()
            );
            std::fs::remove_file(link).unwrap();
            let stream = format!("{}:unexpected", path.display());
            std::fs::write(&stream, b"stream").unwrap();
            assert!(
                workspace
                    .open_assessment_channel_file(AssessmentChannelFile::Bootstrap)
                    .is_err()
            );
            std::fs::remove_file(stream).unwrap();
            OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(16 * 1024 + 1)
                .unwrap();
            assert!(
                workspace
                    .open_assessment_channel_file(AssessmentChannelFile::Bootstrap)
                    .is_err()
            );
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            assert!(
                workspace
                    .open_assessment_channel_file(AssessmentChannelFile::Bootstrap)
                    .is_err()
            );
            std::fs::remove_dir(&path).unwrap();
            let target = workspace.root_path().join("inert-target");
            std::fs::write(&target, b"target").unwrap();
            match std::os::windows::fs::symlink_file(&target, &path) {
                Ok(()) => {
                    assert!(
                        workspace
                            .open_assessment_channel_file(AssessmentChannelFile::Bootstrap)
                            .is_err()
                    );
                    std::fs::remove_file(&path).unwrap();
                }
                Err(error) => {
                    eprintln!("native reparse branch unmeasured: fixture creation refused: {error}")
                }
            }
        });
    }

    #[test]
    fn closed_channel_snapshot_revalidation_binds_measured_id_and_bytes() {
        with_channel_fixture(|workspace| {
            publish_channel_fixture(workspace, AssessmentChannelFile::Bootstrap, b"raw");
            let mut hold = workspace
                .open_assessment_channel_file(AssessmentChannelFile::Bootstrap)
                .unwrap();
            let original = hold.identity.file_id.clone();
            hold.identity.file_id = "00".repeat(16);
            assert!(hold.read().is_err());
            hold.identity.file_id = original;
            hold.sha256[0] ^= 1;
            assert!(hold.revalidate().is_err());
        });
        let leaves: std::collections::BTreeSet<_> = AssessmentChannelFile::ALL
            .iter()
            .map(|k| k.leaf())
            .collect();
        assert_eq!(leaves.len(), 7);
        assert!(
            AssessmentChannelFile::ALL
                .iter()
                .all(|k| !k.leaf().contains(['/', '\\', ':'])
                    && k.maximum_bytes() <= 16 * 1024 * 1024)
        );
    }

    fn parent() -> PathBuf {
        std::env::temp_dir().canonicalize().unwrap()
    }

    fn leaf(suffix: &str) -> String {
        format!("aiw-workspace-test-{}-{suffix}", std::process::id())
    }

    fn remove_test_workspace(workspace: HeldRunWorkspace) {
        workspace.revalidate().unwrap();
        let path = workspace.root_path().to_owned();
        drop(workspace);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn channel_ack_publication_is_closed_create_only_and_preserves_failed_pending() {
        use aiw_provider_wsb::assessment_channel::CHANNEL_ACK_LEAF;
        let workspace = HeldRunWorkspace::create(&parent(), &leaf("channel-ack")).unwrap();
        workspace
            .publish_assessment_channel_ack(b"first public ACK")
            .unwrap();
        assert_eq!(
            std::fs::read(workspace.output_path().join(CHANNEL_ACK_LEAF)).unwrap(),
            b"first public ACK"
        );
        assert!(
            workspace
                .publish_assessment_channel_ack(b"replacement")
                .is_err()
        );
        assert_eq!(
            std::fs::read(workspace.output_path().join(CHANNEL_ACK_LEAF)).unwrap(),
            b"first public ACK"
        );
        assert_eq!(
            std::fs::read(
                workspace
                    .output_path()
                    .join("assessment-channel-ack.json.pending")
            )
            .unwrap(),
            b"replacement"
        );
        assert!(workspace.publish_assessment_channel_ack(b"retry").is_err());
        remove_test_workspace(workspace);
    }

    #[test]
    fn channel_prefix_reader_can_observe_append_without_weakening_closed_reader() {
        use aiw_provider_wsb::assessment_channel::CHANNEL_PROGRESS_LEAF;
        let workspace = HeldRunWorkspace::create(&parent(), &leaf("channel-prefix")).unwrap();
        drop(
            workspace
                .create_output_file_new(CHANNEL_PROGRESS_LEAF)
                .unwrap(),
        );
        // Match the guest's transport writer. A fresh protected staging handle
        // also owns DELETE, which is deliberately incompatible with this reader.
        let mut writer = OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(workspace.output_path().join(CHANNEL_PROGRESS_LEAF))
            .unwrap();
        writer.write_all(b"complete\npartial").unwrap();
        writer.sync_all().unwrap();
        assert_eq!(
            workspace.read_assessment_channel_progress_prefix().unwrap(),
            b"complete\npartial"
        );
        assert!(
            workspace
                .reopen_output_file_readonly(CHANNEL_PROGRESS_LEAF)
                .is_err()
        );
        writer.write_all(b"-end\n").unwrap();
        writer.sync_all().unwrap();
        assert_eq!(
            workspace.read_assessment_channel_progress_prefix().unwrap(),
            b"complete\npartial-end\n"
        );
        drop(writer);
        let closed = workspace
            .reopen_output_file_readonly(CHANNEL_PROGRESS_LEAF)
            .unwrap();
        closed.revalidate().unwrap();
        drop(closed);
        remove_test_workspace(workspace);
    }

    #[test]
    fn channel_prefix_reader_refuses_hardlinked_transport() {
        use aiw_provider_wsb::assessment_channel::CHANNEL_PROGRESS_LEAF;
        let workspace = HeldRunWorkspace::create(&parent(), &leaf("channel-prefix-link")).unwrap();
        let mut writer = workspace
            .create_output_file_new(CHANNEL_PROGRESS_LEAF)
            .unwrap()
            .into_file();
        writer.write_all(b"untrusted transport\n").unwrap();
        drop(writer);
        std::fs::hard_link(
            workspace.output_path().join(CHANNEL_PROGRESS_LEAF),
            workspace.output_path().join("alias.jsonl"),
        )
        .unwrap();
        assert!(workspace.read_assessment_channel_progress_prefix().is_err());
        remove_test_workspace(workspace);
    }

    fn exercise_workspace_with_readonly_intake(suffix: &str, reopen_persisted: bool) {
        use crate::portable_import::{
            import_portable_directory, open_verified_portable_directory_import,
        };
        use crate::source_inspection::HeldPortableDirectory;

        let source_path = parent().join(leaf(&format!("{suffix}-source")));
        std::fs::create_dir(&source_path).unwrap();
        std::fs::write(
            source_path.join("app.exe"),
            b"first-party inert intake bytes",
        )
        .unwrap();
        let source = HeldPortableDirectory::open(&source_path).unwrap();
        let workspace = HeldRunWorkspace::create(&parent(), &leaf(suffix)).unwrap();
        let receipt = import_portable_directory(workspace.root_path(), "intake", &source).unwrap();
        let intake = open_verified_portable_directory_import(&receipt).unwrap();
        intake.revalidate().unwrap();

        // This remains a real write-denying lease. The compatibility fix must
        // not weaken it to let fresh write-authority opens coexist.
        assert!(
            OpenOptions::new()
                .access_mode(FILE_ADD_FILE.0 | FILE_ADD_SUBDIRECTORY.0)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                .open(workspace.root_path())
                .is_err()
        );
        let app = intake.payload_path().join("app.exe");
        assert!(OpenOptions::new().write(true).open(&app).is_err());
        assert!(std::fs::rename(&app, intake.payload_path().join("other.exe")).is_err());

        let workspace = if reopen_persisted {
            let reopened = HeldRunWorkspace::reopen_bound(workspace.evidence()).unwrap();
            drop(workspace);
            reopened
        } else {
            workspace
        };
        workspace.revalidate().unwrap();
        let fixtures = workspace.create_root_directory_new("fixtures").unwrap();
        let mut fixture = fixtures.create_file_new("input.txt").unwrap();
        fixture.as_file_mut().write_all(b"inert fixture").unwrap();
        fixture.as_file().sync_all().unwrap();
        drop(fixture);
        drop(fixtures);
        let mut tool = workspace.create_tools_file_new("bound.json").unwrap();
        tool.as_file_mut().write_all(b"{}").unwrap();
        tool.as_file().sync_all().unwrap();
        drop(tool);
        workspace.revalidate().unwrap();
        intake.revalidate().unwrap();
        assert!(OpenOptions::new().write(true).open(&app).is_err());
        assert!(std::fs::rename(&app, intake.payload_path().join("other.exe")).is_err());
        drop(intake);
        drop(source);
        remove_test_workspace(workspace);
        std::fs::remove_dir_all(source_path).unwrap();
    }

    #[test]
    fn readonly_intake_custody_allows_workspace_revalidation_and_staging() {
        exercise_workspace_with_readonly_intake("intake-revalidate", false);
    }

    #[test]
    fn readonly_intake_custody_allows_persisted_workspace_reopen_and_staging() {
        exercise_workspace_with_readonly_intake("intake-reopen", true);
    }

    #[test]
    fn creates_revalidates_and_removes_owner_bound_workspace() {
        let name = leaf("create");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();
        assert_eq!(
            workspace.evidence().schema_version,
            WINDOWS_WORKSPACE_SCHEMA_VERSION
        );
        assert_eq!(
            workspace.evidence().policy,
            WINDOWS_WORKSPACE_SECURITY_POLICY
        );
        workspace.evidence().validate().unwrap();
        assert_eq!(workspace.evidence().security_policy_sha256.len(), 64);
        assert!(workspace.evidence().dacl_protected);
        assert_eq!(workspace.evidence().allowed_sids.len(), 2);
        for identity in [
            &workspace.evidence().parent,
            &workspace.evidence().root,
            &workspace.evidence().tools,
            &workspace.evidence().output,
        ] {
            assert_eq!(identity.volume_serial_number.len(), 16);
            assert_eq!(identity.file_id.len(), 32);
        }
        let mut tampered = serde_json::to_value(workspace.evidence()).unwrap();
        tampered
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_owned(), serde_json::json!(true));
        assert!(serde_json::from_value::<WorkspaceBindingEvidence>(tampered).is_err());
        assert!(workspace.tools_path().is_dir());
        assert!(workspace.output_path().is_dir());
        workspace.revalidate().unwrap();
        remove_test_workspace(workspace);
        assert!(!path.exists());
    }

    #[test]
    fn reopens_only_the_exact_persisted_workspace_binding() {
        let name = leaf("reopen");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();
        let evidence = workspace.evidence().clone();
        drop(workspace);

        let reopened = HeldRunWorkspace::reopen_bound(&evidence).unwrap();
        assert_eq!(reopened.evidence(), &evidence);
        reopened.revalidate().unwrap();
        remove_test_workspace(reopened);
    }

    #[test]
    fn recovery_rejects_persisted_identity_or_owner_drift() {
        let name = leaf("binding-drift");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();
        let evidence = workspace.evidence().clone();
        drop(workspace);

        let mut identity_drift = evidence.clone();
        identity_drift.root.file_id = "0".repeat(32);
        assert!(matches!(
            HeldRunWorkspace::reopen_bound(&identity_drift),
            Err(WorkspaceError::IdentityRejected)
        ));

        let mut owner_drift = evidence.clone();
        owner_drift.owner_sid = "S-1-5-19".to_owned();
        owner_drift.allowed_sids = vec![WINDOWS_SYSTEM_SID.to_owned(), "S-1-5-19".to_owned()];
        owner_drift.security_policy_sha256 = workspace_policy_hash("S-1-5-19");
        assert!(matches!(
            HeldRunWorkspace::reopen_bound(&owner_drift),
            Err(WorkspaceError::AclRejected)
        ));

        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn recovery_rejects_acl_drift_without_repairing_it() {
        let name = leaf("acl-drift");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();
        let evidence = workspace.evidence().clone();
        drop(workspace);

        let handle = OpenOptions::new()
            .access_mode(READ_CONTROL.0 | windows::Win32::Storage::FileSystem::WRITE_DAC.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&path)
            .unwrap();
        let result = unsafe {
            windows::Win32::Security::Authorization::SetSecurityInfo(
                raw_handle(&handle),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION
                    | windows::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(std::ptr::null()),
                None,
            )
        };
        assert_eq!(result.0, 0);
        drop(handle);

        assert!(matches!(
            HeldRunWorkspace::reopen_bound(&evidence),
            Err(WorkspaceError::AclRejected | WorkspaceError::AclRejectedDetail { .. })
        ));
        // Recovery is deliberately non-repairing; the drift remains observable.
        let reopened = open_held_directory(&path).unwrap();
        assert!(matches!(
            verify_owner_system_directory(&reopened, &CurrentUser::query().unwrap().sid),
            Err(WorkspaceError::AclRejected | WorkspaceError::AclRejectedDetail { .. })
        ));
        drop(reopened);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn recovery_rejects_path_replacement() {
        let name = leaf("replacement");
        let path = parent().join(&name);
        let moved = parent().join(format!("{name}-original"));
        let _ = std::fs::remove_dir_all(&path);
        let _ = std::fs::remove_dir_all(&moved);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();
        let evidence = workspace.evidence().clone();
        drop(workspace);

        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(HeldRunWorkspace::reopen_bound(&evidence).is_err());

        std::fs::remove_dir(&path).unwrap();
        std::fs::remove_dir_all(&moved).unwrap();
    }

    #[test]
    fn refuses_to_adopt_or_repair_an_existing_leaf() {
        let name = leaf("existing");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        let error = HeldRunWorkspace::create(&parent(), &name).unwrap_err();
        assert!(matches!(error, WorkspaceError::AlreadyExists), "{error:?}");
        assert!(path.is_dir());
        std::fs::remove_dir(&path).unwrap();
    }

    #[test]
    fn deletion_or_replacement_is_blocked_or_detected_before_reuse() {
        let name = leaf("held");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();
        let moved = parent().join(format!("{name}-moved"));
        let _ = std::fs::remove_dir_all(&moved);
        assert!(std::fs::rename(&path, &moved).is_err());
        if std::fs::remove_dir_all(&path).is_ok() {
            assert!(workspace.revalidate().is_err());
            drop(workspace);
        } else {
            remove_test_workspace(workspace);
        }
    }

    #[test]
    fn missing_parent_is_refused_without_partial_creation() {
        let missing = parent().join(leaf("missing-parent"));
        let child = missing.join("child");
        let _ = std::fs::remove_dir_all(&missing);
        assert!(matches!(
            HeldRunWorkspace::create(&missing, "child"),
            Err(WorkspaceError::InvalidParent)
        ));
        assert!(!child.exists());
    }

    #[test]
    fn rejects_ambiguous_leaf_names() {
        for leaf in [
            "", ".", "..", "a/b", "a\\b", "a:b", " name", "name.", "CON", "nul", "COM1", "lpt9",
        ] {
            assert!(matches!(
                HeldRunWorkspace::create(&parent(), leaf),
                Err(WorkspaceError::InvalidLeaf)
            ));
        }
    }

    #[test]
    fn native_file_creation_returns_exact_handle_and_rejects_reuse() {
        let name = leaf("file-handle");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();

        let nested = workspace.create_root_directory_new("nested").unwrap();
        assert!(same_path(nested.final_path(), path.join("nested")));
        assert_eq!(
            nested.identity(),
            &directory_identity(nested.as_file()).unwrap()
        );
        let nested_file = nested.create_file_new("nested.txt").unwrap();
        assert!(same_path(
            nested_file.final_path(),
            path.join("nested").join("nested.txt")
        ));
        drop(nested_file);

        let destination = workspace.create_root_directory_new("destination").unwrap();
        drop(destination);
        let destination_bound = workspace
            .reopen_root_directory("destination", WorkspaceAclPolicy::Protected)
            .unwrap();
        let published = nested
            .publish_into_bound(&destination_bound, "published")
            .unwrap();
        assert!(same_path(
            published.final_path(),
            path.join("destination").join("published")
        ));
        assert_eq!(
            published.identity().file_id,
            directory_identity(published.as_file()).unwrap().file_id
        );
        let occupied = destination_bound.create_directory_new("occupied").unwrap();
        let source = workspace.create_root_directory_new("source").unwrap();
        assert!(
            source
                .publish_into_bound(&destination_bound, "occupied")
                .is_err()
        );
        assert!(path.join("source").is_dir());
        let mut published_file = workspace.create_tools_file_new("published.txt").unwrap();
        published_file
            .as_file_mut()
            .write_all(b"published-file")
            .unwrap();
        published_file.as_file_mut().sync_all().unwrap();
        let published_file = published_file
            .publish_into_bound(&destination_bound, "published.txt")
            .unwrap();
        assert!(same_path(
            published_file.final_path(),
            path.join("destination").join("published.txt")
        ));
        drop(published_file);
        drop(occupied);
        drop(published);
        drop(destination_bound);

        let mut created = workspace.create_tools_file_new("created.txt").unwrap();
        assert!(same_path(
            created.final_path(),
            path.join("tools").join("created.txt")
        ));
        assert_eq!(
            created.identity(),
            &file_identity(created.as_file()).unwrap()
        );
        created.as_file_mut().write_all(b"native-created").unwrap();
        created.as_file_mut().sync_all().unwrap();
        created.as_file_mut().seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = Vec::new();
        created.as_file_mut().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"native-created");

        assert!(matches!(
            workspace.create_tools_file_new("created.txt"),
            Err(WorkspaceError::AlreadyExists)
        ));
        assert!(matches!(
            workspace.create_tools_file_new("created.txt:ads"),
            Err(WorkspaceError::InvalidLeaf)
        ));
        drop(created);
        remove_test_workspace(workspace);
        assert!(!path.exists());
    }

    #[test]
    fn inherited_creation_descriptor_sets_user_owner_without_a_dacl() {
        use windows::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};
        let user = CurrentUser::query().unwrap();
        let descriptor = SecurityDescriptor::owner_only(&user.sid_string).unwrap();
        let mut owner = PSID::default();
        let mut defaulted = Default::default();
        // SAFETY: descriptor is live and both output pointers are writable.
        unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) }.unwrap();
        assert!(!defaulted.as_bool());
        assert!(unsafe { EqualSid(owner, user.sid.0) }.is_ok());
        let mut present = Default::default();
        let mut dacl = std::ptr::null_mut();
        unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) }
            .unwrap();
        // No supplied DACL (not an explicitly supplied NULL DACL): children
        // receive the held parent's two inherited owner/SYSTEM ACEs.
        assert!(!present.as_bool());
    }

    #[test]
    fn bound_directory_reopens_strictly_and_creates_inherited_children() {
        let name = leaf("bound-directory");
        let path = parent().join(&name);
        let _ = std::fs::remove_dir_all(&path);
        let workspace = HeldRunWorkspace::create(&parent(), &name).unwrap();

        let runs = workspace
            .create_root_directory_new_with_policy("runs", WorkspaceAclPolicy::Inherited)
            .unwrap();
        let runs_identity = runs.identity().clone();
        drop(runs);
        let bound = workspace
            .reopen_root_directory("runs", WorkspaceAclPolicy::Inherited)
            .unwrap();
        assert_eq!(bound.identity(), &runs_identity);
        bound.revalidate().unwrap();

        let run = bound
            .create_directory_new_with_policy("run-one", WorkspaceAclPolicy::Inherited)
            .unwrap();
        let run_identity = run.identity().clone();
        drop(run);
        let reopened_run = bound
            .reopen_directory("run-one", WorkspaceAclPolicy::Inherited)
            .unwrap();
        assert_eq!(reopened_run.identity(), &run_identity);
        let mut events = reopened_run.create_file_new("events.json").unwrap();
        let user = CurrentUser::query().unwrap();
        verify_owner_system_acl(events.as_file(), &user.sid, false, false).unwrap();
        owner_context_test::prove_administrators_mismatch(events.as_file(), workspace.root_path());
        events.as_file_mut().write_all(b"bound-child").unwrap();
        events.as_file_mut().sync_all().unwrap();
        drop(events);

        let movable = bound
            .create_directory_new_with_policy("movable", WorkspaceAclPolicy::Inherited)
            .unwrap();
        drop(movable);
        let movable = bound
            .reopen_directory("movable", WorkspaceAclPolicy::Inherited)
            .unwrap();
        let published = movable
            .publish_into_bound(&bound, "movable-published")
            .unwrap();
        assert!(same_path(
            published.final_path(),
            path.join("runs").join("movable-published")
        ));
        published.revalidate().unwrap();
        assert!(!path.join("runs").join("movable").is_dir());

        drop(reopened_run);
        drop(published);
        drop(bound);
        remove_test_workspace(workspace);
    }
}
