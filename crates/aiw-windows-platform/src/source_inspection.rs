//! Read-only, held-handle identity for untrusted application source files.
//!
//! This primitive does not execute, copy, trust, or authorize the source. It
//! holds the exact ordinary local file without write/delete sharing while its
//! identity, stream policy, size, and content hash are observed.

use std::ffi::{OsStr, c_void};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use aiw_probe::{
    ApplicationDownloadMetadataEntry, PORTABLE_DIRECTORY_AUTHORITY_SCHEMA,
    PORTABLE_MANIFEST_SCHEMA, PortableContentEntry, PortableContentEntryKind,
    PortableContentManifest, PortableDirectoryAuthority, PortableEntryAuthority, ReadinessState,
    WindowsFileIdentity,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use windows::Win32::Foundation::{HANDLE, HWND, TRUST_E_NOSIGNATURE};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTD_UICONTEXT_EXECUTE,
    WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA, FILE_SHARE_READ, FILE_TRAVERSE,
    READ_CONTROL, SYNCHRONIZE,
};
use windows::core::PCWSTR;

use crate::exact_dispose::{
    DirectoryEntry, ExactDisposeError, StableFileId, basic_info, enumerate_file_streams, file_size,
    filesystem_capture_directory_entries, hash_file, portable_input_directory_entries,
    reject_case_sensitive_directory, source_directory_entries, stable_id, standard_info,
    verify_stream_policy,
};
use crate::workspace::{
    HeldFixedSourceDirectory, WorkspaceError, final_path, is_fixed_volume, same_path,
    verify_local_acl_volume,
};

const MAX_SOURCE_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_DOWNLOAD_METADATA_STREAM_BYTES: u64 = 64 * 1024;
const ZONE_IDENTIFIER_STREAM: &str = "Zone.Identifier";
const SMARTSCREEN_STREAM: &str = "SmartScreen";
const MAX_PORTABLE_ENTRIES: usize = 10_000;
const MAX_PORTABLE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_PORTABLE_DEPTH: usize = 64;
// Custody roster for the current flat AIW-only desktop distribution. The
// existing embedded verifier remains authoritative for its receipt contract.
const DESKTOP_DISTRIBUTION_FILES: [&str; 9] = [
    "LICENSE",
    "README.txt",
    "THIRD-PARTY-NOTICES.txt",
    "aiw-desktop.exe",
    "aiw-guest-agent.exe",
    "aiw-msix-worker.exe",
    "aiw.exe",
    "receipt.json",
    "verify-desktop-package.ps1",
];
const MAX_DESKTOP_DISTRIBUTION_BYTES: u64 = 256 * 1024 * 1024;
const MAX_RELATIVE_PATH_BYTES: usize = 1024;
const FORBIDDEN_SOURCE_ATTRIBUTES: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_DIRECTORY.0
    | FILE_ATTRIBUTE_DEVICE.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0;
const FORBIDDEN_PORTABLE_ATTRIBUTES: u32 =
    FORBIDDEN_SOURCE_ATTRIBUTES & !FILE_ATTRIBUTE_DIRECTORY.0;
const FILE_OPEN_DISPOSITION: u32 = 0x0000_0001;
const FILE_DIRECTORY_CREATE_OPTION: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_CREATE_OPTION: u32 = 0x0000_0040;
const FILE_SYNCHRONOUS_IO_NONALERT_OPTION: u32 = 0x0000_0020;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043_u32 as i32;
const STATUS_FILE_LOCK_CONFLICT: i32 = 0xC000_0054_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFileObservation {
    pub canonical_path: String,
    pub identity: WindowsFileIdentity,
    pub attributes: u32,
    pub size_bytes: u64,
    pub sha256: String,
    pub link_count: u32,
    pub only_unnamed_data_stream: bool,
    pub download_metadata: Vec<ApplicationDownloadMetadataEntry>,
}

#[derive(Debug)]
pub struct HeldApplicationFile {
    file: File,
    source_path: PathBuf,
    observation: SourceFileObservation,
    download_metadata: Vec<HeldDownloadMetadata>,
}

#[derive(Debug)]
struct HeldDownloadMetadata {
    entry: ApplicationDownloadMetadataEntry,
    file: File,
}

#[derive(Debug)]
pub struct HeldPortableDirectory {
    location: HeldFixedSourceDirectory,
    root_path: PathBuf,
    root_id: StableFileId,
    objects: Vec<HeldPortableObject>,
    manifest: PortableContentManifest,
    authority: PortableDirectoryAuthority,
    policy: DirectoryInspectionPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectoryInspectionPolicy {
    PortableInput,
    InstalledPayload,
    ReplayPackage,
    DesktopDistribution,
    Evidence,
}

/// Read-only capture of completed guest output, never application intake or
/// disposal authority. Only long names are traversed; legacy aliases are ignored.
#[derive(Debug)]
pub struct HeldEvidenceDirectory(HeldPortableDirectory);

impl HeldEvidenceDirectory {
    pub fn open(path: &Path) -> Result<Self, SourceInspectionError> {
        HeldPortableDirectory::open_for_policy(path, DirectoryInspectionPolicy::Evidence).map(Self)
    }

    pub(crate) fn copy_plan(&self) -> impl ExactSizeIterator<Item = HeldPortableCopyObject<'_>> {
        self.0.copy_plan()
    }

    pub fn revalidate(&self) -> Result<(), SourceInspectionError> {
        self.0.revalidate()
    }

    /// Read the bounded long-name inventory from the retained handles. This
    /// exposes bytes only, never portable import or exact-disposal authority.
    pub fn read_files(
        &self,
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>, SourceInspectionError> {
        self.revalidate()?;
        let mut files = std::collections::BTreeMap::new();
        for object in &self.0.objects[1..] {
            if object.kind == PortableContentEntryKind::Directory {
                continue;
            }
            let size = usize::try_from(object.observation.size_bytes).map_err(native)?;
            let mut bytes = vec![0u8; size];
            let mut offset = 0;
            while offset < size {
                let count = object
                    .file
                    .seek_read(&mut bytes[offset..], offset as u64)
                    .map_err(native)?;
                if count == 0 {
                    return Err(SourceInspectionError::Drift);
                }
                offset += count;
            }
            if Some(Sha256::digest(&bytes).into()) != object.observation.sha256 {
                return Err(SourceInspectionError::Drift);
            }
            files.insert(object.relative_path.clone(), bytes);
        }
        self.revalidate()?;
        Ok(files)
    }
}

#[derive(Debug)]
struct HeldPortableObject {
    relative_path: String,
    kind: PortableContentEntryKind,
    file: File,
    observation: PortableObjectObservation,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct HeldPortableCopyObject<'a> {
    object: &'a HeldPortableObject,
}

impl HeldPortableCopyObject<'_> {
    #[must_use]
    pub(crate) fn relative_path(&self) -> &str {
        &self.object.relative_path
    }

    #[must_use]
    pub(crate) fn kind(&self) -> PortableContentEntryKind {
        self.object.kind
    }

    #[must_use]
    pub(crate) fn size_bytes(&self) -> u64 {
        self.object.observation.size_bytes
    }

    /// Header inspection from the existing held file, never a child path
    /// reopen. Caller revalidates the containing protected roster.
    pub(crate) fn read_execution_header(&self) -> Result<Vec<u8>, SourceInspectionError> {
        if self.object.kind != PortableContentEntryKind::File {
            return Err(SourceInspectionError::InvalidShape);
        }
        read_held_execution_header(&self.object.file, self.object.observation.size_bytes)
    }

    /// Stream one already held ordinary file into a caller-owned bounded archive.
    pub(crate) fn copy_file_to_writer(
        &self,
        destination: &mut impl Write,
    ) -> Result<(), SourceInspectionError> {
        if self.object.kind != PortableContentEntryKind::File {
            return Err(SourceInspectionError::InvalidShape);
        }
        stream_held_file(
            &self.object.file,
            self.object.observation.size_bytes,
            destination,
        )
    }
    pub(crate) fn copy_file_to(&self, destination: &mut File) -> Result<(), SourceInspectionError> {
        if self.object.kind != PortableContentEntryKind::File
            || destination.metadata().map_err(native)?.len() != 0
        {
            return Err(SourceInspectionError::InvalidShape);
        }
        copy_held_file(
            &self.object.file,
            self.object.observation.size_bytes,
            destination,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortableObjectObservation {
    id: StableFileId,
    legacy_file_id: u64,
    attributes: u32,
    link_count: u32,
    size_bytes: u64,
    sha256: Option<[u8; 32]>,
    children: Vec<DirectoryEntry>,
}

impl PortableObjectObservation {
    fn matches_entry(&self, entry: &DirectoryEntry) -> bool {
        self.id.file_id == entry.file_id
            && entry
                .portable_alias
                .as_ref()
                .is_none_or(|alias| alias.file_id == self.legacy_file_id)
    }
}

#[derive(Debug, Error)]
pub enum SourceInspectionError {
    #[error("application source path is invalid: {0}")]
    InvalidPath(String),
    #[error("application source is not an ordinary single-link file")]
    InvalidShape,
    #[error("application source does not satisfy the fixed inspection policy: {0}")]
    PolicyRejected(String),
    #[error("application source stream policy could not be verified: {0}")]
    StreamPolicy(String),
    #[error("application source exceeds the fixed size bound")]
    BoundsExceeded,
    #[error("application source identity or content changed during observation")]
    Drift,
    #[error("application source is currently open for modification")]
    Busy,
    #[error("native application source observation failed: {0}")]
    Native(String),
}

fn msi_candidate_pe_signature(
    extent: u64,
    mut read_exact: impl FnMut(u64, &mut [u8]) -> bool,
) -> bool {
    let mut dos = [0; 64];
    if extent < dos.len() as u64 || !read_exact(0, &mut dos) || dos[..2] != *b"MZ" {
        return false;
    }
    let offset = u64::from(u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]));
    let mut signature = [0; 4];
    (64..=1024 * 1024).contains(&offset)
        && offset + signature.len() as u64 <= extent
        && read_exact(offset, &mut signature)
        && signature == *b"PE\0\0"
}

#[cfg(test)]
#[test]
fn msi_candidate_pe_signature_only_reads_complete_bounded_headers() {
    fn inspect(extent: u64, offset: u32, allow_pe_read: bool) -> (bool, Vec<u64>) {
        let mut reads = Vec::new();
        let found = msi_candidate_pe_signature(extent, |at, bytes| {
            reads.push(at);
            if at == 0 {
                bytes[..2].copy_from_slice(b"MZ");
                bytes[60..64].copy_from_slice(&offset.to_le_bytes());
                true
            } else {
                bytes.copy_from_slice(b"PE\0\0");
                allow_pe_read
            }
        });
        (found, reads)
    }

    assert_eq!(inspect(63, 64, true), (false, vec![]));
    assert_eq!(inspect(67, 64, true), (false, vec![0]));
    assert_eq!(inspect(68, 63, true), (false, vec![0]));
    assert_eq!(inspect(68, 64, false), (false, vec![0, 64]));
    assert_eq!(inspect(68, 64, true), (true, vec![0, 64]));
    assert_eq!(
        inspect(2 * 1024 * 1024, 1024 * 1024 + 1, true),
        (false, vec![0])
    );
}

impl HeldApplicationFile {
    pub fn open(path: &Path) -> Result<Self, SourceInspectionError> {
        Self::open_inner(path, false, None)
    }

    /// Rejects an oversized held source before hashing or inspecting its data.
    pub fn open_bounded(path: &Path, maximum_bytes: u64) -> Result<Self, SourceInspectionError> {
        Self::open_inner(path, false, Some(maximum_bytes))
    }

    /// Opens one downloaded EXE or MSI while retaining only the bounded,
    /// reviewed download-metadata streams. The default `open` policy remains
    /// unnamed-data-only.
    pub fn open_with_download_metadata(path: &Path) -> Result<Self, SourceInspectionError> {
        Self::open_inner(path, true, None)
    }

    /// Apply the source-size limit before reading a downloaded installer.
    pub fn open_bounded_with_download_metadata(
        path: &Path,
        maximum_bytes: u64,
    ) -> Result<Self, SourceInspectionError> {
        Self::open_inner(path, true, Some(maximum_bytes))
    }

    fn open_inner(
        path: &Path,
        allow_download_metadata: bool,
        maximum_bytes: Option<u64>,
    ) -> Result<Self, SourceInspectionError> {
        if !path.is_absolute() || path.as_os_str().is_empty() {
            return Err(SourceInspectionError::InvalidPath(
                "path must be absolute and nonempty".to_owned(),
            ));
        }
        let file = OpenOptions::new()
            .access_mode(
                FILE_READ_DATA.0
                    | FILE_READ_ATTRIBUTES.0
                    | FILE_READ_EA.0
                    | READ_CONTROL.0
                    | SYNCHRONIZE.0,
            )
            // New write/delete opens are incompatible while this evidence
            // handle is retained. Existing incompatible handles block entry.
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
            .map_err(open_error)?;
        if maximum_bytes
            .is_some_and(|limit| file.metadata().map_or(true, |value| value.len() > limit))
        {
            return Err(SourceInspectionError::BoundsExceeded);
        }
        verify_local_acl_volume(&file).map_err(native)?;
        let held_path = final_path(&file).map_err(native)?;
        if !is_fixed_volume(&held_path).map_err(native)? {
            return Err(SourceInspectionError::InvalidPath(
                "opened source is not on a fixed volume".to_owned(),
            ));
        }
        let base = observe_base(&file, &held_path)?;
        let download_metadata = if allow_download_metadata {
            hold_download_metadata(&file, &held_path, &base)?
        } else {
            Vec::new()
        };
        let metadata_entries = download_metadata
            .iter()
            .map(|metadata| metadata.entry.clone())
            .collect::<Vec<_>>();
        if allow_download_metadata {
            verify_download_metadata_streams(&file, base.size_bytes, &metadata_entries)?;
        } else {
            verify_stream_policy(&file, false, base.size_bytes)
                .map_err(|error| SourceInspectionError::StreamPolicy(error.to_string()))?;
        }
        let observation = observation_with_metadata(base, metadata_entries);
        Ok(Self {
            file,
            source_path: held_path,
            observation,
            download_metadata,
        })
    }

    #[must_use]
    pub fn observation(&self) -> &SourceFileObservation {
        &self.observation
    }

    /// Inspect the MSI inventory's PE signature from the same held object that
    /// supplied the path, byte count and digest. Only these 68 bytes are read;
    /// this is a discovery hint, not authorization to execute the image.
    pub(crate) fn has_msi_candidate_pe_signature(&self) -> bool {
        msi_candidate_pe_signature(self.observation.size_bytes, |offset, bytes| {
            let mut read = 0;
            while read < bytes.len() {
                match self
                    .file
                    .seek_read(&mut bytes[read..], offset + read as u64)
                {
                    Ok(0) | Err(_) => return false,
                    Ok(count) => read += count,
                }
            }
            true
        })
    }

    /// Native execution-header inspection only. Reads a bounded prefix from
    /// the SAME retained image handle, with full custody revalidation around
    /// the read. This is not an alternate intake or execution authority.
    pub(crate) fn read_execution_header(&self) -> Result<Vec<u8>, SourceInspectionError> {
        self.revalidate()?;
        let bytes = read_held_execution_header(&self.file, self.observation.size_bytes)?;
        self.revalidate()?;
        Ok(bytes)
    }

    /// Classify the exact measured held image without granting execution.
    pub fn execution_architecture(&self) -> Result<aiw_schema::ApplicationArchitecture, String> {
        let header = self
            .read_execution_header()
            .map_err(|error| error.to_string())?;
        crate::guest_assessment::execution_architecture(&header, self.observation.size_bytes)
    }
    pub fn revalidate(&self) -> Result<(), SourceInspectionError> {
        let current_path = final_path(&self.file).map_err(native)?;
        if !same_path(&current_path, &self.source_path) {
            return Err(SourceInspectionError::Drift);
        }
        let current = observe(
            &self.file,
            &current_path,
            &self.observation.download_metadata,
        )?;
        if current != self.observation {
            return Err(SourceInspectionError::Drift);
        }
        let default_id = stable_id(&self.file).map_err(native)?;
        for metadata in &self.download_metadata {
            if stable_id(&metadata.file).map_err(native)? != default_id
                || file_size(&metadata.file).map_err(native)? != metadata.entry.size_bytes
                || hex::encode(
                    hash_file(&metadata.file, metadata.entry.size_bytes).map_err(native)?,
                ) != metadata.entry.sha256
            {
                return Err(SourceInspectionError::Drift);
            }
        }
        Ok(())
    }

    /// Verify an embedded Authenticode signature against the exact held file.
    /// Revocation retrieval is cache-only, so this observation never causes
    /// network access. `Unknown` is fail-closed for every invalid, untrusted,
    /// or otherwise unverified signature result.
    pub fn embedded_signature_status(&self) -> Result<ReadinessState, SourceInspectionError> {
        self.revalidate()?;
        let status = verify_embedded_signature(&self.file, &self.source_path)?;
        self.revalidate()?;
        Ok(status)
    }

    /// Duplicate the existing read-only authority for a bounded streaming
    /// reader. The original remains held; neither pathname reopening nor
    /// write/delete authority is introduced. Revalidate before and after use.
    pub fn duplicate_readonly_handle(&self) -> Result<File, SourceInspectionError> {
        use std::io::{Seek, SeekFrom};
        self.revalidate()?;
        let mut reader = self.file.try_clone().map_err(native)?;
        // DuplicateHandle shares the file cursor. Position it explicitly for
        // the caller; neither handle should be read concurrently.
        reader.seek(SeekFrom::Start(0)).map_err(native)?;
        Ok(reader)
    }
    pub fn copy_to(&self, destination: &mut File) -> Result<(), SourceInspectionError> {
        if destination.metadata().map_err(native)?.len() != 0 {
            return Err(SourceInspectionError::InvalidShape);
        }
        let mut offset = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        while offset < self.observation.size_bytes {
            let remaining = self.observation.size_bytes - offset;
            let request = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| SourceInspectionError::BoundsExceeded)?;
            let count = self
                .file
                .seek_read(&mut buffer[..request], offset)
                .map_err(native)?;
            if count == 0 {
                return Err(SourceInspectionError::Drift);
            }
            destination.write_all(&buffer[..count]).map_err(native)?;
            offset = offset
                .checked_add(count as u64)
                .ok_or(SourceInspectionError::BoundsExceeded)?;
        }
        destination.flush().map_err(native)?;
        destination.sync_all().map_err(native)?;
        self.revalidate()
    }

    /// Reads a retained ordinary source through its held handle and verifies
    /// that the bounded bytes remain stable. Callers choose the smaller
    /// profile-specific limit; this never follows a path after opening.
    pub fn read_bounded(&self, maximum_bytes: u64) -> Result<Vec<u8>, SourceInspectionError> {
        if self.observation.size_bytes > maximum_bytes {
            return Err(SourceInspectionError::BoundsExceeded);
        }
        self.revalidate()?;
        let mut bytes = Vec::with_capacity(
            usize::try_from(self.observation.size_bytes)
                .map_err(|_| SourceInspectionError::BoundsExceeded)?,
        );
        let mut offset = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        while offset < self.observation.size_bytes {
            let remaining = self.observation.size_bytes - offset;
            let request = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| SourceInspectionError::BoundsExceeded)?;
            let count = self
                .file
                .seek_read(&mut buffer[..request], offset)
                .map_err(native)?;
            if count == 0 {
                return Err(SourceInspectionError::Drift);
            }
            bytes.extend_from_slice(&buffer[..count]);
            offset = offset
                .checked_add(count as u64)
                .ok_or(SourceInspectionError::BoundsExceeded)?;
        }
        self.revalidate()?;
        if bytes.len() as u64 != self.observation.size_bytes {
            return Err(SourceInspectionError::Drift);
        }
        Ok(bytes)
    }

    /// Copies one retained download-metadata stream into a newly-created
    /// ordinary sidecar. This never writes a stream back onto a payload.
    pub(crate) fn copy_download_metadata_to(
        &self,
        name: &str,
        destination: &mut File,
    ) -> Result<(), SourceInspectionError> {
        if destination.metadata().map_err(native)?.len() != 0 {
            return Err(SourceInspectionError::InvalidShape);
        }
        self.revalidate()?;
        let metadata = self
            .download_metadata
            .iter()
            .find(|metadata| metadata.entry.name == name)
            .ok_or_else(|| {
                SourceInspectionError::PolicyRejected("metadata stream is absent".to_owned())
            })?;
        copy_held_file(&metadata.file, metadata.entry.size_bytes, destination)?;
        if file_size(destination).map_err(native)? != metadata.entry.size_bytes {
            return Err(SourceInspectionError::Drift);
        }
        self.revalidate()
    }
}

/// Shared held-file classifier for protected imported payloads. The bound
/// authority revalidates its receipt and custody before and after calling.
pub(crate) fn execution_architecture_for_file(
    file: &File,
    size: u64,
) -> Result<aiw_schema::ApplicationArchitecture, String> {
    let header = read_held_execution_header(file, size).map_err(|error| error.to_string())?;
    crate::guest_assessment::execution_architecture(&header, size)
}
fn read_held_execution_header(file: &File, size: u64) -> Result<Vec<u8>, SourceInspectionError> {
    let length = size.min(128 * 1024) as usize;
    let mut bytes = vec![0; length];
    let mut offset = 0;
    while offset < length {
        let count = file
            .seek_read(&mut bytes[offset..], offset as u64)
            .map_err(native)?;
        if count == 0 {
            return Err(SourceInspectionError::Drift);
        }
        offset += count;
    }
    Ok(bytes)
}

fn verify_embedded_signature(
    file: &File,
    path: &Path,
) -> Result<ReadinessState, SourceInspectionError> {
    let mut path_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if path_wide.is_empty() || path_wide.contains(&0) {
        return Err(SourceInspectionError::InvalidPath(
            "held path is empty or contains a NUL".to_owned(),
        ));
    }
    path_wide.push(0);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_wide.as_ptr()),
        hFile: HANDLE(file.as_raw_handle()),
        ..Default::default()
    };
    let mut trust_data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(
            WTD_CACHE_ONLY_URL_RETRIEVAL.0 | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT.0,
        ),
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the trust structures and held file handle remain valid through
    // both calls, and UI plus network retrieval are explicitly disabled.
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: this closes only the provider state opened by the call above.
    let _ = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };
    Ok(if status == 0 {
        ReadinessState::Available
    } else if status == TRUST_E_NOSIGNATURE.0 {
        ReadinessState::Missing
    } else {
        ReadinessState::Unknown
    })
}

impl HeldPortableDirectory {
    pub fn open(path: &Path) -> Result<Self, SourceInspectionError> {
        Self::open_for_policy(path, DirectoryInspectionPolicy::PortableInput)
    }

    /// Capture one already reviewed guest-local installed subtree using the
    /// same held portable-source inventory, with the transport's smaller bounds.
    pub(crate) fn open_installed_payload(path: &Path) -> Result<Self, SourceInspectionError> {
        Self::open_for_policy(path, DirectoryInspectionPolicy::InstalledPayload)
    }
    /// Hold a closed replay package tree for its inventory verifier. The payload
    /// wrapper adds one level to the portable-source depth budget.
    pub fn open_replay_package(path: &Path) -> Result<Self, SourceInspectionError> {
        Self::open_for_policy(path, DirectoryInspectionPolicy::ReplayPackage)
    }

    /// Hold the exact current flat AIW-only distribution, rejecting a loose
    /// build or unexpected tree before opening any child or hashing its bytes.
    pub(crate) fn open_desktop_distribution(path: &Path) -> Result<Self, SourceInspectionError> {
        Self::open_for_policy(path, DirectoryInspectionPolicy::DesktopDistribution)
    }

    fn open_for_policy(
        path: &Path,
        policy: DirectoryInspectionPolicy,
    ) -> Result<Self, SourceInspectionError> {
        // Local drive and each ordinary ancestor are checked and retained
        // before touching the source itself. Keep the root's original exact
        // read-only inventory lease and duplicate that same handle once.
        let location = HeldFixedSourceDirectory::open(path).map_err(|error| match error {
            WorkspaceError::Busy => SourceInspectionError::Busy,
            WorkspaceError::InvalidParent | WorkspaceError::InvalidLeaf => {
                SourceInspectionError::InvalidPath(error.to_string())
            }
            WorkspaceError::IdentityRejected => {
                SourceInspectionError::PolicyRejected(error.to_string())
            }
            _ => native(error),
        })?;
        let root = location.duplicate_root().map_err(native)?;
        let root_path = location.path().to_owned();
        let root_observation = observe_portable_object(&root, true, policy)?;
        if policy == DirectoryInspectionPolicy::DesktopDistribution
            && (root_observation.children.len() != DESKTOP_DISTRIBUTION_FILES.len()
                || root_observation.children.iter().any(|entry| {
                    !DESKTOP_DISTRIBUTION_FILES.contains(&entry.name.as_str())
                        || entry.attributes
                            & (FILE_ATTRIBUTE_DIRECTORY.0 | FORBIDDEN_PORTABLE_ATTRIBUTES)
                            != 0
                }))
        {
            return Err(SourceInspectionError::PolicyRejected(
                "Expected the exact nine ordinary files of the current AIW desktop distribution."
                    .into(),
            ));
        }
        let root_id = root_observation.id.clone();
        let mut objects = vec![HeldPortableObject {
            relative_path: String::new(),
            kind: PortableContentEntryKind::Directory,
            file: root,
            observation: root_observation,
        }];
        let mut pending = vec![(0_usize, 0_usize)];
        let mut total_size_bytes = 0_u64;

        while let Some((parent_index, depth)) = pending.pop() {
            let maximum_depth = match policy {
                DirectoryInspectionPolicy::Evidence => 16,
                DirectoryInspectionPolicy::PortableInput
                | DirectoryInspectionPolicy::InstalledPayload => MAX_PORTABLE_DEPTH,
                DirectoryInspectionPolicy::ReplayPackage => MAX_PORTABLE_DEPTH + 1,
                DirectoryInspectionPolicy::DesktopDistribution => 1,
            };
            let maximum_entries = match policy {
                DirectoryInspectionPolicy::Evidence => 512,
                DirectoryInspectionPolicy::DesktopDistribution => DESKTOP_DISTRIBUTION_FILES.len(),
                DirectoryInspectionPolicy::InstalledPayload => {
                    aiw_provider_wsb::MAX_MSI_CAPTURE_ENTRIES
                }
                _ => MAX_PORTABLE_ENTRIES,
            };
            let maximum_bytes = match policy {
                DirectoryInspectionPolicy::Evidence => 16 * 1024 * 1024,
                DirectoryInspectionPolicy::DesktopDistribution => MAX_DESKTOP_DISTRIBUTION_BYTES,
                DirectoryInspectionPolicy::InstalledPayload => {
                    aiw_provider_wsb::MAX_MSI_CAPTURE_BYTES
                }
                _ => MAX_PORTABLE_BYTES,
            };
            if depth >= maximum_depth && !objects[parent_index].observation.children.is_empty() {
                return Err(SourceInspectionError::BoundsExceeded);
            }
            let children = objects[parent_index].observation.children.clone();
            let parent_relative = objects[parent_index].relative_path.clone();
            let mut opened = Vec::with_capacity(children.len());
            for child in children {
                if objects.len() + opened.len() > maximum_entries {
                    return Err(SourceInspectionError::BoundsExceeded);
                }
                let relative_path = portable_relative_path(&parent_relative, &child.name)?;
                let directory = child.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
                if child.attributes & FORBIDDEN_PORTABLE_ATTRIBUTES != 0 {
                    return Err(SourceInspectionError::PolicyRejected(format!(
                        "{} has forbidden attributes {:#x}",
                        relative_path, child.attributes
                    )));
                }
                let file = open_relative(&objects[parent_index].file, &child.name, directory)?;
                let expected_path = final_path(&objects[parent_index].file)
                    .map_err(native)?
                    .join(&child.name);
                let opened_path = final_path(&file).map_err(native)?;
                if !same_path(&opened_path, &expected_path)
                    || (matches!(
                        policy,
                        DirectoryInspectionPolicy::PortableInput
                            | DirectoryInspectionPolicy::InstalledPayload
                            | DirectoryInspectionPolicy::DesktopDistribution
                    ) && opened_path.file_name() != Some(OsStr::new(&child.name)))
                {
                    return Err(SourceInspectionError::Drift);
                }
                if policy == DirectoryInspectionPolicy::DesktopDistribution {
                    let size = file_size(&file).map_err(exact)?;
                    if size > MAX_DESKTOP_DISTRIBUTION_BYTES.saturating_sub(total_size_bytes)
                        || (relative_path == "receipt.json" && size > 1024 * 1024)
                    {
                        return Err(SourceInspectionError::BoundsExceeded);
                    }
                }
                let observation = observe_portable_object(&file, directory, policy)?;
                if observation.id.volume_serial_number != root_id.volume_serial_number
                    || !observation.matches_entry(&child)
                {
                    return Err(SourceInspectionError::Drift);
                }
                let kind = if directory {
                    PortableContentEntryKind::Directory
                } else {
                    total_size_bytes = total_size_bytes
                        .checked_add(observation.size_bytes)
                        .filter(|size| *size <= maximum_bytes)
                        .ok_or(SourceInspectionError::BoundsExceeded)?;
                    PortableContentEntryKind::File
                };
                opened.push(HeldPortableObject {
                    relative_path,
                    kind,
                    file,
                    observation,
                });
            }
            for object in opened {
                let index = objects.len();
                if object.kind == PortableContentEntryKind::Directory {
                    pending.push((index, depth + 1));
                }
                objects.push(object);
            }
        }

        let (manifest, authority) = portable_evidence(&root_path, &root_id, &objects)?;
        let held = Self {
            location,
            root_path,
            root_id,
            objects,
            manifest,
            authority,
            policy,
        };
        held.revalidate()?;
        Ok(held)
    }

    #[must_use]
    pub fn manifest(&self) -> &PortableContentManifest {
        &self.manifest
    }

    #[must_use]
    pub fn authority(&self) -> &PortableDirectoryAuthority {
        &self.authority
    }

    /// Architectures of exact held executable children, not guessed from
    /// their suffix. Unknown/malformed PE formats are omitted, native read
    /// and complete inventory custody failures remain errors.
    pub fn execution_architectures(
        &self,
    ) -> Result<std::collections::BTreeMap<String, aiw_schema::ApplicationArchitecture>, String>
    {
        self.revalidate().map_err(|error| error.to_string())?;
        let mut architectures = std::collections::BTreeMap::new();
        for object in self.copy_plan() {
            if object.kind() != PortableContentEntryKind::File
                || !object
                    .relative_path()
                    .to_ascii_lowercase()
                    .ends_with(".exe")
            {
                continue;
            }
            let header = object
                .read_execution_header()
                .map_err(|error| error.to_string())?;
            if let Ok(architecture) =
                crate::guest_assessment::execution_architecture(&header, object.size_bytes())
            {
                architectures.insert(object.relative_path().to_owned(), architecture);
            }
        }
        self.revalidate().map_err(|error| error.to_string())?;
        Ok(architectures)
    }

    /// Recheck only the selected directory member's exact held PE bytes with
    /// full inventory custody. No pathname reopen or scanner-path authority.
    pub fn execution_architecture(
        &self,
        relative_path: &str,
    ) -> Result<aiw_schema::ApplicationArchitecture, String> {
        self.revalidate().map_err(|error| error.to_string())?;
        let object = self
            .copy_plan()
            .find(|object| {
                object.relative_path() == relative_path
                    && object.kind() == PortableContentEntryKind::File
            })
            .ok_or("selected executable absent from held source inventory")?;
        let header = object
            .read_execution_header()
            .map_err(|error| error.to_string())?;
        let architecture =
            crate::guest_assessment::execution_architecture(&header, object.size_bytes());
        self.revalidate().map_err(|error| error.to_string())?;
        architecture
    }
    pub fn revalidate(&self) -> Result<(), SourceInspectionError> {
        self.location.revalidate().map_err(|error| match error {
            WorkspaceError::IdentityRejected => SourceInspectionError::Drift,
            _ => native(error),
        })?;
        if !same_path(
            &final_path(&self.objects[0].file).map_err(native)?,
            &self.root_path,
        ) || stable_id(&self.objects[0].file).map_err(exact)? != self.root_id
        {
            return Err(SourceInspectionError::Drift);
        }
        for object in &self.objects {
            let current = observe_portable_object(
                &object.file,
                object.kind == PortableContentEntryKind::Directory,
                self.policy,
            )?;
            if current != object.observation {
                return Err(SourceInspectionError::Drift);
            }
        }
        Ok(())
    }

    pub(crate) fn copy_plan(&self) -> impl ExactSizeIterator<Item = HeldPortableCopyObject<'_>> {
        self.objects[1..]
            .iter()
            .map(|object| HeldPortableCopyObject { object })
    }
}

fn copy_held_file(
    source: &File,
    size_bytes: u64,
    destination: &mut File,
) -> Result<(), SourceInspectionError> {
    stream_held_file(source, size_bytes, destination)?;
    destination.flush().map_err(native)?;
    destination.sync_all().map_err(native)?;
    Ok(())
}

fn stream_held_file(
    source: &File,
    size_bytes: u64,
    destination: &mut impl Write,
) -> Result<(), SourceInspectionError> {
    let mut offset = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    while offset < size_bytes {
        let remaining = size_bytes - offset;
        let request = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| SourceInspectionError::BoundsExceeded)?;
        let count = source
            .seek_read(&mut buffer[..request], offset)
            .map_err(native)?;
        if count == 0 {
            return Err(SourceInspectionError::Drift);
        }
        destination.write_all(&buffer[..count]).map_err(native)?;
        offset = offset
            .checked_add(count as u64)
            .ok_or(SourceInspectionError::BoundsExceeded)?;
    }
    Ok(())
}
fn observe_portable_object(
    file: &File,
    directory: bool,
    policy: DirectoryInspectionPolicy,
) -> Result<PortableObjectObservation, SourceInspectionError> {
    let before = basic_info(file).map_err(exact)?;
    let legacy_file_id = (u64::from(before.nFileIndexHigh) << 32) | u64::from(before.nFileIndexLow);
    let standard = standard_info(file).map_err(exact)?;
    if before.dwFileAttributes & FORBIDDEN_PORTABLE_ATTRIBUTES != 0 {
        return Err(SourceInspectionError::PolicyRejected(format!(
            "held object has forbidden attributes {:#x}",
            before.dwFileAttributes
        )));
    }
    if directory != (before.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0)
        || (!directory && standard.NumberOfLinks != 1)
    {
        return Err(SourceInspectionError::InvalidShape);
    }
    if directory {
        reject_case_sensitive_directory(file).map_err(exact)?;
        verify_stream_policy(file, true, 0).map_err(exact)?;
        let mut children = match policy {
            DirectoryInspectionPolicy::PortableInput
            | DirectoryInspectionPolicy::InstalledPayload
            // A distribution extracted on an ordinary NTFS volume can have
            // 8.3 aliases. Use the paired identity inventory and open only
            // the fixed long names, never an alias.
            | DirectoryInspectionPolicy::DesktopDistribution => {
                portable_input_directory_entries(file).map_err(exact)?
            }
            DirectoryInspectionPolicy::ReplayPackage => {
                source_directory_entries(file).map_err(exact)?
            }
            DirectoryInspectionPolicy::Evidence => {
                let entries = filesystem_capture_directory_entries(file).map_err(exact)?;
                if entries.len() > 512 {
                    return Err(SourceInspectionError::BoundsExceeded);
                }
                let mut names = std::collections::BTreeSet::new();
                for entry in &entries {
                    portable_relative_path("", &entry.name)?;
                    if !names.insert(entry.name.to_ascii_lowercase()) {
                        return Err(SourceInspectionError::PolicyRejected(
                            "Evidence long-name case collision".into(),
                        ));
                    }
                }
                entries
            }
        };
        // The held child handles independently bind identity, shape, content,
        // and stream policy. Do not retain the directory entry's EA byte count:
        // Windows may attach allowed kernel SmartLocker metadata after opening
        // even though user-mode write/EA handles remain excluded.
        for child in &mut children {
            child.ea_size = 0;
        }
        children.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(PortableObjectObservation {
            id: stable_id(file).map_err(exact)?,
            legacy_file_id,
            attributes: before.dwFileAttributes,
            link_count: standard.NumberOfLinks,
            size_bytes: 0,
            sha256: None,
            children,
        })
    } else {
        let size_bytes = file_size(file).map_err(exact)?;
        let maximum_file_bytes = match policy {
            DirectoryInspectionPolicy::Evidence => 4 * 1024 * 1024,
            DirectoryInspectionPolicy::DesktopDistribution => MAX_DESKTOP_DISTRIBUTION_BYTES,
            DirectoryInspectionPolicy::InstalledPayload => aiw_provider_wsb::MAX_MSI_CAPTURE_BYTES,
            _ => MAX_PORTABLE_BYTES,
        };
        if size_bytes > maximum_file_bytes {
            return Err(SourceInspectionError::BoundsExceeded);
        }
        verify_stream_policy(file, false, size_bytes).map_err(exact)?;
        let sha256 = hash_file(file, size_bytes).map_err(exact)?;
        let after = basic_info(file).map_err(exact)?;
        let after_standard = standard_info(file).map_err(exact)?;
        if before.dwFileAttributes != after.dwFileAttributes
            || standard.EndOfFile != after_standard.EndOfFile
            || standard.NumberOfLinks != after_standard.NumberOfLinks
        {
            return Err(SourceInspectionError::Drift);
        }
        Ok(PortableObjectObservation {
            id: stable_id(file).map_err(exact)?,
            legacy_file_id,
            attributes: before.dwFileAttributes,
            link_count: standard.NumberOfLinks,
            size_bytes,
            sha256: Some(sha256),
            children: Vec::new(),
        })
    }
}

fn observe(
    file: &File,
    path: &Path,
    download_metadata: &[ApplicationDownloadMetadataEntry],
) -> Result<SourceFileObservation, SourceInspectionError> {
    let base = observe_base(file, path)?;
    verify_download_metadata_streams(file, base.size_bytes, download_metadata)?;
    Ok(observation_with_metadata(base, download_metadata.to_vec()))
}

/// Observe an already-held ordinary native file without reopening its path.
/// The caller's handle can be mutable while a fixed worker fills it; the
/// caller must independently bind exact bytes/identity and settle cleanup.
pub(crate) fn observe_bounded_ordinary_handle(
    file: &File,
    maximum_bytes: u64,
) -> Result<SourceFileObservation, SourceInspectionError> {
    if file.metadata().map_err(native)?.len() > maximum_bytes {
        return Err(SourceInspectionError::BoundsExceeded);
    }
    verify_local_acl_volume(file).map_err(native)?;
    let path = final_path(file).map_err(native)?;
    if !is_fixed_volume(&path).map_err(native)? {
        return Err(SourceInspectionError::InvalidPath(
            "opened source is not on a fixed volume".into(),
        ));
    }
    let base = observe_base_with_limit(file, &path, maximum_bytes)?;
    if base.size_bytes > maximum_bytes {
        return Err(SourceInspectionError::BoundsExceeded);
    }
    verify_stream_policy(file, false, base.size_bytes)
        .map_err(|error| SourceInspectionError::StreamPolicy(error.to_string()))?;
    Ok(base)
}

fn observe_base(file: &File, path: &Path) -> Result<SourceFileObservation, SourceInspectionError> {
    observe_base_with_limit(file, path, MAX_SOURCE_FILE_BYTES)
}

fn observe_base_with_limit(
    file: &File,
    path: &Path,
    maximum_bytes: u64,
) -> Result<SourceFileObservation, SourceInspectionError> {
    let before = basic_info(file).map_err(native)?;
    let standard = standard_info(file).map_err(native)?;
    if before.dwFileAttributes & FORBIDDEN_SOURCE_ATTRIBUTES != 0 || standard.NumberOfLinks != 1 {
        return Err(SourceInspectionError::InvalidShape);
    }
    let size_bytes = file_size(file).map_err(native)?;
    if size_bytes > maximum_bytes.min(MAX_SOURCE_FILE_BYTES) {
        return Err(SourceInspectionError::BoundsExceeded);
    }
    let id = stable_id(file).map_err(native)?;
    let sha256 = hex::encode(hash_file(file, size_bytes).map_err(native)?);
    let after = basic_info(file).map_err(native)?;
    let after_standard = standard_info(file).map_err(native)?;
    if before.dwFileAttributes != after.dwFileAttributes
        || standard.EndOfFile != after_standard.EndOfFile
        || standard.NumberOfLinks != after_standard.NumberOfLinks
    {
        return Err(SourceInspectionError::Drift);
    }
    let canonical_path = path
        .to_str()
        .ok_or_else(|| SourceInspectionError::InvalidPath("final path is not Unicode".to_owned()))?
        .to_owned();
    Ok(SourceFileObservation {
        canonical_path: canonical_path.clone(),
        identity: WindowsFileIdentity {
            final_path: canonical_path,
            volume_serial_number: format!("{:016x}", id.volume_serial_number),
            file_id: hex::encode(id.file_id),
        },
        attributes: before.dwFileAttributes,
        size_bytes,
        sha256,
        link_count: standard.NumberOfLinks,
        only_unnamed_data_stream: true,
        download_metadata: Vec::new(),
    })
}

fn observation_with_metadata(
    mut observation: SourceFileObservation,
    download_metadata: Vec<ApplicationDownloadMetadataEntry>,
) -> SourceFileObservation {
    observation.only_unnamed_data_stream = download_metadata.is_empty();
    observation.download_metadata = download_metadata;
    observation
}

fn hold_download_metadata(
    file: &File,
    source_path: &Path,
    observation: &SourceFileObservation,
) -> Result<Vec<HeldDownloadMetadata>, SourceInspectionError> {
    let default_id = stable_id(file).map_err(native)?;
    let streams = enumerate_file_streams(file, false)
        .map_err(|error| SourceInspectionError::StreamPolicy(error.to_string()))?;
    let names = allowed_download_metadata_names(&streams, observation.size_bytes)?;
    let mut held = Vec::with_capacity(names.len());
    for (name, size_bytes) in names {
        let stream = open_download_metadata_stream(source_path, name)?;
        if stable_id(&stream).map_err(native)? != default_id
            || file_size(&stream).map_err(native)? != size_bytes
        {
            return Err(SourceInspectionError::Drift);
        }
        let sha256 = hex::encode(hash_file(&stream, size_bytes).map_err(native)?);
        held.push(HeldDownloadMetadata {
            entry: ApplicationDownloadMetadataEntry {
                name: name.to_owned(),
                size_bytes,
                sha256,
            },
            file: stream,
        });
    }
    let entries = held
        .iter()
        .map(|metadata| metadata.entry.clone())
        .collect::<Vec<_>>();
    verify_download_metadata_streams(file, observation.size_bytes, &entries)?;
    Ok(held)
}

fn allowed_download_metadata_names(
    streams: &[(String, u64)],
    expected_default_size: u64,
) -> Result<Vec<(&'static str, u64)>, SourceInspectionError> {
    let mut names = Vec::new();
    let mut default_count = 0;
    for (stream_name, size_bytes) in streams {
        match stream_name.as_str() {
            "::$DATA" if *size_bytes == expected_default_size => default_count += 1,
            ":Zone.Identifier:$DATA" if *size_bytes <= MAX_DOWNLOAD_METADATA_STREAM_BYTES => {
                names.push((ZONE_IDENTIFIER_STREAM, *size_bytes));
            }
            ":SmartScreen:$DATA" if *size_bytes <= MAX_DOWNLOAD_METADATA_STREAM_BYTES => {
                names.push((SMARTSCREEN_STREAM, *size_bytes));
            }
            _ => {
                return Err(SourceInspectionError::StreamPolicy(
                    "source has an unsupported, malformed, or oversized data stream".to_owned(),
                ));
            }
        }
    }
    if default_count != 1 || names.len() > 2 || names.windows(2).any(|pair| pair[0].0 == pair[1].0)
    {
        return Err(SourceInspectionError::StreamPolicy(
            "source data stream list is ambiguous".to_owned(),
        ));
    }
    names.sort_by_key(|(name, _)| *name);
    Ok(names)
}

fn verify_download_metadata_streams(
    file: &File,
    default_size: u64,
    expected: &[ApplicationDownloadMetadataEntry],
) -> Result<(), SourceInspectionError> {
    let streams = enumerate_file_streams(file, false)
        .map_err(|error| SourceInspectionError::StreamPolicy(error.to_string()))?;
    let actual = allowed_download_metadata_names(&streams, default_size)?;
    let expected = expected
        .iter()
        .map(|entry| (entry.name.as_str(), entry.size_bytes))
        .collect::<Vec<_>>();
    if actual
        .iter()
        .map(|(name, size_bytes)| (*name, *size_bytes))
        .ne(expected)
    {
        return Err(SourceInspectionError::Drift);
    }
    Ok(())
}

fn open_download_metadata_stream(
    source_path: &Path,
    name: &str,
) -> Result<File, SourceInspectionError> {
    if !matches!(name, ZONE_IDENTIFIER_STREAM | SMARTSCREEN_STREAM) {
        return Err(SourceInspectionError::PolicyRejected(
            "download metadata name is not allowlisted".to_owned(),
        ));
    }
    let source = source_path.to_str().ok_or_else(|| {
        SourceInspectionError::InvalidPath("final source path is not Unicode".to_owned())
    })?;
    // `final_path` deliberately removes the extended local-path prefix for
    // ordinary identity comparisons. Restore it here before appending ADS
    // syntax so a valid trailing-dot or trailing-space source component is
    // not normalized into a different file by Win32 path parsing.
    let stream_path = format!(r"\\?\{source}:{name}:$DATA");
    OpenOptions::new()
        .access_mode(
            FILE_READ_DATA.0
                | FILE_READ_ATTRIBUTES.0
                | FILE_READ_EA.0
                | READ_CONTROL.0
                | SYNCHRONIZE.0,
        )
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(stream_path)
        .map_err(open_error)
}

fn open_relative(
    parent: &File,
    leaf: &str,
    directory: bool,
) -> Result<File, SourceInspectionError> {
    let mut name: Vec<u16> = OsStr::new(leaf).encode_wide().collect();
    let byte_len = name
        .len()
        .checked_mul(2)
        .and_then(|value| u16::try_from(value).ok())
        .ok_or_else(|| SourceInspectionError::InvalidPath("child name is too long".to_owned()))?;
    let mut unicode = NtUnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: name.as_mut_ptr(),
    };
    let mut attributes = NtObjectAttributes {
        length: size_of::<NtObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle(),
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
            FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0
        } else {
            FILE_READ_DATA.0
        };
    let create_options = FILE_SYNCHRONOUS_IO_NONALERT_OPTION
        | FILE_FLAG_OPEN_REPARSE_POINT.0
        | if directory {
            FILE_DIRECTORY_CREATE_OPTION
        } else {
            FILE_NON_DIRECTORY_CREATE_OPTION
        };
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
            0,
            FILE_SHARE_READ.0,
            FILE_OPEN_DISPOSITION,
            create_options,
            std::ptr::null_mut(),
            0,
        )
    };
    if matches!(status, STATUS_SHARING_VIOLATION | STATUS_FILE_LOCK_CONFLICT) {
        return Err(SourceInspectionError::Busy);
    }
    if matches!(
        status,
        STATUS_OBJECT_NAME_NOT_FOUND
            | STATUS_OBJECT_PATH_NOT_FOUND
            | STATUS_FILE_IS_A_DIRECTORY
            | STATUS_NOT_A_DIRECTORY
            | STATUS_DELETE_PENDING
    ) {
        return Err(SourceInspectionError::Drift);
    }
    if status < 0 || handle.is_null() {
        return Err(SourceInspectionError::Native(format!(
            "NtCreateFile(relative-source-open) failed: ntstatus=0x{:08x}",
            status as u32
        )));
    }
    // SAFETY: NtCreateFile returned a uniquely owned kernel handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn portable_relative_path(parent: &str, leaf: &str) -> Result<String, SourceInspectionError> {
    if leaf.is_empty()
        || !leaf.is_ascii()
        || leaf == "."
        || leaf == ".."
        || leaf.contains([':', '/', '\\'])
        || leaf.ends_with(['.', ' '])
        || leaf.bytes().any(|byte| byte < 32)
        || leaf.contains(['<', '>', '"', '|', '?', '*'])
        || is_reserved_windows_name(leaf)
    {
        return Err(SourceInspectionError::InvalidPath(
            "portable child name is unsupported".to_owned(),
        ));
    }
    let relative = if parent.is_empty() {
        leaf.to_owned()
    } else {
        format!("{parent}/{leaf}")
    };
    if relative.len() > MAX_RELATIVE_PATH_BYTES {
        return Err(SourceInspectionError::BoundsExceeded);
    }
    Ok(relative)
}

fn is_reserved_windows_name(value: &str) -> bool {
    let stem = value
        .split('.')
        .next()
        .unwrap_or(value)
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
            })
}

fn portable_evidence(
    root_path: &Path,
    root_id: &StableFileId,
    objects: &[HeldPortableObject],
) -> Result<(PortableContentManifest, PortableDirectoryAuthority), SourceInspectionError> {
    let mut entries = Vec::with_capacity(objects.len().saturating_sub(1));
    let mut authority_entries = Vec::with_capacity(objects.len().saturating_sub(1));
    for object in &objects[1..] {
        entries.push(PortableContentEntry {
            relative_path: object.relative_path.clone(),
            kind: object.kind,
            size_bytes: object.observation.size_bytes,
            sha256: object.observation.sha256.map(hex::encode),
        });
        authority_entries.push(PortableEntryAuthority {
            relative_path: object.relative_path.clone(),
            kind: object.kind,
            identity: file_identity(&object.file, &object.observation.id)?,
            link_count: object.observation.link_count,
            only_unnamed_data_stream: true,
        });
    }
    entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    authority_entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    let total_size_bytes = entries.iter().try_fold(0_u64, |total, entry| {
        total
            .checked_add(entry.size_bytes)
            .ok_or(SourceInspectionError::BoundsExceeded)
    })?;
    let mut digest = Sha256::new();
    for entry in &entries {
        let path = entry.relative_path.as_bytes();
        digest.update((path.len() as u64).to_le_bytes());
        digest.update(path);
        digest.update([match entry.kind {
            PortableContentEntryKind::Directory => 0,
            PortableContentEntryKind::File => 1,
        }]);
        digest.update(entry.size_bytes.to_le_bytes());
        if let Some(sha256) = &entry.sha256 {
            digest.update(hex::decode(sha256).map_err(native)?);
        }
    }
    let manifest_sha256 = hex::encode(digest.finalize());
    let root_path = root_path
        .to_str()
        .ok_or_else(|| SourceInspectionError::InvalidPath("final path is not Unicode".to_owned()))?
        .to_owned();
    Ok((
        PortableContentManifest {
            schema_version: PORTABLE_MANIFEST_SCHEMA.to_owned(),
            root_path: root_path.clone(),
            entries,
            total_size_bytes,
            manifest_sha256: manifest_sha256.clone(),
        },
        PortableDirectoryAuthority {
            schema_version: PORTABLE_DIRECTORY_AUTHORITY_SCHEMA.to_owned(),
            root_identity: WindowsFileIdentity {
                final_path: root_path,
                volume_serial_number: format!("{:016x}", root_id.volume_serial_number),
                file_id: hex::encode(root_id.file_id),
            },
            entries: authority_entries,
            manifest_sha256,
        },
    ))
}

fn file_identity(
    file: &File,
    id: &StableFileId,
) -> Result<WindowsFileIdentity, SourceInspectionError> {
    Ok(WindowsFileIdentity {
        final_path: final_path(file)
            .map_err(native)?
            .to_str()
            .ok_or_else(|| {
                SourceInspectionError::InvalidPath("final path is not Unicode".to_owned())
            })?
            .to_owned(),
        volume_serial_number: format!("{:016x}", id.volume_serial_number),
        file_id: hex::encode(id.file_id),
    })
}

fn native(error: impl std::fmt::Display) -> SourceInspectionError {
    SourceInspectionError::Native(error.to_string())
}

fn exact(error: ExactDisposeError) -> SourceInspectionError {
    match error {
        ExactDisposeError::Native { .. } => SourceInspectionError::Native(error.to_string()),
        ExactDisposeError::Contract(detail) | ExactDisposeError::Rejected(detail) => {
            SourceInspectionError::PolicyRejected(detail)
        }
        ExactDisposeError::TransientSmartLockerEa => {
            SourceInspectionError::PolicyRejected("extended attributes are unstable".to_owned())
        }
    }
}

fn open_error(error: std::io::Error) -> SourceInspectionError {
    match error.raw_os_error() {
        // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION are expected,
        // transient contention rather than malformed or unsupported sources.
        Some(32 | 33) => SourceInspectionError::Busy,
        _ => SourceInspectionError::Native(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "aiw-held-application-file-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn evidence_capture_uses_held_long_names_without_portable_input_authority() {
        let root = Root::new();
        let directory = root.0.join("msix-lifecycle");
        fs::create_dir(&directory).unwrap();
        fs::write(root.0.join("child-started.json"), b"{}").unwrap();
        fs::write(directory.join("document-output.json"), b"verified output").unwrap();
        let held = HeldEvidenceDirectory::open(&root.0).unwrap();
        let names = held
            .copy_plan()
            .map(|object| object.relative_path().to_owned())
            .collect::<Vec<_>>();
        assert!(names.contains(&"child-started.json".to_owned()));
        assert!(names.contains(&"msix-lifecycle/document-output.json".to_owned()));
        assert!(names.iter().all(|name| !name.contains('~')));
        let bytes = held.read_files().unwrap();
        assert_eq!(bytes.len(), 2);
        assert_eq!(bytes["child-started.json"], b"{}");
        assert_eq!(
            bytes["msix-lifecycle/document-output.json"],
            b"verified output"
        );
        assert!(
            OpenOptions::new()
                .write(true)
                .open(directory.join("document-output.json"))
                .is_err()
        );
        assert!(fs::rename(&directory, root.0.join("moved")).is_err());
        held.revalidate().unwrap();
    }

    #[test]
    fn evidence_capture_rejects_hardlinks_streams_reparse_and_oversized_files() {
        let linked = Root::new();
        fs::write(linked.0.join("original.json"), b"{}").unwrap();
        fs::hard_link(linked.0.join("original.json"), linked.0.join("alias.json")).unwrap();
        assert!(HeldEvidenceDirectory::open(&linked.0).is_err());
        let streamed = Root::new();
        fs::write(streamed.0.join("result.json"), b"{}").unwrap();
        fs::write(
            format!("{}:extra", streamed.0.join("result.json").display()),
            b"hidden",
        )
        .unwrap();
        assert!(HeldEvidenceDirectory::open(&streamed.0).is_err());
        let big = Root::new();
        File::create(big.0.join("oversized.json"))
            .unwrap()
            .set_len(4 * 1024 * 1024 + 1)
            .unwrap();
        assert!(matches!(
            HeldEvidenceDirectory::open(&big.0),
            Err(SourceInspectionError::BoundsExceeded)
        ));
        let redirected = Root::new();
        let target = Root::new();
        let junction = redirected.0.join("redirected");
        let output = std::process::Command::new(r"C:\Windows\System32\cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target.0)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(HeldEvidenceDirectory::open(&redirected.0).is_err());
        fs::remove_dir(&junction).unwrap();
    }

    #[test]
    fn evidence_capture_enforces_entry_and_total_byte_bounds() {
        let many = Root::new();
        for index in 0..513 {
            fs::write(many.0.join(format!("e{index}.txt")), b"x").unwrap();
        }
        assert!(matches!(
            HeldEvidenceDirectory::open(&many.0),
            Err(SourceInspectionError::BoundsExceeded)
        ));
        let total = Root::new();
        for index in 0..5 {
            File::create(total.0.join(format!("e{index}.txt")))
                .unwrap()
                .set_len(4 * 1024 * 1024)
                .unwrap();
        }
        assert!(matches!(
            HeldEvidenceDirectory::open(&total.0),
            Err(SourceInspectionError::BoundsExceeded)
        ));
    }

    #[test]
    fn bounded_open_rejects_oversized_input_before_content_inspection() {
        let root = Root::new();
        let path = root.0.join("document.txt");
        fs::write(&path, b"bounded").unwrap();
        assert!(matches!(
            HeldApplicationFile::open_bounded(&path, 6),
            Err(SourceInspectionError::BoundsExceeded)
        ));
        let held = HeldApplicationFile::open_bounded(&path, 7).unwrap();
        assert_eq!(held.read_bounded(7).unwrap(), b"bounded");
        assert!(OpenOptions::new().write(true).open(&path).is_err());
        drop(held);
        // An empty document remains a valid bounded source.
        fs::write(&path, b"").unwrap();
        assert_eq!(
            HeldApplicationFile::open_bounded(&path, 0)
                .unwrap()
                .observation()
                .size_bytes,
            0
        );
    }

    #[test]
    fn ordinary_file_is_hash_bound_and_blocks_write_and_rename() {
        use std::io::Read as _;
        let root = Root::new();
        let path = root.0.join("setup.exe");
        fs::write(&path, b"held-source").unwrap();
        let held = HeldApplicationFile::open(&path).unwrap();
        assert_eq!(held.observation().size_bytes, 11);
        assert_eq!(held.observation().link_count, 1);
        let mut duplicate = held.duplicate_readonly_handle().unwrap();
        let mut bytes = Vec::new();
        duplicate.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"held-source");
        assert!(duplicate.write_all(b"not writable").is_err());
        drop(duplicate);
        assert!(held.observation().only_unnamed_data_stream);
        assert!(OpenOptions::new().write(true).open(&path).is_err());
        assert!(fs::rename(&path, root.0.join("replacement.exe")).is_err());
        assert_eq!(
            held.embedded_signature_status().unwrap(),
            ReadinessState::Unknown
        );
        held.revalidate().unwrap();
    }

    #[test]
    fn existing_writer_is_reported_as_retryable_contention() {
        let root = Root::new();
        let path = root.0.join("busy.exe");
        fs::write(&path, b"busy-source").unwrap();
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        assert!(matches!(
            HeldApplicationFile::open(&path),
            Err(SourceInspectionError::Busy)
        ));
        drop(writer);
        HeldApplicationFile::open(&path).unwrap();
    }

    #[test]
    fn hardlinks_and_named_streams_are_rejected() {
        let root = Root::new();
        let linked = root.0.join("linked.exe");
        fs::write(&linked, b"linked").unwrap();
        fs::hard_link(&linked, root.0.join("second.exe")).unwrap();
        assert!(matches!(
            HeldApplicationFile::open(&linked),
            Err(SourceInspectionError::InvalidShape)
        ));

        let streamed = root.0.join("streamed.exe");
        fs::write(&streamed, b"streamed").unwrap();
        let mut stream = File::create(format!("{}:extra", streamed.display())).unwrap();
        stream.write_all(b"untrusted").unwrap();
        drop(stream);
        assert!(matches!(
            HeldApplicationFile::open(&streamed),
            Err(SourceInspectionError::StreamPolicy(_))
        ));
    }

    #[test]
    fn download_metadata_is_held_hashed_and_copied_without_unblocking_payload() {
        let root = Root::new();
        let path = root.0.join("downloaded.exe");
        fs::write(&path, b"downloaded-payload").unwrap();
        fs::write(
            format!("{}:Zone.Identifier:$DATA", path.display()),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )
        .unwrap();
        fs::write(format!("{}:SmartScreen:$DATA", path.display()), b"Anaheim").unwrap();

        assert!(matches!(
            HeldApplicationFile::open(&path),
            Err(SourceInspectionError::StreamPolicy(_))
        ));
        let held = HeldApplicationFile::open_with_download_metadata(&path).unwrap();
        assert!(!held.observation().only_unnamed_data_stream);
        assert_eq!(
            held.observation()
                .download_metadata
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            vec![SMARTSCREEN_STREAM, ZONE_IDENTIFIER_STREAM]
        );
        assert!(
            OpenOptions::new()
                .write(true)
                .open(format!("{}:Zone.Identifier:$DATA", path.display()))
                .is_err()
        );
        assert!(fs::rename(&path, root.0.join("replacement.exe")).is_err());

        let sidecar = root.0.join("zone-identifier.bin");
        let mut destination = File::create(&sidecar).unwrap();
        held.copy_download_metadata_to(ZONE_IDENTIFIER_STREAM, &mut destination)
            .unwrap();
        drop(destination);
        assert_eq!(
            fs::read(&sidecar).unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
        held.revalidate().unwrap();
    }

    #[test]
    fn download_metadata_rejects_unknown_oversized_and_busy_streams() {
        let root = Root::new();
        let unknown = root.0.join("unknown.exe");
        fs::write(&unknown, b"payload").unwrap();
        fs::write(
            format!("{}:unexpected:$DATA", unknown.display()),
            b"untrusted",
        )
        .unwrap();
        assert!(matches!(
            HeldApplicationFile::open_with_download_metadata(&unknown),
            Err(SourceInspectionError::StreamPolicy(_))
        ));

        let oversized = root.0.join("oversized.exe");
        fs::write(&oversized, b"payload").unwrap();
        fs::write(
            format!("{}:Zone.Identifier:$DATA", oversized.display()),
            vec![b'x'; (MAX_DOWNLOAD_METADATA_STREAM_BYTES + 1) as usize],
        )
        .unwrap();
        assert!(matches!(
            HeldApplicationFile::open_with_download_metadata(&oversized),
            Err(SourceInspectionError::StreamPolicy(_))
        ));

        let busy = root.0.join("busy.exe");
        fs::write(&busy, b"payload").unwrap();
        fs::write(
            format!("{}:Zone.Identifier:$DATA", busy.display()),
            b"ZoneId=3",
        )
        .unwrap();
        let writer = OpenOptions::new()
            .write(true)
            .open(format!("{}:Zone.Identifier:$DATA", busy.display()))
            .unwrap();
        assert!(matches!(
            HeldApplicationFile::open_with_download_metadata(&busy),
            Err(SourceInspectionError::Busy)
        ));
        drop(writer);
    }

    #[test]
    fn download_metadata_reopens_extended_only_source_path() {
        let root = Root::new();
        let extended_directory = PathBuf::from(format!(r"\\?\{}\downloaded. ", root.0.display()));
        fs::create_dir(&extended_directory).unwrap();
        let path = extended_directory.join("payload.exe");
        fs::write(&path, b"payload").unwrap();
        fs::write(
            format!("{}:Zone.Identifier:$DATA", path.display()),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )
        .unwrap();

        let held = HeldApplicationFile::open_with_download_metadata(&path).unwrap();
        assert_eq!(
            held.observation().download_metadata[0].name,
            ZONE_IDENTIFIER_STREAM
        );
        held.revalidate().unwrap();
        drop(held);
        fs::remove_dir_all(&extended_directory).unwrap();
    }

    #[test]
    fn portable_root_ancestry_is_retained_without_excluding_ancestor_writers() {
        use windows::Win32::Storage::FileSystem::{
            FILE_ADD_FILE, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
        };

        let parent = Root::new();
        let source = parent.0.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("app.exe"), b"portable").unwrap();
        let open_writer = |path: &Path| {
            OpenOptions::new()
                .access_mode(FILE_ADD_FILE.0)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(path)
        };

        // Keep the old exact root's existing-write contention classification.
        let writer = open_writer(&source).unwrap();
        assert!(matches!(
            HeldPortableDirectory::open(&source),
            Err(SourceInspectionError::Busy)
        ));
        drop(writer);
        // The new ancestry lease must not exclude ordinary writes in parents.
        let ancestor_writer = open_writer(&parent.0).unwrap();
        let held = HeldPortableDirectory::open(&source).unwrap();
        fs::write(parent.0.join("sibling"), b"inert").unwrap();
        assert!(open_writer(&source).is_err());
        assert!(fs::rename(&parent.0, parent.0.with_extension("moved")).is_err());
        assert!(fs::rename(&source, parent.0.join("moved")).is_err());
        held.revalidate().unwrap();
        drop(held);
        drop(ancestor_writer);
        fs::rename(&source, parent.0.join("moved")).unwrap();
    }

    #[test]
    fn portable_and_replay_roots_accept_dos_verbatim_and_real_aliases() {
        use windows::Win32::Storage::FileSystem::{
            DELETE, FILE_SHARE_DELETE, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, GetShortPathNameW,
            SetFileShortNameW,
        };
        let parent = Root::new();
        let source = parent.0.join("Owned Long Source Name");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("app.exe"), b"portable").unwrap();
        let verbatim = PathBuf::from(format!(r"\\?\{}", source.display()));
        let plain = HeldPortableDirectory::open_replay_package(&source).unwrap();
        let via_verbatim = HeldPortableDirectory::open_replay_package(&verbatim).unwrap();
        assert_eq!(plain.manifest(), via_verbatim.manifest());
        assert_eq!(plain.authority(), via_verbatim.authority());
        let expected = plain.manifest().manifest_sha256.clone();
        drop(via_verbatim);
        drop(plain);

        // Test the same physical source with a short alias. Some volumes
        // disable short names; only this alias-specific part then skips.
        let alias_name: Vec<u16> = "AIWALIAS".encode_utf16().chain([0]).collect();
        let handle = OpenOptions::new()
            .access_mode(DELETE.0 | FILE_WRITE_ATTRIBUTES.0 | SYNCHRONIZE.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&source)
            .unwrap();
        let assigned = unsafe {
            SetFileShortNameW(HANDLE(handle.as_raw_handle()), PCWSTR(alias_name.as_ptr()))
        }
        .is_ok();
        drop(handle);
        let alias = if assigned {
            parent.0.join("AIWALIAS")
        } else {
            let wide: Vec<u16> = source.as_os_str().encode_wide().chain([0]).collect();
            let mut short = vec![0_u16; 32_768];
            let size = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut short)) };
            if size == 0 || size as usize >= short.len() {
                return;
            }
            use std::os::windows::ffi::OsStringExt;
            let alias = PathBuf::from(std::ffi::OsString::from_wide(&short[..size as usize]));
            if same_path(&alias, &source) {
                return;
            }
            alias
        };
        let held = HeldPortableDirectory::open_replay_package(&alias).unwrap();
        assert!(same_path(&held.root_path, &source));
        assert_eq!(held.manifest().manifest_sha256, expected);
        held.revalidate().unwrap();
        eprintln!("tested actual existing short source-root alias: {alias:?}");
    }

    #[test]
    fn portable_root_preserves_literal_verbatim_trailing_dot_space() {
        let parent = Root::new();
        let source = PathBuf::from(format!(r"\\?\{}\source. ", parent.0.display()));
        fs::create_dir(&source).unwrap();
        fs::write(source.join("app.exe"), b"portable").unwrap();
        let held = HeldPortableDirectory::open(&source).unwrap();
        assert!(same_path(&held.root_path, &source));
        assert_eq!(held.manifest().entries.len(), 1);
        held.revalidate().unwrap();
        drop(held);
        fs::remove_dir_all(&source).unwrap();
    }

    #[test]
    fn source_rejects_real_intermediate_junction_before_opening_leaf() {
        let parent = Root::new();
        let target = Root::new();
        let interior = target.0.join("interior");
        fs::create_dir(&interior).unwrap();
        fs::write(interior.join("app.exe"), b"untouched").unwrap();
        let junction = parent.0.join("redirect");
        let output = std::process::Command::new(r"C:\Windows\System32\cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target.0)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        // The old absolute leaf open could cross this junction. The held
        // root-first walker must refuse the redirect before leaf access.
        let denied = HeldFixedSourceDirectory::open(&junction.join("interior"));
        let direct = HeldPortableDirectory::open(&junction);
        let portable = HeldPortableDirectory::open(&junction.join("interior"));
        let replay = HeldPortableDirectory::open_replay_package(&junction.join("interior"));
        let evidence = HeldEvidenceDirectory::open(&junction.join("interior"));
        fs::remove_dir(&junction).unwrap();
        assert!(matches!(denied, Err(WorkspaceError::IdentityRejected)));
        assert!(matches!(
            direct,
            Err(SourceInspectionError::PolicyRejected(_))
        ));
        assert!(matches!(
            portable,
            Err(SourceInspectionError::PolicyRejected(_))
        ));
        assert!(matches!(
            replay,
            Err(SourceInspectionError::PolicyRejected(_))
        ));
        assert!(matches!(
            evidence,
            Err(SourceInspectionError::PolicyRejected(_))
        ));
        assert_eq!(fs::read(interior.join("app.exe")).unwrap(), b"untouched");
    }

    #[test]
    fn portable_tree_is_handle_bound_sorted_and_revalidated() {
        let root = Root::new();
        let nested = root.0.join("bin");
        fs::create_dir(&nested).unwrap();
        fs::write(root.0.join("readme.txt"), b"readme").unwrap();
        fs::write(nested.join("app.exe"), b"portable").unwrap();
        let held = HeldPortableDirectory::open(&root.0).unwrap();
        assert_eq!(held.manifest().entries.len(), 3);
        assert_eq!(held.manifest().entries[0].relative_path, "bin");
        assert_eq!(held.manifest().entries[1].relative_path, "bin/app.exe");
        assert_eq!(held.manifest().entries[2].relative_path, "readme.txt");
        assert_eq!(held.authority().entries.len(), 3);
        assert_eq!(
            held.authority().manifest_sha256,
            held.manifest().manifest_sha256
        );
        assert!(fs::write(nested.join("app.exe"), b"changed").is_err());
        assert!(fs::rename(&root.0, root.0.with_extension("moved")).is_err());
        held.revalidate().unwrap();
    }

    #[test]
    fn portable_input_binds_both_ids_and_revalidates_observed_aliases() {
        let root = Root::new();
        let directory = root.0.join("long-directory-name");
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("long-document-name.txt"), b"portable").unwrap();
        let mut held = HeldPortableDirectory::open(&root.0).unwrap();
        assert_eq!(
            held.manifest().entries[1].relative_path,
            "long-directory-name/long-document-name.txt"
        );
        held.revalidate().unwrap();

        let root_entry = &held.objects[0].observation.children[0];
        let directory_observation = &held.objects[1].observation;
        assert!(directory_observation.matches_entry(root_entry));
        let mut substituted = root_entry.clone();
        substituted.portable_alias.as_mut().unwrap().file_id ^= 1;
        assert!(!directory_observation.matches_entry(&substituted));
        substituted = root_entry.clone();
        substituted.file_id[0] ^= 1;
        assert!(!directory_observation.matches_entry(&substituted));

        let has_alias = held
            .objects
            .iter()
            .flat_map(|object| &object.observation.children)
            .any(|entry| entry.portable_alias.as_ref().unwrap().short_name.is_some());
        assert_eq!(
            HeldPortableDirectory::open_replay_package(&root.0).is_err(),
            has_alias
        );

        // A different alternate-name observation must invalidate the held source
        // even when the manifest long names, file IDs and all bytes still match.
        let observed = &mut held.objects[0].observation.children[0]
            .portable_alias
            .as_mut()
            .unwrap()
            .short_name;
        *observed = if observed.is_some() {
            None
        } else {
            Some("OTHER~1".into())
        };
        assert!(matches!(
            held.revalidate(),
            Err(SourceInspectionError::Drift)
        ));
    }

    #[test]
    fn portable_copy_plan_is_parent_first_and_copies_from_retained_file_handles() {
        let source = Root::new();
        fs::create_dir(source.0.join("bin")).unwrap();
        fs::create_dir(source.0.join("bin").join("nested")).unwrap();
        fs::write(
            source.0.join("bin").join("nested").join("app.exe"),
            b"portable-app",
        )
        .unwrap();
        fs::write(source.0.join("readme.txt"), b"readme").unwrap();
        let held = HeldPortableDirectory::open(&source.0).unwrap();

        let plan: Vec<_> = held.copy_plan().collect();
        for object in &plan {
            if let Some((parent, _)) = object.relative_path().rsplit_once('/') {
                let parent_index = plan
                    .iter()
                    .position(|candidate| candidate.relative_path() == parent)
                    .unwrap();
                let object_index = plan
                    .iter()
                    .position(|candidate| candidate.relative_path() == object.relative_path())
                    .unwrap();
                assert!(parent_index < object_index);
            }
        }

        let destination = Root::new();
        for object in plan {
            let destination_path = destination
                .0
                .join(object.relative_path().replace('/', "\\"));
            match object.kind() {
                PortableContentEntryKind::Directory => {
                    assert_eq!(object.size_bytes(), 0);
                    fs::create_dir(&destination_path).unwrap();
                    let mut invalid_destination = File::create(
                        destination
                            .0
                            .join(format!("invalid-{}", NEXT.fetch_add(1, Ordering::Relaxed))),
                    )
                    .unwrap();
                    assert!(matches!(
                        object.copy_file_to(&mut invalid_destination),
                        Err(SourceInspectionError::InvalidShape)
                    ));
                }
                PortableContentEntryKind::File => {
                    let mut destination_file = File::create(&destination_path).unwrap();
                    object.copy_file_to(&mut destination_file).unwrap();
                    assert_eq!(
                        fs::read(&destination_path).unwrap().len() as u64,
                        object.size_bytes()
                    );
                }
            }
        }
        assert_eq!(
            fs::read(destination.0.join("bin").join("nested").join("app.exe")).unwrap(),
            b"portable-app"
        );
        assert_eq!(
            fs::read(destination.0.join("readme.txt")).unwrap(),
            b"readme"
        );
        held.revalidate().unwrap();
    }

    #[test]
    fn portable_copy_rejects_nonempty_destination() {
        let source = Root::new();
        fs::write(source.0.join("app.exe"), b"portable-app").unwrap();
        let held = HeldPortableDirectory::open(&source.0).unwrap();
        let file = held
            .copy_plan()
            .find(|object| object.kind() == PortableContentEntryKind::File)
            .unwrap();
        let destination = Root::new();
        let mut destination_file = File::create(destination.0.join("app.exe")).unwrap();
        destination_file.write_all(b"existing").unwrap();
        assert!(matches!(
            file.copy_file_to(&mut destination_file),
            Err(SourceInspectionError::InvalidShape)
        ));
        assert_eq!(
            fs::read(destination.0.join("app.exe")).unwrap(),
            b"existing"
        );
    }

    #[test]
    fn portable_manifest_is_independent_of_creation_order() {
        let first = Root::new();
        let second = Root::new();
        fs::create_dir(first.0.join("bin")).unwrap();
        fs::write(first.0.join("z.txt"), b"z").unwrap();
        fs::write(first.0.join("bin").join("a.txt"), b"a").unwrap();
        fs::write(second.0.join("z.txt"), b"z").unwrap();
        fs::create_dir(second.0.join("bin")).unwrap();
        fs::write(second.0.join("bin").join("a.txt"), b"a").unwrap();

        let first = HeldPortableDirectory::open(&first.0).unwrap();
        let second = HeldPortableDirectory::open(&second.0).unwrap();
        assert_eq!(first.manifest().entries, second.manifest().entries);
        assert_eq!(
            first.manifest().manifest_sha256,
            second.manifest().manifest_sha256
        );
    }

    #[test]
    fn portable_tree_rejects_hardlinks_streams_and_detects_new_children() {
        let linked_root = Root::new();
        let linked = linked_root.0.join("linked.exe");
        fs::write(&linked, b"linked").unwrap();
        fs::hard_link(&linked, linked_root.0.join("second.exe")).unwrap();
        assert!(matches!(
            HeldPortableDirectory::open(&linked_root.0),
            Err(SourceInspectionError::InvalidShape | SourceInspectionError::PolicyRejected(_))
        ));

        let streamed_root = Root::new();
        let streamed = streamed_root.0.join("streamed.exe");
        fs::write(&streamed, b"streamed").unwrap();
        let mut stream = File::create(format!("{}:extra", streamed.display())).unwrap();
        stream.write_all(b"untrusted").unwrap();
        drop(stream);
        assert!(matches!(
            HeldPortableDirectory::open(&streamed_root.0),
            Err(SourceInspectionError::InvalidShape | SourceInspectionError::PolicyRejected(_))
        ));

        let changing_root = Root::new();
        fs::write(changing_root.0.join("initial.txt"), b"initial").unwrap();
        let held = HeldPortableDirectory::open(&changing_root.0).unwrap();
        if fs::write(changing_root.0.join("later.txt"), b"later").is_ok() {
            assert!(matches!(
                held.revalidate(),
                Err(SourceInspectionError::Drift)
            ));
        }

        let busy_root = Root::new();
        let busy_path = busy_root.0.join("busy.txt");
        fs::write(&busy_path, b"busy").unwrap();
        let writer = OpenOptions::new().write(true).open(&busy_path).unwrap();
        assert!(matches!(
            HeldPortableDirectory::open(&busy_root.0),
            Err(SourceInspectionError::Busy)
        ));
        drop(writer);
        HeldPortableDirectory::open(&busy_root.0).unwrap();
    }

    #[test]
    fn relative_and_reparse_sources_are_rejected() {
        assert!(matches!(
            HeldApplicationFile::open(Path::new("relative.exe")),
            Err(SourceInspectionError::InvalidPath(_))
        ));
        assert!(matches!(
            HeldPortableDirectory::open(Path::new("relative-directory")),
            Err(SourceInspectionError::InvalidPath(_))
        ));
        let root = Root::new();
        let target = root.0.join("target.exe");
        let link = root.0.join("link.exe");
        fs::write(&target, b"target").unwrap();
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert!(matches!(
                HeldApplicationFile::open(&link),
                Err(SourceInspectionError::InvalidShape)
                    | Err(SourceInspectionError::InvalidPath(_))
            ));
        }
        let real_directory = root.0.join("real-directory");
        let linked_directory = root.0.join("linked-directory");
        fs::create_dir(&real_directory).unwrap();
        if std::os::windows::fs::symlink_dir(&real_directory, &linked_directory).is_ok() {
            assert!(matches!(
                HeldPortableDirectory::open(&linked_directory),
                Err(SourceInspectionError::PolicyRejected(_))
                    | Err(SourceInspectionError::InvalidShape)
                    | Err(SourceInspectionError::InvalidPath(_))
            ));
        }
    }
}
