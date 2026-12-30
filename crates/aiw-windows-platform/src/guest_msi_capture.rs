//! A fresh, reviewed machine-MSI installation can yield a bounded closed
//! Program Files subtree without launching the selected application.
//! This is captured file content, not an installer or dependency conversion.
use crate::{
    HeldApplicationFile, HeldPortableDirectory, guest_assessment::Directories,
    guest_msi::GuestMsiExecutionError,
};
use aiw_probe::{PortableContentEntryKind, PortableContentManifest};
use aiw_provider_wsb::{
    CompiledMsiScenario, GENERIC_MSI_LOCAL_ROOT, MAX_MSI_CAPTURE_ARCHIVE_BYTES,
    MAX_MSI_CAPTURE_BYTES, MAX_MSI_CAPTURE_ENTRIES, MSI_CAPTURE_ARCHIVE_LEAF, MsiCapturedPayload,
    MsiInstallDiscovery, assessment::safe_assessment_relative_path,
};
use std::{
    fs::File,
    io::{self, Seek, SeekFrom, Write},
    path::Path,
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn failure(error: impl std::fmt::Display) -> GuestMsiExecutionError {
    GuestMsiExecutionError::Process(format!("installed payload capture: {error}"))
}

/// This runs before the installer dispatch in the existing machine MSI path.
/// A missing ancestor is enough to establish absence; an existing reparse,
/// occupied final leaf, denied open or malformed path is a refusal.
pub(crate) fn require_absent_capture_root(
    operation: &CompiledMsiScenario,
) -> Result<(), GuestMsiExecutionError> {
    if !operation.is_reviewed_capture() || operation.validate().is_err() {
        return Err(failure("reviewed capture contract differs"));
    }
    let relative = operation
        .capture_root_relative_path
        .as_deref()
        .ok_or_else(|| failure("missing reviewed capture root"))?;
    require_absent_installed_root(relative)
}

/// Both installer profiles bind one non-root, ordinary Program Files subtree.
/// Native callers must have validated their own exact reviewed contract first.
pub(crate) fn require_absent_installed_root(relative: &str) -> Result<(), GuestMsiExecutionError> {
    if relative.contains('/') || !safe_assessment_relative_path(&relative.replace('\\', "/")) {
        return Err(failure("invalid Program Files-relative capture root"));
    }
    Directories::require_absent_descendant(Path::new(r"C:\Program Files"), relative)
        .map_err(failure)
}

struct BoundedArchive(File);
impl Write for BoundedArchive {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .0
            .stream_position()?
            .checked_add(bytes.len() as u64)
            .is_none_or(|end| end > MAX_MSI_CAPTURE_ARCHIVE_BYTES)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capture archive exceeds bound",
            ));
        }
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl Seek for BoundedArchive {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let target = self.0.seek(position)?;
        if target > MAX_MSI_CAPTURE_ARCHIVE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capture archive seek exceeds bound",
            ));
        }
        Ok(target)
    }
}

fn write_held_archive(
    held: &HeldPortableDirectory,
    file: File,
) -> Result<(), GuestMsiExecutionError> {
    let mut writer = ZipWriter::new(BoundedArchive(file));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for object in held.copy_plan() {
        match object.kind() {
            PortableContentEntryKind::Directory => {
                writer
                    .add_directory(format!("{}/", object.relative_path()), options)
                    .map_err(failure)?;
            }
            PortableContentEntryKind::File => {
                writer
                    .start_file(object.relative_path(), options)
                    .map_err(failure)?;
                object.copy_file_to_writer(&mut writer).map_err(failure)?;
            }
        }
    }
    let mut finished = writer.finish().map_err(failure)?.0;
    finished.flush().map_err(failure)?;
    finished.sync_all().map_err(failure)?;
    drop(finished);
    Ok(())
}

/// One capture engine for verified MSI and explicit EXE installers. Keep the
/// ordinary subtree and all children held through manifest validation and ZIP
/// writing; callers can verify their own profile-specific evidence before ZIP.
pub(crate) fn hold_installed_payload(
    root: &str,
) -> Result<(HeldPortableDirectory, PortableContentManifest), GuestMsiExecutionError> {
    if root.contains('/') || !safe_assessment_relative_path(&root.replace('\\', "/")) {
        return Err(failure("invalid Program Files-relative capture root"));
    }
    let held_root = Path::new(r"C:\Program Files").join(root);
    let held = HeldPortableDirectory::open_installed_payload(&held_root).map_err(failure)?;
    let mut manifest = held.manifest().clone();
    manifest.root_path.clear();
    if manifest.entries.len() > MAX_MSI_CAPTURE_ENTRIES
        || manifest.total_size_bytes > MAX_MSI_CAPTURE_BYTES
        || manifest
            .entries
            .iter()
            .any(|entry| !safe_assessment_relative_path(&entry.relative_path))
    {
        return Err(failure("captured content exceeds reviewed bounds"));
    }
    Ok((held, manifest))
}

pub(crate) fn finish_installed_capture(
    held: &HeldPortableDirectory,
    manifest: PortableContentManifest,
    root: &str,
    staging: &Path,
) -> Result<(MsiCapturedPayload, HeldApplicationFile), GuestMsiExecutionError> {
    let mut measured = held.manifest().clone();
    measured.root_path.clear();
    if measured != manifest {
        return Err(failure("capture manifest differs from held source"));
    }
    // Fixed create-new local archive; only the held source roster is streamed.
    let staging_hold = Directories::hold(staging).map_err(failure)?;
    let file = staging_hold
        .create_measured_file(MSI_CAPTURE_ARCHIVE_LEAF)
        .map_err(failure)?;
    let created_identity = crate::workspace::file_identity(&file).map_err(failure)?;
    write_held_archive(held, file)?;
    held.revalidate().map_err(failure)?;
    staging_hold.revalidate().map_err(failure)?;
    let archive_path = staging.join(MSI_CAPTURE_ARCHIVE_LEAF);
    let archive = HeldApplicationFile::open_bounded(&archive_path, MAX_MSI_CAPTURE_ARCHIVE_BYTES)
        .map_err(failure)?;
    let observed = archive.observation();
    let path = observed
        .canonical_path
        .strip_prefix(r"\\?\")
        .unwrap_or(&observed.canonical_path);
    if observed.size_bytes == 0
        || observed.link_count != 1
        || observed.identity != created_identity
        || !archive_path
            .to_str()
            .is_some_and(|expected| expected.eq_ignore_ascii_case(path))
    {
        return Err(failure("local capture archive identity differs"));
    }
    let payload = MsiCapturedPayload {
        root_relative_path: root.to_owned(),
        manifest,
        archive_sha256: observed.sha256.clone(),
        archive_size_bytes: observed.size_bytes,
    };
    archive.revalidate().map_err(failure)?;
    held.revalidate().map_err(failure)?;
    staging_hold.revalidate().map_err(failure)?;
    Ok((payload, archive))
}
pub struct ReviewedMsiCaptureOutcome {
    pub discovery: MsiInstallDiscovery,
    pub captured_payload: MsiCapturedPayload,
    pub archive: HeldApplicationFile,
}

/// Use the exact measured original MSI, verified registration and a single
/// reviewed ordinary subtree. No application launch, recursive fallback to
/// Program Files, per-user data, or outside-root dependency collection.
pub fn execute_reviewed_msi_capture(
    operation: &CompiledMsiScenario,
    expected_bytes: u64,
) -> Result<ReviewedMsiCaptureOutcome, GuestMsiExecutionError> {
    operation.validate().map_err(failure)?;
    if !operation.is_reviewed_capture() {
        return Err(failure("capture requires its reviewed MSI profile"));
    }
    let root = operation
        .capture_root_relative_path
        .as_deref()
        .ok_or_else(|| failure("reviewed root absent"))?;
    let selection = operation
        .reviewed_entry_point
        .as_ref()
        .ok_or_else(|| failure("reviewed executable absent"))?;
    let discovery =
        crate::guest_msi_product::execute_generic_msi_install(operation, expected_bytes)?;
    let selected = discovery
        .match_reviewed_candidate(&selection.product_code, &selection.candidate)
        .ok_or_else(|| failure("fresh registration/executable differs from reviewed selection"))?;
    let entry = aiw_provider_wsb::capture_entry_relative(root, &selected.relative_path)
        .ok_or_else(|| failure("reviewed executable is outside selected root"))?;
    let (held, manifest) = hold_installed_payload(root)?;
    if !manifest.entries.iter().any(|value| {
        value.kind == PortableContentEntryKind::File
            && value.relative_path == entry
            && value.size_bytes == selected.size_bytes
            && value.sha256.as_deref() == Some(selected.sha256.as_str())
    }) {
        return Err(failure(
            "captured content or selected executable differs from reviewed bounds",
        ));
    }

    let (payload, archive) =
        finish_installed_capture(&held, manifest, root, Path::new(GENERIC_MSI_LOCAL_ROOT))?;
    payload.validate_for_scenario(operation).map_err(failure)?;
    Ok(ReviewedMsiCaptureOutcome {
        discovery,
        captured_payload: payload,
        archive,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Read,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "aiw-msi-payload-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn installed_capture_root_must_be_absent_and_ordinary() {
        let scratch = Scratch::new();
        fs::create_dir(scratch.0.join("Vendor")).unwrap();
        fs::write(scratch.0.join("occupied-file"), b"not a directory").unwrap();
        assert!(Directories::require_absent_descendant(&scratch.0, r"Vendor\NewApp").is_ok());
        assert!(Directories::require_absent_descendant(&scratch.0, r"Missing\App").is_ok());
        assert!(Directories::require_absent_descendant(&scratch.0, "Vendor").is_err());
        assert!(Directories::require_absent_descendant(&scratch.0, r"occupied-file\App").is_err());
    }

    #[test]
    fn installed_capture_streams_only_held_manifest_files_and_empty_directories() {
        let scratch = Scratch::new();
        let source = scratch.0.join("App");
        fs::create_dir(&source).unwrap();
        fs::create_dir(source.join("resources")).unwrap();
        fs::create_dir(source.join("empty")).unwrap();
        fs::write(source.join("selected.exe"), b"synthetic selected bytes").unwrap();
        fs::write(source.join("resources").join("data.bin"), b"payload data").unwrap();
        let held = HeldPortableDirectory::open_installed_payload(&source).unwrap();
        let mut manifest = held.manifest().clone();
        manifest.root_path.clear();
        let (payload, archive) =
            finish_installed_capture(&held, manifest, "Vendor", &scratch.0).unwrap();
        assert_eq!(archive.observation().sha256, payload.archive_sha256);
        held.revalidate().unwrap();
        let mut zip = zip::ZipArchive::new(archive.duplicate_readonly_handle().unwrap()).unwrap();
        assert_eq!(zip.len(), 4);
        assert!(zip.by_name("empty/").unwrap().is_dir());
        let mut bytes = Vec::new();
        zip.by_name("selected.exe")
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"synthetic selected bytes");
        bytes.clear();
        zip.by_name("resources/data.bin")
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"payload data");
    }

    #[test]
    fn installed_capture_archive_bound_rejects_overrun_before_writing() {
        let scratch = Scratch::new();
        let file = File::create_new(scratch.0.join("bound.zip")).unwrap();
        let mut bounded = BoundedArchive(file);
        bounded
            .seek(SeekFrom::Start(MAX_MSI_CAPTURE_ARCHIVE_BYTES - 1))
            .unwrap();
        assert!(bounded.write_all(b"two").is_err());
        assert_eq!(bounded.0.metadata().unwrap().len(), 0);
        assert!(
            bounded
                .seek(SeekFrom::Start(MAX_MSI_CAPTURE_ARCHIVE_BYTES + 1))
                .is_err()
        );
    }
}
