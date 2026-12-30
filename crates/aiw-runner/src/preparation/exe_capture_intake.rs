//! Installer-only protected intake and separate one-file Sandbox staging.
//! Download metadata remains in the existing verified import, not in the guest
//! mapping. Neither the original file nor standalone-EXE policy is changed.
use super::*;
use aiw_probe::ApplicationFileImportReceipt;
#[cfg(windows)]
use aiw_probe::ApplicationInspectionKind;
use aiw_provider_wsb::assessment::ASSESSMENT_EXE_LEAF;
use aiw_provider_wsb::exe_install_capture::MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES;

pub const EXE_CAPTURE_STAGED_DIRECTORY: &str = "installer-app";

/// The approval binds the measured original intake receipt and these exact
/// new, separate ordinary directory/file identities.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsbExeCaptureStagedPayload {
    pub directory: WindowsFileIdentity,
    pub file: WindowsFileIdentity,
}

impl WsbExeCaptureStagedPayload {
    pub(super) fn validate(
        &self,
        workspace: &WorkspaceBindingEvidence,
        receipt: &ApplicationFileImportReceipt,
    ) -> Result<(), WsbPreparationError> {
        validate_original_scope(workspace, receipt)?;
        let directory = format!(
            r"{}\{}",
            normalized_windows_path(&workspace.root.final_path),
            EXE_CAPTURE_STAGED_DIRECTORY
        );
        if normalized_windows_path(&self.directory.final_path) != directory
            || normalized_windows_path(&self.file.final_path)
                != format!(r"{directory}\{ASSESSMENT_EXE_LEAF}")
            || self.directory.volume_serial_number != workspace.root.volume_serial_number
            || self.file.volume_serial_number != workspace.root.volume_serial_number
            || self.directory.file_id.len() != 32
            || self.file.file_id.len() != 32
            || !self
                .directory
                .file_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || !self
                .file
                .file_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.directory.file_id == workspace.root.file_id
            || self.directory.file_id == receipt.source_directory.file_id
            || self.file.file_id == receipt.payload.file_id
            || self.directory.file_id == self.file.file_id
        {
            return Err(WsbPreparationError::Contract(
                "staged installer directory or payload differs from protected capture".into(),
            ));
        }
        Ok(())
    }
}

fn validate_original_scope(
    workspace: &WorkspaceBindingEvidence,
    receipt: &ApplicationFileImportReceipt,
) -> Result<(), WsbPreparationError> {
    if !(1..=MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES).contains(&receipt.size_bytes) {
        return Err(WsbPreparationError::Contract(
            "installer intake size exceeds reviewed capture policy".into(),
        ));
    }
    let intake = application_assessment::AssessmentIntakeReceipt::Exe(Box::new(receipt.clone()));
    let manifest =
        aiw_provider_wsb::assessment::assessment_exe_manifest(&receipt.sha256, receipt.size_bytes);
    application_assessment::validate_intake_with_download_policy(
        &intake,
        &intake
            .wire_sha256()
            .map_err(|error| WsbPreparationError::Contract(error.to_string()))?,
        workspace,
        true,
        &manifest.manifest_sha256,
        &manifest.entries,
        manifest.total_size_bytes,
        true,
    )
}

#[cfg(windows)]
fn native_error(error: impl std::fmt::Display) -> WsbPreparationError {
    WsbPreparationError::Contract(error.to_string())
}

/// An explicit installer-only inspection. Hold the root-to-leaf ordinary
/// namespace before opening the default stream and allowlisted metadata; bind
/// the two handles to the same native file before returning immutable bytes.
/// Releasing the path-only lease avoids blocking a later sibling workspace
/// create. The returned file and metadata handles remain held and revalidated.
#[cfg(windows)]
pub fn hold_exe_install_capture_source(
    path: &Path,
) -> Result<aiw_windows_platform::HeldApplicationFile, WsbPreparationError> {
    use aiw_windows_platform::{HeldApplicationFile, hold_existing_fixed_file};
    use std::path::{Component, Prefix};

    // The native desktop picker supplies the held canonical local DOS spelling
    // (normally verbatim). Admit only that exact verbatim disk prefix, then
    // use the existing ordinary raw-component/fixed-volume walker as before.
    // Never normalize a network, device, traversal or trailing-dot/space name.
    let path = match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(_) => path,
            Prefix::VerbatimDisk(_) => {
                let ordinary = path
                    .to_str()
                    .and_then(|text| text.strip_prefix(r"\\?\"))
                    .ok_or_else(|| {
                        WsbPreparationError::Contract("invalid canonical DOS installer path".into())
                    })?;
                Path::new(ordinary)
            }
            _ => {
                return Err(WsbPreparationError::Contract(
                    "choose an installer on a local DOS drive".into(),
                ));
            }
        },
        _ => {
            return Err(WsbPreparationError::Contract(
                "choose an installer on a local DOS drive".into(),
            ));
        }
    };
    let location = hold_existing_fixed_file(path).map_err(native_error)?;
    let held = HeldApplicationFile::open_bounded_with_download_metadata(
        location.path(),
        MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES,
    )
    .map_err(native_error)?;
    let observed = held.observation();
    if !Path::new(&observed.canonical_path)
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("exe"))
        || !(1..=MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES).contains(&observed.size_bytes)
        || observed.link_count != 1
        || observed.identity != location.identity().map_err(native_error)?
    {
        return Err(WsbPreparationError::Contract(
            "choose one bounded ordinary local .exe installer".into(),
        ));
    }
    held.revalidate().map_err(native_error)?;
    location.revalidate().map_err(native_error)?;
    Ok(held)
}

#[cfg(windows)]
pub(super) fn import_installer(
    workspace: &aiw_windows_platform::HeldRunWorkspace,
    source: &aiw_windows_platform::HeldApplicationFile,
) -> Result<ApplicationFileImportReceipt, WsbPreparationError> {
    aiw_windows_platform::import_application_file_with_metadata(
        workspace.root_path(),
        application_assessment::APPLICATION_INTAKE_LEAF,
        ApplicationInspectionKind::Exe,
        source,
        true,
    )
    .map_err(native_error)
}

/// Stage only the measured payload from the independently verified protected
/// import. Any archived Zone.Identifier/SmartScreen files remain host-only.
#[cfg(windows)]
pub(super) fn stage_installer(
    workspace: &aiw_windows_platform::HeldRunWorkspace,
    receipt: &ApplicationFileImportReceipt,
) -> Result<(WsbExeCaptureStagedPayload, HeldExeCaptureIntake), WsbPreparationError> {
    validate_original_scope(workspace.evidence(), receipt)?;
    let mut intake = aiw_windows_platform::open_verified_application_file_import(receipt)
        .map_err(native_error)?;
    let directory = workspace
        .create_root_directory_new(EXE_CAPTURE_STAGED_DIRECTORY)
        .map_err(native_error)?;
    let file = directory
        .create_file_new(ASSESSMENT_EXE_LEAF)
        .map_err(native_error)?;
    let file = intake.copy_to(file).map_err(native_error)?;
    let staged = WsbExeCaptureStagedPayload {
        directory: directory.identity().clone(),
        file: file.identity().clone(),
    };
    staged.validate(workspace.evidence(), receipt)?;
    drop(file);
    drop(directory);
    let held = HeldExeCaptureIntake::open_with_import(workspace, receipt, &staged, intake)?;
    Ok((staged, held))
}

#[cfg(windows)]
pub(crate) struct HeldExeCaptureIntake {
    original: aiw_windows_platform::HeldVerifiedApplicationFileImport,
    directory: aiw_windows_platform::BoundWorkspaceDirectory,
    file: aiw_windows_platform::BoundWorkspaceFile,
    observed: aiw_windows_platform::HeldApplicationFile,
    staged: WsbExeCaptureStagedPayload,
    expected_sha256: String,
    expected_size_bytes: u64,
}

#[cfg(windows)]
impl HeldExeCaptureIntake {
    pub(crate) fn open(
        workspace: &aiw_windows_platform::HeldRunWorkspace,
        receipt: &ApplicationFileImportReceipt,
        staged: &WsbExeCaptureStagedPayload,
    ) -> Result<Self, WsbPreparationError> {
        let original = aiw_windows_platform::open_verified_application_file_import(receipt)
            .map_err(native_error)?;
        Self::open_with_import(workspace, receipt, staged, original)
    }

    fn open_with_import(
        workspace: &aiw_windows_platform::HeldRunWorkspace,
        receipt: &ApplicationFileImportReceipt,
        staged: &WsbExeCaptureStagedPayload,
        original: aiw_windows_platform::HeldVerifiedApplicationFileImport,
    ) -> Result<Self, WsbPreparationError> {
        use aiw_windows_platform::{HeldApplicationFile, WorkspaceAclPolicy};
        staged.validate(workspace.evidence(), receipt)?;
        let directory = workspace
            .reopen_root_directory(EXE_CAPTURE_STAGED_DIRECTORY, WorkspaceAclPolicy::Protected)
            .map_err(native_error)?;
        let file = directory
            .reopen_file_readonly(ASSESSMENT_EXE_LEAF)
            .map_err(native_error)?;
        let observed = HeldApplicationFile::open_bounded(
            file.final_path(),
            MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES,
        )
        .map_err(native_error)?;
        let held = Self {
            original,
            directory,
            file,
            observed,
            staged: staged.clone(),
            expected_sha256: receipt.sha256.clone(),
            expected_size_bytes: receipt.size_bytes,
        };
        held.revalidate()?;
        Ok(held)
    }

    pub(crate) fn verify_execution_architecture(
        &self,
        expected: aiw_schema::ApplicationArchitecture,
    ) -> Result<(), WsbPreparationError> {
        self.revalidate()?;
        if self
            .original
            .execution_architecture()
            .map_err(WsbPreparationError::Contract)?
            != expected
            || self
                .observed
                .execution_architecture()
                .map_err(WsbPreparationError::Contract)?
                != expected
        {
            return Err(WsbPreparationError::Contract(
                "Original or staged installer PE architecture differs from reviewed installer."
                    .into(),
            ));
        }
        self.revalidate()
    }
    pub(crate) fn revalidate(&self) -> Result<(), WsbPreparationError> {
        self.original.revalidate().map_err(native_error)?;
        self.directory.revalidate().map_err(native_error)?;
        self.file.revalidate().map_err(native_error)?;
        self.observed.revalidate().map_err(native_error)?;
        let observed = self.observed.observation();
        if self.directory.identity() != &self.staged.directory
            || self.file.identity() != &self.staged.file
            || observed.identity != self.staged.file
            || observed.sha256 != self.expected_sha256
            || observed.size_bytes != self.expected_size_bytes
            || observed.link_count != 1
            || !observed.only_unnamed_data_stream
            || !observed.download_metadata.is_empty()
        {
            return Err(WsbPreparationError::Contract(
                "staged installer identity or bytes drifted".into(),
            ));
        }
        application_assessment::require_exact_names(
            self.directory.final_path(),
            vec![ASSESSMENT_EXE_LEAF.into()],
        )
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use aiw_windows_platform::HeldRunWorkspace;

    #[test]
    fn downloaded_exe_preserves_original_metadata_and_maps_only_ordinary_payload() {
        use std::fs;
        // Use a unique fixture beside the native test binary rather than
        // contending with unrelated native custody tests in shared TEMP.
        let executable = std::env::current_exe().unwrap();
        let path = executable.parent().unwrap().join(format!(
            "aiw-exe-capture-intake-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::create_dir(&path).unwrap();
        let fixture = super::super::tests::TempDir(path);
        let root = fixture.0.canonicalize().unwrap();
        let installer = root.join("downloaded.exe");
        let binary = b"first-party synthetic installer bytes for custody only";
        let zone = b"[ZoneTransfer]\r\nZoneId=3\r\n";
        fs::write(&installer, binary).unwrap();
        let stream = format!("{}:Zone.Identifier", installer.display());
        fs::write(&stream, zone).unwrap();
        assert!(
            aiw_windows_platform::HeldApplicationFile::open_bounded(
                &installer,
                MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES
            )
            .is_err()
        );
        assert!(matches!(
            installer.components().next(),
            Some(std::path::Component::Prefix(prefix))
                if matches!(prefix.kind(), std::path::Prefix::VerbatimDisk(_))
        ));
        let ordinary_installer =
            Path::new(installer.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
        let ordinary_held = hold_exe_install_capture_source(ordinary_installer).unwrap();
        let held = hold_exe_install_capture_source(&installer).unwrap();
        assert_eq!(held.observation(), ordinary_held.observation());
        assert_eq!(held.observation().download_metadata.len(), 1);
        drop(ordinary_held);
        // The exact prefix conversion is not permission to reinterpret other
        // verbatim namespaces or ambiguous path components.
        assert!(
            hold_exe_install_capture_source(Path::new(r"\\?\UNC\unreachable\share\file.exe"))
                .is_err()
        );
        assert!(hold_exe_install_capture_source(Path::new(r"\\.\C:\file.exe")).is_err());
        fs::create_dir(root.join("child")).unwrap();
        // Build the raw spelling, not PathBuf::join on a verbatim path
        // (which can itself normalize ..). The normalized target exists.
        let traversal = format!(r"{}\child\..\downloaded.exe", root.display());
        assert!(hold_exe_install_capture_source(Path::new(&traversal)).is_err());
        let trailing_dot = format!(r"{}\downloaded.exe.", root.display());
        assert!(hold_exe_install_capture_source(Path::new(&trailing_dot)).is_err());
        // A real intermediate junction is not made safe by a local verbatim
        // prefix. Its ordinary target exists; refuse before opening it.
        let child = fixture.0.join("child");
        fs::write(child.join("downloaded.exe"), binary).unwrap();
        let junction = fixture.0.join("redirect");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&child)
            .output()
            .unwrap();
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        let redirected = format!(r"{}\redirect\downloaded.exe", root.display());
        let refused = hold_exe_install_capture_source(Path::new(&redirected)).is_err();
        fs::remove_dir(&junction).unwrap();
        assert!(refused);
        let workspace = HeldRunWorkspace::create(&root, "capture-run").unwrap();
        let receipt = import_installer(&workspace, &held).unwrap();
        // The same ordinary/metadata receipt validator is shared, but only
        // capture's separate staging mode permits a metadata-bearing receipt.
        let intake =
            application_assessment::AssessmentIntakeReceipt::Exe(Box::new(receipt.clone()));
        let pin = intake.wire_sha256().unwrap();
        // This is the exact legacy wire hash; prove the same pin accepts capture.
        assert_eq!(
            pin,
            hex::encode(Sha256::digest(serde_json::to_vec(&intake).unwrap()))
        );
        let manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
            &receipt.sha256,
            receipt.size_bytes,
        );
        assert!(
            application_assessment::validate_intake(
                &intake,
                &pin,
                workspace.evidence(),
                true,
                &manifest.manifest_sha256,
                &manifest.entries,
                manifest.total_size_bytes,
            )
            .is_err()
        );
        application_assessment::validate_intake_with_download_policy(
            &intake,
            &pin,
            workspace.evidence(),
            true,
            &manifest.manifest_sha256,
            &manifest.entries,
            manifest.total_size_bytes,
            true,
        )
        .unwrap();
        validate_original_scope(workspace.evidence(), &receipt).unwrap();
        let archive = receipt.download_metadata_archive.as_ref().unwrap();
        assert_eq!(archive.entries.len(), 1);
        assert_eq!(archive.entries[0].source.name, "Zone.Identifier");
        assert_eq!(
            fs::read(&archive.entries[0].identity.final_path).unwrap(),
            zone
        );
        let (staged, custody) = stage_installer(&workspace, &receipt).unwrap();
        assert_eq!(fs::read(&staged.file.final_path).unwrap(), binary);
        assert_eq!(fs::read(&stream).unwrap(), zone);
        assert_eq!(
            normalized_windows_path(&staged.directory.final_path),
            format!(
                r"{}\{}",
                normalized_windows_path(&workspace.evidence().root.final_path),
                EXE_CAPTURE_STAGED_DIRECTORY
            )
        );
        custody.revalidate().unwrap();
        held.revalidate().unwrap();
        drop(custody);

        // A sidecar or any other extra staged entry is never accepted/mapped.
        let extra = Path::new(&staged.directory.final_path).join("extra.bin");
        fs::write(&extra, b"not approved").unwrap();
        assert!(HeldExeCaptureIntake::open(&workspace, &receipt, &staged).is_err());
        fs::remove_file(&extra).unwrap();
        HeldExeCaptureIntake::open(&workspace, &receipt, &staged).unwrap();

        // Changed archived metadata invalidates the original receipt even
        // though the staged ordinary executable itself still matches.
        fs::write(&archive.entries[0].identity.final_path, b"changed metadata").unwrap();
        assert!(HeldExeCaptureIntake::open(&workspace, &receipt, &staged).is_err());
        assert_eq!(fs::read(&installer).unwrap(), binary);
        assert_eq!(fs::read(&stream).unwrap(), zone);
        // Two separately prepared runs share the test fixture's parent.
        // Release the first run's retained directory-add lease before opening
        // the second source's strict root-to-leaf read custody.
        drop(workspace);
        drop(held);
        // The ordinary capture follows exactly the same separate staging path;
        // do not introduce a separate mapping/profile variant.
        let ordinary = root.join("ordinary.exe");
        fs::write(&ordinary, binary).unwrap();
        let ordinary_source = hold_exe_install_capture_source(&ordinary).unwrap();
        let ordinary_workspace = HeldRunWorkspace::create(&root, "ordinary-capture-run").unwrap();
        let ordinary_receipt = import_installer(&ordinary_workspace, &ordinary_source).unwrap();
        assert!(ordinary_receipt.download_metadata_archive.is_none());
        let ordinary_intake = application_assessment::AssessmentIntakeReceipt::Exe(Box::new(
            ordinary_receipt.clone(),
        ));
        let ordinary_pin = ordinary_intake.wire_sha256().unwrap();
        let ordinary_manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
            &ordinary_receipt.sha256,
            ordinary_receipt.size_bytes,
        );
        application_assessment::validate_intake(
            &ordinary_intake,
            &ordinary_pin,
            ordinary_workspace.evidence(),
            true,
            &ordinary_manifest.manifest_sha256,
            &ordinary_manifest.entries,
            ordinary_manifest.total_size_bytes,
        )
        .unwrap();
        let (ordinary_staged, ordinary_custody) =
            stage_installer(&ordinary_workspace, &ordinary_receipt).unwrap();
        assert_eq!(
            normalized_windows_path(&ordinary_staged.directory.final_path),
            format!(
                r"{}\{}",
                normalized_windows_path(&ordinary_workspace.evidence().root.final_path),
                EXE_CAPTURE_STAGED_DIRECTORY
            )
        );
        ordinary_custody.revalidate().unwrap();
        let unknown = root.join("unknown.exe");
        fs::write(&unknown, binary).unwrap();
        fs::write(format!("{}:unreviewed", unknown.display()), b"not allowed").unwrap();
        assert!(hold_exe_install_capture_source(&unknown).is_err());
    }
}
