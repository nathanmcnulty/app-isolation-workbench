//! Shared receipt-bound installed payload: one closed captured subtree is not a portable
//! compatibility or installer conversion claim. The ZIP is never extracted by name.
use super::*;
use aiw_probe::{PortableContentEntry, PortableContentEntryKind};
use aiw_provider_wsb::{
    INSTALLED_CAPTURE_ARCHIVE_LEAF, InstalledCapturedPayload, MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES,
    MAX_INSTALLED_CAPTURE_ENTRIES,
};
use std::{
    collections::BTreeMap,
    io::{Read, Seek, SeekFrom, Write},
};

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(rename = "WsbMsiCapturedSource")]
pub struct WsbInstalledPayloadSource {
    pub source_path: String,
    pub manifest_sha256: String,
    pub entrypoint_relative_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoint_architecture: Option<aiw_schema::ApplicationArchitecture>,
    pub source_run_id: String,
    pub source_receipt_sha256: String,
    pub source_evidence_root_hash: String,
    pub entry_count: usize,
    pub total_size_bytes: u64,
}

pub(crate) fn rejected(detail: impl std::fmt::Display) -> RunnerError {
    RunnerError::Receipt(format!("captured payload: {detail}"))
}

/// The guest writes a bounded, single-disk ZIP32 without an archive comment.
/// Check its fixed EOF record before asking the library to allocate an index.
/// Require its first central header at the exact declared start and the
/// directory to abut the footer, preventing fallback to another EOCD.
fn check_zip32_footer<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    expected_count: usize,
) -> Result<(), RunnerError> {
    const FOOTER_LEN: u64 = 22;
    let footer_start = len
        .checked_sub(FOOTER_LEN)
        .ok_or_else(|| rejected("archive ZIP32 footer is missing"))?;
    reader
        .seek(SeekFrom::Start(footer_start))
        .map_err(rejected)?;
    let mut footer = [0_u8; FOOTER_LEN as usize];
    reader.read_exact(&mut footer).map_err(rejected)?;
    let count = usize::from(u16::from_le_bytes([footer[10], footer[11]]));
    let directory_size = u64::from(u32::from_le_bytes(footer[12..16].try_into().unwrap()));
    let directory_start = u64::from(u32::from_le_bytes(footer[16..20].try_into().unwrap()));
    if footer[..4] != *b"PK\x05\x06"
        || footer[4..8] != [0; 4]
        || footer[8..10] != footer[10..12]
        || footer[20..22] != [0; 2]
        || count == 0
        || count != expected_count
        || count > MAX_INSTALLED_CAPTURE_ENTRIES
        || directory_size < 46 * count as u64
        || directory_start.checked_add(directory_size) != Some(footer_start)
    {
        return Err(rejected("archive ZIP32 footer count or extent differs"));
    }
    reader
        .seek(SeekFrom::Start(directory_start))
        .map_err(rejected)?;
    let mut first_header = [0_u8; 4];
    reader.read_exact(&mut first_header).map_err(rejected)?;
    if first_header != *b"PK\x01\x02" {
        return Err(rejected(
            "archive ZIP32 central directory is absent at the declared offset",
        ));
    }
    Ok(())
}

fn inspect_archive<R: Read + Seek>(
    mut reader: R,
    payload: &InstalledCapturedPayload,
) -> Result<(zip::ZipArchive<R>, BTreeMap<String, usize>), RunnerError> {
    payload.validate().map_err(rejected)?;
    let len = reader.seek(SeekFrom::End(0)).map_err(rejected)?;
    if len != payload.archive_size_bytes || len > MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES {
        return Err(rejected("archive length differs"));
    }
    reader.seek(SeekFrom::Start(0)).map_err(rejected)?;
    let mut digest = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = reader.read(&mut buf).map_err(rejected)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| rejected("archive size overflow"))?;
        if total > len {
            return Err(rejected("archive changed while measured"));
        }
        digest.update(&buf[..count]);
    }
    if total != len || hex::encode(digest.finalize()) != payload.archive_sha256 {
        return Err(rejected("archive digest differs"));
    }
    check_zip32_footer(&mut reader, len, payload.manifest.entries.len())?;
    reader.seek(SeekFrom::Start(0)).map_err(rejected)?;
    let config = zip::read::Config {
        archive_offset: zip::read::ArchiveOffset::Known(0),
    };
    let mut archive = zip::ZipArchive::with_config(config, reader).map_err(rejected)?;
    if archive.len() != payload.manifest.entries.len()
        || archive.len() > MAX_INSTALLED_CAPTURE_ENTRIES
        || archive.has_duplicate_names()
        || archive.offset() != 0
        || !archive.comment().is_empty()
    {
        return Err(rejected("archive roster, prefix or comment differs"));
    }
    archive.validate_header_consistency().map_err(rejected)?;
    let expected = payload
        .manifest
        .entries
        .iter()
        .map(|entry| {
            let name = if entry.kind == PortableContentEntryKind::Directory {
                format!("{}/", entry.relative_path)
            } else {
                entry.relative_path.clone()
            };
            (name, entry)
        })
        .collect::<BTreeMap<_, _>>();
    let mut indexed = BTreeMap::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(rejected)?;
        let name = entry.name().map_err(rejected)?.into_owned();
        let fact = expected
            .get(&name)
            .ok_or_else(|| rejected("unexpected archive entry"))?;
        let directory = fact.kind == PortableContentEntryKind::Directory;
        let expected_type = if directory { 0o040000 } else { 0o100000 };
        if entry.name_raw() != name.as_bytes()
            || entry.encrypted()
            || entry.is_dir() != directory
            || entry.size() != fact.size_bytes
            || entry.compressed_size() > len
            || !matches!(
                entry.compression(),
                zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
            )
            || entry.unix_mode().is_some_and(|mode| {
                !matches!(mode & 0o170000, 0) && mode & 0o170000 != expected_type
            })
            || indexed.insert(fact.relative_path.clone(), index).is_some()
        {
            return Err(rejected(
                "archive entry type, extent, encoding or duplicate differs",
            ));
        }
    }
    if indexed.len() != expected.len() {
        return Err(rejected("archive inventory is incomplete"));
    }
    Ok((archive, indexed))
}

fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    expected: &PortableContentEntry,
) -> Result<(), RunnerError> {
    let mut total = 0_u64;
    let mut hash = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buf).map_err(rejected)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| rejected("entry extent overflow"))?;
        if total > expected.size_bytes {
            return Err(rejected("entry exceeds reviewed extent"));
        }
        hash.update(&buf[..count]);
        writer.write_all(&buf[..count]).map_err(rejected)?;
    }
    if total != expected.size_bytes
        || match expected.kind {
            PortableContentEntryKind::File => {
                expected.sha256.as_deref() != Some(hex::encode(hash.finalize()).as_str())
            }
            PortableContentEntryKind::Directory => total != 0 || expected.sha256.is_some(),
        }
    {
        return Err(rejected("entry bytes differ from captured manifest"));
    }
    Ok(())
}

fn verify_archive_entries<R: Read + Seek>(
    reader: R,
    payload: &InstalledCapturedPayload,
    mut observe_entry: impl FnMut(
        &mut zip::ZipArchive<R>,
        usize,
        &PortableContentEntry,
    ) -> Result<(), RunnerError>,
) -> Result<(), RunnerError> {
    let (mut archive, indexed) = inspect_archive(reader, payload)?;
    for entry in &payload.manifest.entries {
        let index = *indexed
            .get(&entry.relative_path)
            .ok_or_else(|| rejected("entry absent"))?;
        copy_exact(
            &mut archive.by_index(index).map_err(rejected)?,
            &mut std::io::sink(),
            entry,
        )?;
        observe_entry(&mut archive, index, entry)?;
    }
    Ok(())
}

fn verify_archive<R: Read + Seek>(
    reader: R,
    payload: &InstalledCapturedPayload,
) -> Result<(), RunnerError> {
    verify_archive_entries(reader, payload, |_, _, _| Ok(()))
}

/// For the new x86-root capture, independently measure the complete eligible
/// PE roster from the exact verified archive entries, not from suffix, scope,
/// or the installer architecture. Read just the shared bounded header per file;
/// all members still receive the existing full content/manifest check.
#[cfg(windows)]
fn verify_archive_with_candidates<R: Read + Seek>(
    reader: R,
    payload: &InstalledCapturedPayload,
    candidates: &[aiw_provider_wsb::exe_install_capture::InstalledExeCandidate],
) -> Result<(), RunnerError> {
    let mut measured = Vec::new();
    verify_archive_entries(reader, payload, |archive, index, fact| {
        if fact.kind != PortableContentEntryKind::File
            || !Path::new(&fact.relative_path)
                .extension()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.eq_ignore_ascii_case("exe"))
        {
            return Ok(());
        }
        let mut header = vec![0; fact.size_bytes.min(128 * 1024) as usize];
        archive
            .by_index(index)
            .map_err(rejected)?
            .read_exact(&mut header)
            .map_err(rejected)?;
        if let Ok(architecture) =
            aiw_windows_platform::execution_architecture(&header, fact.size_bytes)
        {
            measured.push(
                aiw_provider_wsb::exe_install_capture::InstalledExeCandidate {
                    relative_path: fact.relative_path.clone(),
                    sha256: fact
                        .sha256
                        .clone()
                        .ok_or_else(|| rejected("entry digest missing"))?,
                    size_bytes: fact.size_bytes,
                    architecture,
                },
            );
        }
        Ok(())
    })?;
    measured.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    if measured != candidates {
        return Err(rejected(
            "independently measured executable architecture roster differs",
        ));
    }
    Ok(())
}
#[cfg(windows)]
pub(crate) fn verify_output_with_candidates(
    output: &Path,
    payload: &InstalledCapturedPayload,
    candidates: &[aiw_provider_wsb::exe_install_capture::InstalledExeCandidate],
) -> Result<(), RunnerError> {
    use std::os::windows::fs::OpenOptionsExt;
    let path = output.join(INSTALLED_CAPTURE_ARCHIVE_LEAF);
    ensure_ordinary_file(&path)?;
    verify_archive_with_candidates(
        OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .map_err(rejected)?,
        payload,
        candidates,
    )
}
pub(crate) fn verify_output(
    output: &Path,
    payload: &InstalledCapturedPayload,
) -> Result<(), RunnerError> {
    let path = output.join(INSTALLED_CAPTURE_ARCHIVE_LEAF);
    ensure_ordinary_file(&path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    verify_archive(options.open(path).map_err(rejected)?, payload)
}

#[cfg(windows)]
pub(crate) fn hold_capture_output(
    output: &Path,
) -> Result<Vec<aiw_windows_platform::HeldApplicationFile>, RunnerError> {
    let mut files = hold_capture_result(output)?;
    hold_capture_archive(output, &mut files)?;
    Ok(files)
}

#[cfg(windows)]
pub(crate) fn hold_capture_result(
    output: &Path,
) -> Result<Vec<aiw_windows_platform::HeldApplicationFile>, RunnerError> {
    use aiw_provider_wsb::{
        MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES, MAX_INSTALLED_CAPTURE_RESULT_BYTES,
    };
    [
        ("completion.json", 1024 * 1024),
        ("scenario-result.json", MAX_INSTALLED_CAPTURE_RESULT_BYTES),
        ("evidence.jsonl", MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES),
    ]
    .into_iter()
    .map(|(leaf, bound)| {
        aiw_windows_platform::HeldApplicationFile::open_bounded(&output.join(leaf), bound)
            .map_err(|_| RunnerError::Drift)
    })
    .collect()
}

#[cfg(windows)]
pub(crate) fn hold_capture_archive(
    output: &Path,
    files: &mut Vec<aiw_windows_platform::HeldApplicationFile>,
) -> Result<(), RunnerError> {
    files.push(
        aiw_windows_platform::HeldApplicationFile::open_bounded(
            &output.join(INSTALLED_CAPTURE_ARCHIVE_LEAF),
            MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES,
        )
        .map_err(|_| RunnerError::Drift)?,
    );
    Ok(())
}

#[cfg(windows)]
pub(crate) fn held_capture_archive_reader(
    archive: &aiw_windows_platform::HeldApplicationFile,
    output: &Path,
    expected_volume_serial: &str,
    payload: &InstalledCapturedPayload,
) -> Result<std::fs::File, RunnerError> {
    let observed = archive.observation();
    let path = Path::new(&observed.identity.final_path);
    if path.file_name().and_then(|leaf| leaf.to_str()) != Some(INSTALLED_CAPTURE_ARCHIVE_LEAF)
        || path
            .parent()
            .is_none_or(|parent| !same_windows_path(parent, output))
        || !same_windows_path(&observed.canonical_path, path)
        || observed.identity.volume_serial_number != expected_volume_serial
        || observed.link_count != 1
        || !observed.only_unnamed_data_stream
        || observed.sha256 != payload.archive_sha256
        || observed.size_bytes != payload.archive_size_bytes
    {
        return Err(rejected(
            "held archive differs from the exact committed capture",
        ));
    }
    archive.duplicate_readonly_handle().map_err(rejected)
}
/// Materialize only the verified committed capture, using the existing relative
/// protected child operations and the ordinary portable-intake custody policy.
/// The caller retains the original receipt-bound archive handle.
#[cfg(windows)]
pub(crate) fn materialize_capture<R: Read + Seek>(
    reader: R,
    payload: &InstalledCapturedPayload,
    original_root: &Path,
    destination_parent: &Path,
    destination_leaf: &str,
) -> Result<aiw_windows_platform::HeldPortableDirectory, RunnerError> {
    use aiw_windows_platform::{
        CreatedWorkspaceDirectory, HeldPortableDirectory, hold_fixed_output_parent,
    };
    let (mut archive, indexed) = inspect_archive(reader, payload)?;
    if destination_leaf.is_empty() || destination_leaf.contains(['\\', '/', ':']) {
        return Err(rejected("choose an ordinary new destination leaf"));
    }
    let parent =
        hold_fixed_output_parent(&destination_parent.join(destination_leaf)).map_err(rejected)?;
    let compare = |path: &Path| -> Result<String, RunnerError> {
        let text = path.to_str().ok_or(RunnerError::Drift)?;
        Ok(text
            .strip_prefix(r"\\?\")
            .unwrap_or(text)
            .trim_end_matches('\\')
            .to_lowercase())
    };
    let original = compare(original_root)?;
    let target = compare(parent.output())?;
    if target == original || target.starts_with(&(original + "\\")) {
        return Err(rejected(
            "choose a new source directory outside the assessment workspace",
        ));
    }
    // One fresh, protected literal directory, then only relative child creates.
    let destination =
        CreatedWorkspaceDirectory::create_protected(parent.parent(), destination_leaf)
            .map_err(rejected)?;
    let owned_path = destination.final_path().to_owned();
    let owned_identity = destination.identity().clone();
    let result = (|| {
        let mut directories = BTreeMap::from([(String::new(), destination)]);
        for fact in &payload.manifest.entries {
            let (prefix, leaf) = fact
                .relative_path
                .rsplit_once('/')
                .unwrap_or(("", fact.relative_path.as_str()));
            let directory = directories
                .get(prefix)
                .ok_or_else(|| rejected("captured parent absent"))?;
            let mut entry = archive
                .by_index(
                    *indexed
                        .get(&fact.relative_path)
                        .ok_or_else(|| rejected("entry absent"))?,
                )
                .map_err(rejected)?;
            if fact.kind == PortableContentEntryKind::Directory {
                copy_exact(&mut entry, &mut std::io::sink(), fact)?;
                let child = directory
                    .create_portable_payload_directory(leaf)
                    .map_err(rejected)?;
                directories.insert(fact.relative_path.clone(), child);
            } else {
                let mut file = directory
                    .create_portable_payload_file(leaf)
                    .map_err(rejected)?;
                copy_exact(&mut entry, file.as_file_mut(), fact)?;
                file.as_file_mut().sync_all().map_err(rejected)?;
                file.revalidate().map_err(rejected)?;
            }
        }
        for directory in directories.values() {
            directory.revalidate().map_err(rejected)?;
        }
        drop(directories);
        // Reuse existing portable source custody to independently remeasure the
        // extracted tree, excluding streams/reparse/aliases and extra entries.
        let source = HeldPortableDirectory::open(&owned_path).map_err(rejected)?;
        let manifest = source.manifest();
        if source.authority().root_identity != owned_identity
            || manifest.entries != payload.manifest.entries
            || manifest.total_size_bytes != payload.manifest.total_size_bytes
            || manifest.manifest_sha256 != payload.manifest.manifest_sha256
        {
            return Err(RunnerError::Drift);
        }
        source.revalidate().map_err(rejected)?;
        parent.revalidate().map_err(rejected)?;
        Ok(source)
    })();
    result.map_err(|error: RunnerError| {
        rejected(format!(
            "export incomplete in newly created {}: {error}",
            owned_path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aiw_probe::{PORTABLE_MANIFEST_SCHEMA, PortableContentManifest};
    use std::io::Cursor;
    use zip::{ZipWriter, write::SimpleFileOptions};
    fn file(path: &str, bytes: &[u8]) -> PortableContentEntry {
        PortableContentEntry {
            relative_path: path.into(),
            kind: PortableContentEntryKind::File,
            size_bytes: bytes.len() as u64,
            sha256: Some(hex::encode(Sha256::digest(bytes))),
        }
    }
    fn directory(path: &str) -> PortableContentEntry {
        PortableContentEntry {
            relative_path: path.into(),
            kind: PortableContentEntryKind::Directory,
            size_bytes: 0,
            sha256: None,
        }
    }
    fn archive(files: &[(&str, &[u8])], include_directory: bool) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        if include_directory {
            writer.add_directory("bin/", opts).unwrap();
        }
        for (name, bytes) in files {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }
    fn payload(bytes: &[u8], mut entries: Vec<PortableContentEntry>) -> InstalledCapturedPayload {
        entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        InstalledCapturedPayload {
            root_relative_path: "Vendor".into(),
            manifest: PortableContentManifest {
                schema_version: PORTABLE_MANIFEST_SCHEMA.into(),
                root_path: String::new(),
                manifest_sha256: aiw_provider_wsb::assessment::assessment_manifest_sha256(&entries),
                total_size_bytes: entries.iter().map(|e| e.size_bytes).sum(),
                entries,
            },
            archive_sha256: hex::encode(Sha256::digest(bytes)),
            archive_size_bytes: bytes.len() as u64,
        }
    }
    #[test]
    fn capture_zip_streams_exact_closed_manifest_and_refuses_changed_bytes_or_roster() {
        let bytes = archive(&[("bin/tool.exe", b"abc")], true);
        let entries = vec![directory("bin"), file("bin/tool.exe", b"abc")];
        verify_archive(Cursor::new(&bytes), &payload(&bytes, entries.clone())).unwrap();
        for altered in [
            archive(&[("bin/tool.exe", b"xyz")], true),
            archive(&[("bin/tool.exe", b"abc"), ("bin/extra.exe", b"x")], true),
            archive(&[("bin/tool.exe", b"abc")], false),
            archive(&[("bin/Tool.exe", b"abc")], true),
            archive(&[("bin/tool.exe", b"abcd")], true),
        ] {
            // Rebind exact outer archive bytes so each refusal tests the roster
            // or individual payload verification, not just the outer hash.
            assert!(
                verify_archive(Cursor::new(&altered), &payload(&altered, entries.clone())).is_err()
            );
        }
        let mut wrong = payload(&bytes, entries);
        wrong.archive_sha256 = "0".repeat(64);
        assert!(verify_archive(Cursor::new(&bytes), &wrong).is_err());
    }
    #[test]
    #[cfg(windows)]
    fn x86_capture_zip_remeasures_complete_mixed_architecture_roster() {
        use aiw_provider_wsb::exe_install_capture::InstalledExeCandidate;
        use aiw_schema::ApplicationArchitecture;
        fn pe(machine: u16, magic: u16, optional: u16, characteristics: u16) -> Vec<u8> {
            let mut bytes = vec![0; 512];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
            bytes[128..132].copy_from_slice(b"PE\0\0");
            bytes[132..134].copy_from_slice(&machine.to_le_bytes());
            bytes[148..150].copy_from_slice(&optional.to_le_bytes());
            bytes[150..152].copy_from_slice(&characteristics.to_le_bytes());
            bytes[152..154].copy_from_slice(&magic.to_le_bytes());
            bytes
        }
        let x86 = pe(0x014c, 0x10b, 224, 0x0102);
        let x64 = pe(0x8664, 0x20b, 240, 0x0022);
        let bytes = archive(
            &[("a.exe", &x86), ("b.exe", &x64), ("other.exe", b"inert")],
            false,
        );
        let facts = vec![
            file("a.exe", &x86),
            file("b.exe", &x64),
            file("other.exe", b"inert"),
        ];
        let captured = payload(&bytes, facts.clone());
        let mut candidates: Vec<_> = facts[..2]
            .iter()
            .zip([ApplicationArchitecture::X86, ApplicationArchitecture::X64])
            .map(|(fact, architecture)| InstalledExeCandidate {
                relative_path: fact.relative_path.clone(),
                sha256: fact.sha256.clone().unwrap(),
                size_bytes: fact.size_bytes,
                architecture,
            })
            .collect();
        verify_archive_with_candidates(Cursor::new(&bytes), &captured, &candidates).unwrap();
        candidates[0].architecture = ApplicationArchitecture::X64;
        assert!(
            verify_archive_with_candidates(Cursor::new(&bytes), &captured, &candidates).is_err()
        );
        candidates.remove(0);
        assert!(
            verify_archive_with_candidates(Cursor::new(&bytes), &captured, &candidates).is_err()
        );
    }

    #[test]
    fn capture_zip_refuses_oversized_count_and_malformed_footer_before_indexing() {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for i in 0..=MAX_INSTALLED_CAPTURE_ENTRIES {
            writer.start_file(format!("entry-{i}.exe"), opts).unwrap();
            writer.write_all(b"x").unwrap();
        }
        let oversized = writer.finish().unwrap().into_inner();
        let expected = vec![file("entry-0.exe", b"x")];
        let error =
            verify_archive(Cursor::new(&oversized), &payload(&oversized, expected)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("archive ZIP32 footer count or extent differs")
        );

        let bytes = archive(&[("tool.exe", b"abc")], false);
        let footer = bytes.len() - 22;
        let central_start =
            u32::from_le_bytes(bytes[footer + 16..footer + 20].try_into().unwrap()) as usize;
        let expected = vec![file("tool.exe", b"abc")];
        for (offset, replacement) in [
            (footer + 4, 1),     // multi-disk
            (footer + 8, 0),     // mismatched disk count
            (footer + 10, 0xff), // wrong count
            (footer + 12, 0),    // central extent differs
            (footer + 20, 1),    // comment declared at exact EOF
            (central_start, 0),  // forbid fallback when first central header missing
        ] {
            let mut malformed = bytes.clone();
            assert_ne!(malformed[offset], replacement);
            malformed[offset] = replacement;
            let error = verify_archive(
                Cursor::new(&malformed),
                &payload(&malformed, expected.clone()),
            )
            .unwrap_err();
            assert!(error.to_string().contains("archive ZIP32"), "{error}");
        }
        let mut trailing = bytes;
        trailing.extend_from_slice(b"not a footer");
        let error =
            verify_archive(Cursor::new(&trailing), &payload(&trailing, expected)).unwrap_err();
        assert!(error.to_string().contains("archive ZIP32"));
    }

    #[test]
    fn capture_zip_refuses_duplicate_central_entries_and_links_before_materialization() {
        let mut duplicate = archive(&[("bin/tool.exe", b"abc"), ("bin/evil.exe", b"abc")], true);
        let original = b"bin/evil.exe";
        let replacement = b"bin/tool.exe";
        let mut changed = 0;
        for i in 0..=duplicate.len() - original.len() {
            if &duplicate[i..i + original.len()] == original {
                duplicate[i..i + original.len()].copy_from_slice(replacement);
                changed += 1;
            }
        }
        assert_eq!(changed, 2);
        let expected = payload(
            &duplicate,
            vec![
                directory("bin"),
                file("bin/tool.exe", b"abc"),
                file("bin/evil.exe", b"abc"),
            ],
        );
        assert!(verify_archive(Cursor::new(&duplicate), &expected).is_err());
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        writer.add_directory("bin/", opts).unwrap();
        writer.add_symlink("bin/tool.exe", "abc", opts).unwrap();
        let link = writer.finish().unwrap().into_inner();
        assert!(
            verify_archive(
                Cursor::new(&link),
                &payload(&link, vec![directory("bin"), file("bin/tool.exe", b"abc")])
            )
            .is_err()
        );
    }
}

#[cfg(all(test, windows))]
mod native_materialization_tests {
    use super::*;
    use aiw_probe::{PORTABLE_MANIFEST_SCHEMA, PortableContentManifest};
    use std::io::Cursor;
    use zip::{ZipWriter, write::SimpleFileOptions};
    struct OwnedTestRoot(PathBuf);
    impl Drop for OwnedTestRoot {
        fn drop(&mut self) {
            // Unique directory created by this test below the test-binary parent.
            if self
                .0
                .canonicalize()
                .is_ok_and(|actual| same_windows_path(actual, &self.0))
            {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }
    #[test]
    fn captured_zip_materializes_protected_fresh_source_and_refuses_existing_or_run_internal_destination()
     {
        let parent = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_owned();
        let parent_text = parent.to_string_lossy();
        let parent = PathBuf::from(parent_text.strip_prefix(r"\\?\").unwrap_or(&parent_text));
        let unique = format!(
            "aiw-capture-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = OwnedTestRoot(parent.join(unique));
        fs::create_dir(&root.0).unwrap();
        let original = root.0.join("completed-run");
        fs::create_dir(&original).unwrap();
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        writer.add_directory("bin/", opts).unwrap();
        writer.start_file("bin/tool.exe", opts).unwrap();
        writer.write_all(b"abc").unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let entries = vec![
            PortableContentEntry {
                relative_path: "bin".into(),
                kind: PortableContentEntryKind::Directory,
                size_bytes: 0,
                sha256: None,
            },
            PortableContentEntry {
                relative_path: "bin/tool.exe".into(),
                kind: PortableContentEntryKind::File,
                size_bytes: 3,
                sha256: Some(hex::encode(Sha256::digest(b"abc"))),
            },
        ];
        let payload = InstalledCapturedPayload {
            root_relative_path: "Vendor".into(),
            manifest: PortableContentManifest {
                schema_version: PORTABLE_MANIFEST_SCHEMA.into(),
                root_path: String::new(),
                manifest_sha256: aiw_provider_wsb::assessment::assessment_manifest_sha256(&entries),
                total_size_bytes: 3,
                entries,
            },
            archive_sha256: hex::encode(Sha256::digest(&bytes)),
            archive_size_bytes: bytes.len() as u64,
        };
        verify_archive(Cursor::new(&bytes), &payload).unwrap();
        let captured_archive = original.join(INSTALLED_CAPTURE_ARCHIVE_LEAF);
        fs::write(&captured_archive, &bytes).unwrap();
        let held = aiw_windows_platform::HeldApplicationFile::open_bounded(
            &captured_archive,
            MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES,
        )
        .unwrap();
        let volume = held.observation().identity.volume_serial_number.clone();
        assert!(held_capture_archive_reader(&held, &root.0, &volume, &payload).is_err());
        assert!(
            held_capture_archive_reader(&held, &original, "different-volume", &payload).is_err()
        );
        let mut wrong_payload = payload.clone();
        wrong_payload.archive_sha256 = "0".repeat(64);
        assert!(held_capture_archive_reader(&held, &original, &volume, &wrong_payload).is_err());
        let reader = held_capture_archive_reader(&held, &original, &volume, &payload).unwrap();
        assert!(
            OpenOptions::new()
                .write(true)
                .open(&captured_archive)
                .is_err()
        );
        let source =
            materialize_capture(reader, &payload, &original, &root.0, "fresh-source").unwrap();
        assert_eq!(source.manifest().entries, payload.manifest.entries);
        assert_eq!(
            source.manifest().manifest_sha256,
            payload.manifest.manifest_sha256
        );
        assert_eq!(
            fs::read(root.0.join("fresh-source/bin/tool.exe")).unwrap(),
            b"abc"
        );
        source.revalidate().unwrap();
        drop(source);
        held.revalidate().unwrap();
        drop(held);
        assert!(
            materialize_capture(
                Cursor::new(&bytes),
                &payload,
                &original,
                &root.0,
                "fresh-source"
            )
            .is_err()
        );
        assert_eq!(
            fs::read(root.0.join("fresh-source/bin/tool.exe")).unwrap(),
            b"abc"
        );
        assert!(
            materialize_capture(
                Cursor::new(&bytes),
                &payload,
                &original,
                &original,
                "forbidden"
            )
            .is_err()
        );
        assert!(!original.join("forbidden").exists());
    }
}
