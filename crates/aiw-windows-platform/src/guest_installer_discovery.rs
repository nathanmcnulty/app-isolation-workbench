//! Metadata-only discovery within the two fixed machine install anchors.
//! No baseline file contents are read. Only a newly absent-before subtree
//! whose ordinary parent identity was retained in the baseline is eligible
//! for the existing closed held installed-payload/PE measurement.
use crate::{
    exact_dispose::{
        DirectoryEntry, StableFileId, portable_input_directory_entries,
        reject_case_sensitive_directory, stable_id,
    },
    guest_assessment::Directories,
    guest_document::open_relative_directory,
    guest_msi_capture::{
        InstalledCaptureAnchor, hold_installed_payload_at, measured_candidates_for_scope,
    },
};
use aiw_provider_wsb::{
    assessment::safe_assessment_relative_path,
    exe_install_capture::{
        DiscoveredInstallLocation, ExeInstallCaptureScope, InstalledLocationAnchor,
        InstalledLocationRootObservation, InstallerLocationDiscovery,
        MAX_LOCATION_DISCOVERY_CANDIDATES, MAX_LOCATION_DISCOVERY_DEPTH,
        MAX_LOCATION_DISCOVERY_DIRECTORIES, MAX_LOCATION_DISCOVERY_LOCATIONS,
        MAX_LOCATION_DISCOVERY_METADATA_ENTRIES, MAX_LOCATION_DISCOVERY_PHASE_SECONDS,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::Path,
    time::{Duration, Instant},
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

const SNAPSHOT_TIME: Duration = Duration::from_secs(MAX_LOCATION_DISCOVERY_PHASE_SECONDS);
const FORBIDDEN: u32 = FILE_ATTRIBUTE_DEVICE.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_REPARSE_POINT.0;

fn is_dir(entry: &DirectoryEntry) -> bool {
    entry.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
}

fn safe_relative(path: &str) -> bool {
    !path.contains('/') && safe_assessment_relative_path(&path.replace('\\', "/"))
}

fn joined(parent: &str, leaf: &str) -> String {
    if parent.is_empty() {
        leaf.to_owned()
    } else {
        format!("{parent}\\{leaf}")
    }
}

#[derive(Debug)]
struct Budget {
    deadline: Instant,
    directories: usize,
    entries: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            deadline: Instant::now() + SNAPSHOT_TIME,
            directories: 0,
            entries: 0,
        }
    }

    fn time_available(&self) -> bool {
        Instant::now() < self.deadline
    }

    fn begin_listing(&mut self) -> Result<(), &'static str> {
        if !self.time_available()
            || self.directories >= MAX_LOCATION_DISCOVERY_DIRECTORIES
            || self.entries >= MAX_LOCATION_DISCOVERY_METADATA_ENTRIES
        {
            return Err("directory metadata inventory reached its observation budget");
        }
        self.directories += 1;
        Ok(())
    }
}

#[derive(Debug)]
struct Listing {
    id: StableFileId,
    // Include all observed long names (also files) so replacement of an
    // existing file or case-variant is never classified as a new directory.
    entries: BTreeMap<String, DirectoryEntry>,
    // Aliases are occupied names only. Never use an alias as the spelling
    // for a relative open or as a directory to traverse.
    occupied_names: BTreeSet<String>,
}

impl Listing {
    fn absent_name(&self, folded: &str) -> bool {
        !self.occupied_names.contains(folded)
    }
}

fn folded_name(name: &str) -> Result<String, String> {
    // Any unsupported comparison spelling makes this one parent listing
    // insufficient to prove absence. Do not pretend ASCII folding handles
    // native Unicode aliases.
    if !name.is_ascii() || name.ends_with([' ', '.']) || name.starts_with(' ') {
        return Err("unsupported sibling spelling in directory metadata".into());
    }
    Ok(name.to_ascii_lowercase())
}

fn index_listing(id: StableFileId, entries: Vec<DirectoryEntry>) -> Result<Listing, String> {
    let mut indexed = BTreeMap::new();
    let mut occupied_names = BTreeSet::new();
    for entry in entries {
        let key = folded_name(&entry.name)?;
        let alias = entry
            .portable_alias
            .as_ref()
            .ok_or("missing paired long/short-name directory metadata")?
            .short_name
            .as_deref()
            .map(folded_name)
            .transpose()?;
        if !occupied_names.insert(key.clone()) || indexed.insert(key.clone(), entry).is_some() {
            return Err("directory long/short-name views contain a collision".into());
        }
        if let Some(alias) = alias
            && alias != key
            && !occupied_names.insert(alias)
        {
            return Err("directory long/short-name views contain a collision".into());
        }
    }
    Ok(Listing {
        id,
        entries: indexed,
        occupied_names,
    })
}

fn listing(file: &File, budget: &mut Budget) -> Result<Listing, String> {
    budget.begin_listing().map_err(str::to_owned)?;
    reject_case_sensitive_directory(file).map_err(|e| e.to_string())?;
    let id = stable_id(file).map_err(|e| e.to_string())?;
    let entries = portable_input_directory_entries(file).map_err(|e| e.to_string())?;
    budget.entries = budget
        .entries
        .checked_add(entries.len())
        .ok_or("inventory entry overflow")?;
    if budget.entries > MAX_LOCATION_DISCOVERY_METADATA_ENTRIES || !budget.time_available() {
        return Err("directory metadata inventory reached its observation budget".into());
    }
    index_listing(id, entries)
}

fn open_measured_directory(
    parent: &File,
    entry: &DirectoryEntry,
    parent_id: &StableFileId,
) -> Result<File, String> {
    if !is_dir(entry)
        || entry.attributes & FORBIDDEN != 0
        || !safe_relative(&entry.name)
        || entry.file_id == [0; 16]
    {
        return Err("nonordinary or unsupported directory metadata was not followed".into());
    }
    let file = open_relative_directory(
        parent,
        &entry.name,
        0,
        FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0,
    )?
    .ok_or("enumerated directory disappeared")?;
    let id = stable_id(&file).map_err(|e| e.to_string())?;
    if id.volume_serial_number != parent_id.volume_serial_number || id.file_id != entry.file_id {
        return Err("directory identity changed after enumeration".into());
    }
    Ok(file)
}

#[derive(Default)]
struct Snapshot {
    listings: BTreeMap<String, Listing>,
    diagnostic: Option<String>,
}

fn note(issue: &mut Option<String>, message: impl AsRef<str>) {
    // Report a bounded reason rather than retaining directory listings or
    // unrelated file names/content in output.
    let message: String = message
        .as_ref()
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_control() {
                c
            } else {
                ' '
            }
        })
        .take(180)
        .collect();
    let message = if message.trim().is_empty() {
        "incomplete metadata observation"
    } else {
        message.trim()
    };
    if let Some(prior) = issue.as_mut() {
        if !prior.split("; ").any(|part| part == message) && prior.len() + message.len() + 2 <= 1000
        {
            prior.push_str("; ");
            prior.push_str(message);
        }
    } else {
        *issue = Some(message.into());
    }
}

fn before(file: &File, relative: &str, depth: usize, budget: &mut Budget, snapshot: &mut Snapshot) {
    let observed = match listing(file, budget) {
        Ok(observed) => observed,
        Err(reason) => {
            note(
                &mut snapshot.diagnostic,
                format!("baseline directory listing: {reason}"),
            );
            return;
        }
    };
    // A complete immediate listing proves absence at its own level even
    // when another existing branch is inaccessible. The horizon is explicit:
    // only directory names through MAX_LOCATION_DISCOVERY_DEPTH are observed.
    for child in observed.entries.values().filter(|entry| is_dir(entry)) {
        let path = joined(relative, &child.name);
        if !safe_relative(&path) || child.attributes & FORBIDDEN != 0 {
            note(
                &mut snapshot.diagnostic,
                "a nonordinary or unsupported directory branch was skipped",
            );
            continue;
        }
        if depth + 1 >= MAX_LOCATION_DISCOVERY_DEPTH {
            continue;
        }
        if !budget.time_available()
            || budget.directories >= MAX_LOCATION_DISCOVERY_DIRECTORIES
            || budget.entries >= MAX_LOCATION_DISCOVERY_METADATA_ENTRIES
        {
            note(
                &mut snapshot.diagnostic,
                "directory metadata inventory reached its observation budget",
            );
            break;
        }
        match open_measured_directory(file, child, &observed.id) {
            Ok(held) => before(&held, &path, depth + 1, budget, snapshot),
            Err(_) => note(
                &mut snapshot.diagnostic,
                "an existing directory branch could not be safely held",
            ),
        }
    }
    snapshot
        .listings
        .insert(relative.to_ascii_lowercase(), observed);
}

#[derive(Clone, Copy)]
struct Root {
    anchor: InstalledLocationAnchor,
    capture: InstalledCaptureAnchor<'static>,
}

const ROOTS: [Root; 2] = [
    Root {
        anchor: InstalledLocationAnchor::ProgramFiles,
        capture: InstalledCaptureAnchor::MachineProgramFiles,
    },
    Root {
        anchor: InstalledLocationAnchor::ProgramFilesX86,
        capture: InstalledCaptureAnchor::MachineProgramFilesX86,
    },
];

struct AnchorBaseline {
    root: Root,
    hold: Option<Directories>,
    snapshot: Snapshot,
}

pub(crate) struct DiscoveryBaseline {
    anchors: Vec<AnchorBaseline>,
}

impl DiscoveryBaseline {
    /// Called exactly once before the held installer is resumed. Keep only
    /// the anchor lease during installation, not holds on existing children.
    pub(crate) fn take() -> Self {
        let mut anchors = Vec::new();
        for root in ROOTS {
            let mut budget = Budget::new();
            let mut snapshot = Snapshot::default();
            let hold = match Directories::hold(Path::new(root.anchor.guest_path())) {
                Ok(hold) => match hold.duplicate_leaf() {
                    Ok(file) => {
                        before(&file, "", 0, &mut budget, &mut snapshot);
                        Some(hold)
                    }
                    Err(_) => {
                        note(
                            &mut snapshot.diagnostic,
                            "fixed discovery anchor could not be duplicated",
                        );
                        None
                    }
                },
                Err(_) => {
                    note(
                        &mut snapshot.diagnostic,
                        "fixed discovery anchor was unavailable",
                    );
                    None
                }
            };
            anchors.push(AnchorBaseline {
                root,
                hold,
                snapshot,
            });
        }
        Self { anchors }
    }

    pub(crate) fn finish(self) -> InstallerLocationDiscovery {
        let mut roots = Vec::new();
        // Do not mistake a previously observed directory moved to a new
        // name (including between the two same-volume fixed anchors) for
        // a newly discovered subtree. Beyond the declared horizon remains
        // unmeasured, and no claim is made about origin of captured contents.
        let previous_directory_ids: BTreeSet<[u8; 16]> = self
            .anchors
            .iter()
            .flat_map(|anchor| anchor.snapshot.listings.values())
            .flat_map(|listing| listing.entries.values())
            .filter(|entry| is_dir(entry))
            .map(|entry| entry.file_id)
            .collect();
        let mut location_count = 0;
        let mut candidate_count = 0;
        for baseline in self.anchors {
            let mut budget = Budget::new();
            let pre_scan_complete = baseline.snapshot.diagnostic.is_none();
            let mut post = PostScan {
                root: baseline.root,
                before: &baseline.snapshot,
                previous_directory_ids: &previous_directory_ids,
                budget: &mut budget,
                location_count: &mut location_count,
                locations: Vec::new(),
                diagnostic: None,
            };
            if let Some(hold) = baseline.hold.as_ref() {
                match hold.revalidate().and_then(|()| hold.duplicate_leaf()) {
                    Ok(file) => post.visit(&file, "", 0),
                    Err(_) => note(
                        &mut post.diagnostic,
                        "fixed anchor identity was not revalidated",
                    ),
                }
            } else {
                note(
                    &mut post.diagnostic,
                    "fixed anchor did not have a pre-install lease",
                );
            }
            let post_scan_complete = post.diagnostic.is_none();
            let (locations, post_diagnostic) = post.finish(&mut candidate_count);
            let mut diagnostic = baseline.snapshot.diagnostic.clone();
            if let Some(post_diagnostic) = post_diagnostic {
                note(&mut diagnostic, post_diagnostic);
            }
            roots.push(InstalledLocationRootObservation {
                anchor: baseline.root.anchor,
                pre_scan_complete,
                post_scan_complete,
                locations,
                diagnostic,
            });
        }
        InstallerLocationDiscovery {
            locations_complete: roots
                .iter()
                .all(|root| root.pre_scan_complete && root.post_scan_complete),
            roots,
        }
    }
}

struct PostScan<'a> {
    root: Root,
    before: &'a Snapshot,
    previous_directory_ids: &'a BTreeSet<[u8; 16]>,
    budget: &'a mut Budget,
    location_count: &'a mut usize,
    locations: Vec<PendingLocation>,
    diagnostic: Option<String>,
}

struct PendingLocation {
    held: File,
    location: DiscoveredInstallLocation,
}

impl PostScan<'_> {
    fn finish(
        mut self,
        candidate_count: &mut usize,
    ) -> (Vec<DiscoveredInstallLocation>, Option<String>) {
        // Metadata discovery is complete before potentially slower closed-tree
        // PE scanning. Every confirmed location remains visible if candidate
        // measurement later hits the independent time/count budget.
        let deadline = Instant::now() + SNAPSHOT_TIME;
        self.locations.sort_by(|a, b| {
            a.location
                .root_relative_path
                .cmp(&b.location.root_relative_path)
        });
        for pending in &mut self.locations {
            measure_location(
                self.root,
                &pending.held,
                &mut pending.location,
                deadline,
                candidate_count,
            );
        }
        (
            self.locations.into_iter().map(|row| row.location).collect(),
            self.diagnostic,
        )
    }
    fn visit(&mut self, file: &File, relative: &str, depth: usize) {
        let Some(prior) = self.before.listings.get(&relative.to_ascii_lowercase()) else {
            note(
                &mut self.diagnostic,
                "no complete baseline listing exists for an existing branch",
            );
            return;
        };
        let observed = match listing(file, self.budget) {
            Ok(observed) if observed.id == prior.id => observed,
            Ok(_) => {
                note(
                    &mut self.diagnostic,
                    "an existing branch changed directory identity",
                );
                return;
            }
            Err(reason) => {
                note(
                    &mut self.diagnostic,
                    format!("post-install directory listing: {reason}"),
                );
                return;
            }
        };
        // A removed/identity-substituted existing object is a metadata change,
        // not a new root. Never descend through a substituted ancestor.
        for (key, old) in &prior.entries {
            if is_dir(old)
                && !observed.entries.get(key).is_some_and(|entry| {
                    entry.name == old.name && entry.file_id == old.file_id && is_dir(entry)
                })
            {
                note(
                    &mut self.diagnostic,
                    "an existing directory was removed, renamed or replaced",
                );
            }
        }
        // Prioritize new siblings from a complete parent listing before
        // spending the bounded walk on other existing subdirectories.
        for (key, child) in observed
            .entries
            .iter()
            .filter(|(key, entry)| is_dir(entry) && !prior.entries.contains_key(*key))
            .chain(
                observed
                    .entries
                    .iter()
                    .filter(|(key, entry)| is_dir(entry) && prior.entries.contains_key(*key)),
            )
        {
            let path = joined(relative, &child.name);
            if !safe_relative(&path) || child.attributes & FORBIDDEN != 0 {
                note(
                    &mut self.diagnostic,
                    "a nonordinary or unsupported directory branch was skipped",
                );
                continue;
            }
            if !self.budget.time_available() {
                note(
                    &mut self.diagnostic,
                    "directory metadata inventory reached its observation budget",
                );
                break;
            }
            if let Some(old) = prior.entries.get(key) {
                if old.name != child.name || old.file_id != child.file_id || !is_dir(old) {
                    note(
                        &mut self.diagnostic,
                        "an existing name or identity changed; not a fresh location",
                    );
                    continue;
                }
                if depth + 1 < MAX_LOCATION_DISCOVERY_DEPTH {
                    match open_measured_directory(file, child, &observed.id) {
                        Ok(held) => self.visit(&held, &path, depth + 1),
                        Err(_) => note(
                            &mut self.diagnostic,
                            "an existing directory branch could not be safely held",
                        ),
                    }
                }
                continue;
            }
            if !prior.absent_name(key) {
                note(
                    &mut self.diagnostic,
                    "a prior short-name alias occupied this name; absence was not established",
                );
                continue;
            }
            if self.previous_directory_ids.contains(&child.file_id) {
                note(
                    &mut self.diagnostic,
                    "a previously observed directory moved to a different name; not a fresh location",
                );
                continue;
            }
            // Immediate parent was fully listed before under the same ID.
            // This maximal absent leaf is the only location; never advertise
            // its children separately.
            if *self.location_count >= MAX_LOCATION_DISCOVERY_LOCATIONS {
                note(&mut self.diagnostic, "new location result limit reached");
                break;
            }
            let held = match open_measured_directory(file, child, &observed.id) {
                Ok(held) => held,
                Err(_) => {
                    note(
                        &mut self.diagnostic,
                        "a newly observed directory could not be safely held",
                    );
                    continue;
                }
            };
            *self.location_count += 1;
            self.locations.push(PendingLocation {
                held,
                location: DiscoveredInstallLocation {
                    root_relative_path: path,
                    absence_confirmed: true,
                    candidate_scan_complete: false,
                    candidates: Vec::new(),
                    diagnostic: None,
                },
            });
        }
    }
}

fn measure_location(
    root: Root,
    held: &File,
    location: &mut DiscoveredInstallLocation,
    deadline: Instant,
    candidate_count: &mut usize,
) {
    // Existing capture scanner already enforces a closed, bounded held
    // new tree (ordinary directory/children, safe names, no reparse,
    // links/streams or unstable file identity). No archive is created.
    if Instant::now() >= deadline || *candidate_count >= MAX_LOCATION_DISCOVERY_CANDIDATES {
        note(
            &mut location.diagnostic,
            "candidate observation budget reached",
        );
        return;
    }
    let measured = (|| -> Result<_, String> {
        let identity = stable_id(held).map_err(|e| e.to_string())?;
        let (tree, manifest) =
            hold_installed_payload_at(root.capture, &location.root_relative_path)
                .map_err(|e| e.to_string())?;
        let root_identity = &tree.authority().root_identity;
        if root_identity.volume_serial_number != format!("{:016x}", identity.volume_serial_number)
            || root_identity.file_id != hex::encode(identity.file_id)
        {
            return Err("held subtree and candidate scan identity differ".into());
        }
        let candidates = measured_candidates_for_scope(
            &tree,
            &manifest,
            ExeInstallCaptureScope::MachineProgramFilesDiscovery,
        )?;
        tree.revalidate().map_err(|e| e.to_string())?;
        if stable_id(held).map_err(|e| e.to_string())? != identity {
            return Err("new subtree identity was not stable".into());
        }
        Ok(candidates)
    })();
    match measured {
        Ok(candidates)
            if Instant::now() < deadline
                && candidates.len() <= MAX_LOCATION_DISCOVERY_CANDIDATES - *candidate_count =>
        {
            *candidate_count += candidates.len();
            location.candidate_scan_complete = true;
            location.candidates = candidates;
        }
        Ok(_) => note(
            &mut location.diagnostic,
            "candidate observation budget reached",
        ),
        Err(reason) => note(
            &mut location.diagnostic,
            format!("new subtree failed the bounded ordinary held PE scan: {reason}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn discovery_counts_prior_short_names_as_occupied_without_traversing_them() {
        use crate::exact_dispose::PortableAliasObservation;
        fn metadata(long: &str, short: &str, value: u8) -> DirectoryEntry {
            DirectoryEntry {
                name: long.into(),
                file_id: [value; 16],
                attributes: FILE_ATTRIBUTE_DIRECTORY.0,
                ea_size: 0,
                reparse_tag: 0,
                portable_alias: Some(PortableAliasObservation {
                    file_id: u64::from(value),
                    short_name: Some(short.into()),
                }),
            }
        }
        let id = StableFileId {
            volume_serial_number: 1,
            file_id: [9; 16],
        };
        let baseline = index_listing(
            id.clone(),
            vec![
                metadata("Program Directory", "PROGRA~1", 1),
                metadata("Vendor Product Directory", "VENDOR", 2),
            ],
        )
        .unwrap();
        // Either exact later literal name could previously resolve to a
        // different ordinary location. Neither is an absent-before name.
        assert!(!baseline.absent_name("progra~1"));
        assert!(!baseline.absent_name("vendor"));
        assert!(baseline.absent_name("newproduct"));
        assert!(!baseline.entries.contains_key("progra~1"));
        assert!(!baseline.entries.contains_key("vendor"));
        assert!(baseline.entries.contains_key("vendor product directory"));
        assert!(
            index_listing(
                id,
                vec![
                    metadata("First Directory", "COLLIDE", 1),
                    metadata("COLLIDE", "COLLIDE", 2),
                ]
            )
            .is_err()
        );
    }

    #[test]
    fn bounded_discovery_metadata_proves_only_complete_same_parent_long_name_absence() {
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let temp = Scratch(std::env::temp_dir().join(format!(
            "aiw-install-discovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        )));
        fs::create_dir(&temp.0).unwrap();
        let root = temp.0.as_path();
        fs::create_dir(root.join("Vendor")).unwrap();
        let deep = root.join(r"Vendor\Product\v1\Win64\release");
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir(root.join("Unrelated")).unwrap();
        fs::write(root.join("old.exe"), b"not an executable").unwrap();
        let hold = Directories::hold(root).unwrap();
        let leaf = hold.duplicate_leaf().unwrap();
        let mut before_snapshot = Snapshot::default();
        let mut budget = Budget::new();
        before(&leaf, "", 0, &mut budget, &mut before_snapshot);
        assert!(before_snapshot.diagnostic.is_none());
        assert_eq!(before_snapshot.listings.len(), 7);
        assert!(before_snapshot.listings[""].entries.contains_key("old.exe"));
        assert!(
            !before_snapshot.listings["vendor"]
                .entries
                .contains_key("newapp")
        );

        fs::create_dir(deep.join("bin")).unwrap();
        fs::create_dir(root.join("Vendor").join("NewApp")).unwrap();
        fs::create_dir(root.join("Vendor").join("NewApp").join("Child")).unwrap();
        fs::create_dir(root.join("Another")).unwrap();
        fs::rename(root.join("Unrelated"), root.join("MovedExisting")).unwrap();
        // Introduce one junction pointing to existing ordinary content. It
        // must never be followed or presented as an absent ordinary subtree.
        let junction = root.join("Linked");
        let junction_made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(root.join("MovedExisting"))
            .output()
            .unwrap()
            .status
            .success();
        assert!(junction_made);
        fs::remove_file(root.join("old.exe")).unwrap();
        fs::create_dir(root.join("old.exe")).unwrap();
        let mut post_budget = Budget::new();
        let mut locations = 0;
        let mut candidates = MAX_LOCATION_DISCOVERY_CANDIDATES; // no content reads in this regression
        let previous_directory_ids = before_snapshot
            .listings
            .values()
            .flat_map(|listing| listing.entries.values())
            .filter(|entry| is_dir(entry))
            .map(|entry| entry.file_id)
            .collect();
        let mut post = PostScan {
            root: ROOTS[0],
            before: &before_snapshot,
            previous_directory_ids: &previous_directory_ids,
            budget: &mut post_budget,
            location_count: &mut locations,
            locations: Vec::new(),
            diagnostic: None,
        };
        post.visit(&leaf, "", 0);
        let (found, diagnostic) = post.finish(&mut candidates);
        let paths: Vec<_> = found
            .iter()
            .map(|p| p.root_relative_path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "Another",
                r"Vendor\NewApp",
                r"Vendor\Product\v1\Win64\release\bin"
            ]
        );
        assert!(
            found.iter().all(|p| p.absence_confirmed
                && !p.candidate_scan_complete
                && p.diagnostic.is_some())
        );
        assert!(diagnostic.is_some()); // occupied/renamed/linked existing names never become locations
        fs::remove_dir(&junction).unwrap();

        let mut exhausted = Budget::new();
        exhausted.directories = MAX_LOCATION_DISCOVERY_DIRECTORIES;
        let mut incomplete = Snapshot::default();
        before(&leaf, "", 0, &mut exhausted, &mut incomplete);
        assert!(incomplete.listings.is_empty() && incomplete.diagnostic.is_some());
    }
}
