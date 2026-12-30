//! Bounded, optional before/after metadata for explicitly reviewed user subtrees.
//! Values and file bytes are never serialized. Changes do not determine the
//! runtime verdict or establish attribution, permissions, or broad coverage.
use crate::{
    ApplicationFileRoot, ApplicationFilesystemSnapshot, ApplicationRegistryRoot,
    ApplicationRegistrySnapshot, FilesystemSnapshotDiffResult, RegistryScope, RegistrySnapshotDiff,
    RegistryView, diff_filesystem_snapshots, registry_observations::diff_registry_scoped_snapshots,
};
use aiw_schema::{OperatorStateFileRoot, OperatorStateScope};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const OPERATOR_STATE_MAX_FILES: usize = 64;
pub const OPERATOR_STATE_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const OPERATOR_STATE_MAX_TOTAL_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const OPERATOR_STATE_MAX_REGISTRY_KEYS: usize = 64;
pub const OPERATOR_STATE_MAX_REGISTRY_VALUES: usize = 128;
pub const OPERATOR_STATE_MAX_METADATA_PATH: usize = 256;
pub const OPERATOR_USER_REGISTRY_SCOPES: [RegistryScope; 2] = [
    RegistryScope {
        root: ApplicationRegistryRoot::UserApplication,
        view: RegistryView::Registry64,
    },
    RegistryScope {
        root: ApplicationRegistryRoot::UserApplication,
        view: RegistryView::Registry32,
    },
];

pub const fn file_root(root: OperatorStateFileRoot) -> ApplicationFileRoot {
    match root {
        OperatorStateFileRoot::LocalAppData => ApplicationFileRoot::LocalAppData,
        OperatorStateFileRoot::RoamingAppData => ApplicationFileRoot::RoamingAppData,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorFilesystemObservation {
    /// True if the root was opened; false if proved absent; null if its
    /// existence could not be established. Content gaps remain separate.
    pub root_present: Option<bool>,
    pub snapshot: ApplicationFilesystemSnapshot,
}

impl OperatorFilesystemObservation {
    fn validate(&self, root: ApplicationFileRoot) -> Result<(), String> {
        self.snapshot.validate()?;
        let mut total = 0u64;
        for entry in &self.snapshot.entries {
            total = total
                .checked_add(entry.size_bytes)
                .ok_or("file state size overflow")?;
            if entry.root != root
                || entry.path.len() > OPERATOR_STATE_MAX_METADATA_PATH
                || !entry.path.is_ascii()
                || entry.path.bytes().any(|c| !(0x20..=0x7e).contains(&c))
                || entry.size_bytes > OPERATOR_STATE_MAX_FILE_BYTES
            {
                return Err("file state is outside the reviewed metadata scope".into());
            }
        }
        if self.snapshot.entries.len() > OPERATOR_STATE_MAX_FILES
            || total > OPERATOR_STATE_MAX_TOTAL_FILE_BYTES
            || self.snapshot.issues.iter().any(|issue| issue.root != root)
        {
            return Err("file state exceeds reviewed root or metadata limits".into());
        }
        match self.root_present {
            Some(false)
                if !self.snapshot.entries.is_empty() || !self.snapshot.issues.is_empty() =>
            {
                return Err("absent file root contradicts captured entries or issues".into());
            }
            None if !self.snapshot.entries.is_empty() || self.snapshot.issues.is_empty() => {
                return Err("unknown file root needs an issue and cannot have entries".into());
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorStatePhase {
    pub filesystem: Option<OperatorFilesystemObservation>,
    pub registry: Option<ApplicationRegistrySnapshot>,
}
impl OperatorStatePhase {
    pub fn validate(&self, scope: &OperatorStateScope) -> Result<(), String> {
        if !scope.valid()
            || self.filesystem.is_some() != scope.filesystem.is_some()
            || self.registry.is_some() != scope.registry_software_subtree.is_some()
        {
            return Err("state phase differs from reviewed scope".into());
        }
        if let (Some(fs), Some(requested)) = (&self.filesystem, &scope.filesystem) {
            fs.validate(file_root(requested.root))?;
        }
        if let Some(registry) = &self.registry {
            registry.validate_scopes(&OPERATOR_USER_REGISTRY_SCOPES)?;
            if registry.keys.len() > OPERATOR_STATE_MAX_REGISTRY_KEYS
                || registry.values.len() > OPERATOR_STATE_MAX_REGISTRY_VALUES
                || registry
                    .keys
                    .iter()
                    .any(|e| e.path.len() > OPERATOR_STATE_MAX_METADATA_PATH)
                || registry
                    .values
                    .iter()
                    .any(|e| e.path.len() > OPERATOR_STATE_MAX_METADATA_PATH)
            {
                return Err("registry state exceeds reviewed metadata limits".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorStateObservation {
    pub scope: OperatorStateScope,
    /// Null means the phase was not reached; a captured phase must classify
    /// every requested root, including absences and read/limit failures.
    pub before: Option<OperatorStatePhase>,
    pub after: Option<OperatorStatePhase>,
}

impl OperatorStateObservation {
    pub fn new(scope: OperatorStateScope) -> Self {
        Self {
            scope,
            before: None,
            after: None,
        }
    }

    pub fn validate(&self, expected: &OperatorStateScope) -> Result<(), String> {
        if !expected.valid()
            || &self.scope != expected
            || self.after.is_some() && self.before.is_none()
        {
            return Err("operator state scope or phase ordering differs".into());
        }
        for phase in [&self.before, &self.after].into_iter().flatten() {
            phase.validate(expected)?;
        }
        Ok(())
    }

    /// Independently derived display projection. Partial roots/views suppress
    /// their diffs rather than claiming removed/unchanged state from missing rows.
    pub fn changes(&self) -> Result<Option<OperatorStateChanges>, String> {
        self.validate(&self.scope)?;
        let (Some(before), Some(after)) = (&self.before, &self.after) else {
            return Ok(None);
        };
        let filesystem = match (&before.filesystem, &after.filesystem) {
            (Some(b), Some(a)) => Some(diff_filesystem_snapshots(&b.snapshot, &a.snapshot)?),
            _ => None,
        };
        let registry = match (&before.registry, &after.registry) {
            (Some(b), Some(a)) => Some(diff_registry_scoped_snapshots(
                b,
                a,
                &OPERATOR_USER_REGISTRY_SCOPES,
            )?),
            _ => None,
        };
        Ok(Some(OperatorStateChanges {
            filesystem,
            registry,
        }))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorStateChanges {
    pub filesystem: Option<FilesystemSnapshotDiffResult>,
    pub registry: Option<RegistrySnapshotDiff>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ApplicationFileEntry, FilesystemCaptureIssue, FilesystemCaptureIssueReason,
        FilesystemDiffKind, RegistryCaptureIssue, RegistryCaptureIssueReason, RegistryDiffKind,
        RegistryKeyEntry, RegistryValueEntry,
    };
    use aiw_schema::{OperatorStateFileScope, valid_operator_state_relative_path};

    fn scope() -> OperatorStateScope {
        OperatorStateScope {
            filesystem: Some(OperatorStateFileScope {
                root: OperatorStateFileRoot::RoamingAppData,
                relative_path: r"Vendor\State".into(),
            }),
            registry_software_subtree: Some("Vendor".into()),
        }
    }

    fn absent_phase() -> OperatorStatePhase {
        OperatorStatePhase {
            filesystem: Some(OperatorFilesystemObservation {
                root_present: Some(false),
                snapshot: ApplicationFilesystemSnapshot {
                    entries: vec![],
                    issues: vec![],
                },
            }),
            registry: Some(ApplicationRegistrySnapshot {
                keys: vec![],
                values: vec![],
                absent_roots: OPERATOR_USER_REGISTRY_SCOPES.to_vec(),
                issues: vec![],
            }),
        }
    }

    #[test]
    fn reviewed_user_subtrees_are_bounded_and_canonical() {
        for path in [
            "",
            ".",
            "..",
            r"..\Vendor",
            r"C:\Vendor",
            r"\server\share",
            r"Vendor\\State",
            "Vendor/State",
            "Vendor:ads",
            "Vendor*",
            "Vendor.",
            "Vendor ",
            " CON",
            "NUL.txt",
            "CON .txt",
            "CONIN$",
            "näme",
            "a\u{7f}",
        ] {
            assert!(!valid_operator_state_relative_path(path), "{path:?}");
        }
        assert!(!valid_operator_state_relative_path(&"a".repeat(241)));
        assert!(valid_operator_state_relative_path(
            r"Vendor Name\Product.state"
        ));
        assert!(scope().valid());
        assert!(
            !OperatorStateScope {
                filesystem: None,
                registry_software_subtree: None
            }
            .valid()
        );
    }

    #[test]
    fn complete_changes_and_incomplete_suppression_reuse_legacy_diff() {
        let scope = scope();
        let mut state = OperatorStateObservation::new(scope.clone());
        assert!(state.changes().unwrap().is_none());
        state.before = Some(absent_phase());
        assert!(state.changes().unwrap().is_none());
        state.after = Some(absent_phase());
        let after = state.after.as_mut().unwrap();
        let fs = after.filesystem.as_mut().unwrap();
        fs.root_present = Some(true);
        fs.snapshot.entries.push(ApplicationFileEntry {
            root: ApplicationFileRoot::RoamingAppData,
            path: "settings.ini".into(),
            size_bytes: 10,
            sha256: "a".repeat(64),
        });
        let reg = after.registry.as_mut().unwrap();
        reg.absent_roots.remove(0);
        reg.keys.push(RegistryKeyEntry {
            root: ApplicationRegistryRoot::UserApplication,
            view: RegistryView::Registry64,
            path: "".into(),
        });
        reg.values.push(RegistryValueEntry {
            root: ApplicationRegistryRoot::UserApplication,
            view: RegistryView::Registry64,
            path: "".into(),
            name: "Setting".into(),
            value_type: 1,
            size_bytes: 8,
            sha256: "b".repeat(64),
        });
        let changes = state.changes().unwrap().unwrap();
        assert_eq!(
            changes.filesystem.unwrap().diffs[0].kind,
            FilesystemDiffKind::Added
        );
        assert_eq!(
            changes.registry.unwrap().value_changes[0].kind,
            RegistryDiffKind::Added
        );

        let after = state.after.as_mut().unwrap();
        after
            .filesystem
            .as_mut()
            .unwrap()
            .snapshot
            .issues
            .push(FilesystemCaptureIssue {
                root: ApplicationFileRoot::RoamingAppData,
                reason: FilesystemCaptureIssueReason::LimitExceeded,
            });
        after
            .registry
            .as_mut()
            .unwrap()
            .issues
            .push(RegistryCaptureIssue {
                root: ApplicationRegistryRoot::UserApplication,
                view: RegistryView::Registry64,
                reason: RegistryCaptureIssueReason::Unreadable,
            });
        let changes = state.changes().unwrap().unwrap();
        let fs = changes.filesystem.unwrap();
        assert!(fs.diffs.is_empty());
        assert_eq!(fs.incomplete_roots, [ApplicationFileRoot::RoamingAppData]);
        let reg = changes.registry.unwrap();
        assert!(reg.key_changes.is_empty() && reg.value_changes.is_empty());
        assert_eq!(reg.incomplete_scopes, [OPERATOR_USER_REGISTRY_SCOPES[0]]);
    }

    #[test]
    fn inconsistent_root_status_and_extra_scope_are_refused() {
        let scope = scope();
        let mut phase = absent_phase();
        phase.validate(&scope).unwrap();
        let mut bad = phase.clone();
        bad.filesystem.as_mut().unwrap().root_present = None;
        assert!(bad.validate(&scope).is_err());
        let mut bad = phase.clone();
        bad.registry.as_mut().unwrap().absent_roots[0].root =
            ApplicationRegistryRoot::MachineApplication;
        assert!(bad.validate(&scope).is_err());
        let mut bad = phase.clone();
        bad.registry.as_mut().unwrap().absent_roots.pop();
        assert!(bad.validate(&scope).is_err());
        let mut bad = phase.clone();
        bad.filesystem
            .as_mut()
            .unwrap()
            .snapshot
            .entries
            .push(ApplicationFileEntry {
                root: ApplicationFileRoot::RoamingAppData,
                path: "file".into(),
                size_bytes: 0,
                sha256: "a".repeat(64),
            });
        assert!(bad.validate(&scope).is_err());
        let fs = phase.filesystem.as_mut().unwrap();
        fs.root_present = Some(true);
        fs.snapshot.entries = (0..=OPERATOR_STATE_MAX_FILES)
            .map(|n| ApplicationFileEntry {
                root: ApplicationFileRoot::RoamingAppData,
                path: format!("{n:03}.txt"),
                size_bytes: 0,
                sha256: "a".repeat(64),
            })
            .collect();
        assert!(phase.validate(&scope).is_err());
        let mut state = OperatorStateObservation::new(scope.clone());
        state.after = Some(absent_phase());
        assert!(state.validate(&scope).is_err());
        state.before = Some(absent_phase());
        let mut other = scope.clone();
        other.registry_software_subtree = Some("Other".into());
        assert!(state.validate(&other).is_err());
    }
}
