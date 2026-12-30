//! Shared reviewed saved-file intake for visible application operator sessions.
use super::*;
pub use aiw_provider_wsb::operator_session::PORTABLE_OPERATOR_ARTIFACT_GUEST_ROOT;
pub use aiw_schema::{MAX_OPERATOR_ARTIFACT_BYTES, OperatorArtifactContract};
use aiw_windows_platform::HeldApplicationFile;

/// Optional file-check selection. The reference is measured locally only;
/// the approved project contains its digest and size, never a host path.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorArtifactSelection {
    pub input: Option<PathBuf>,
    pub expected_reference: PathBuf,
    pub output_leaf: String,
}

fn measure_operator_file(path: &Path, leaf: String) -> Result<aiw_schema::OperatorArtifactFile> {
    let held_path = aiw_windows_platform::hold_existing_fixed_file(path)?;
    let held = HeldApplicationFile::open_bounded(held_path.path(), MAX_OPERATOR_ARTIFACT_BYTES)?;
    let result = aiw_schema::OperatorArtifactFile {
        leaf,
        sha256: held.observation().sha256.clone(),
        size_bytes: held.observation().size_bytes,
    };
    if !result.valid() {
        bail!("Choose a bounded ordinary file and a safe single Windows filename.");
    }
    held.revalidate()?;
    held_path.revalidate()?;
    Ok(result)
}

/// Retain exact reviewed ordinary bytes while another workflow copies or
/// verifies a fixed transport file. The approved leaf describes its guest
/// filename; the local transport file need not have that same name.
pub struct HeldReviewedOperatorFile {
    location: aiw_windows_platform::HeldExistingFixedFile,
    file: HeldApplicationFile,
}

impl HeldReviewedOperatorFile {
    pub fn file(&self) -> &HeldApplicationFile {
        &self.file
    }

    pub fn revalidate(&self) -> Result<()> {
        self.file.revalidate()?;
        self.location.revalidate()?;
        if self.location.identity()? != self.file.observation().identity {
            bail!("Reviewed file identity changed.");
        }
        Ok(())
    }
}

pub fn hold_reviewed_operator_file(
    path: &Path,
    expected: &aiw_schema::OperatorArtifactFile,
) -> Result<HeldReviewedOperatorFile> {
    if !expected.valid() {
        bail!("Invalid reviewed operator file.");
    }
    let location = aiw_windows_platform::hold_existing_fixed_file(path)?;
    let file = HeldApplicationFile::open_bounded(location.path(), MAX_OPERATOR_ARTIFACT_BYTES)?;
    if file.observation().sha256 != expected.sha256
        || file.observation().size_bytes != expected.size_bytes
    {
        bail!("Operator file bytes differ from the reviewed hash or size.");
    }
    let held = HeldReviewedOperatorFile { location, file };
    held.revalidate()?;
    Ok(held)
}

pub fn measure_operator_selection(
    selection: &OperatorArtifactSelection,
) -> Result<aiw_schema::OperatorArtifactContract> {
    let input = selection
        .input
        .as_ref()
        .map(|path| {
            let leaf = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| anyhow!("Input needs a safe filename."))?
                .to_owned();
            measure_operator_file(path, leaf)
        })
        .transpose()?;
    let output =
        measure_operator_file(&selection.expected_reference, selection.output_leaf.clone())?;
    let contract = aiw_schema::OperatorArtifactContract { input, output };
    if !contract.valid() {
        bail!("Input and output must use distinct safe Windows filenames.");
    }
    Ok(contract)
}
