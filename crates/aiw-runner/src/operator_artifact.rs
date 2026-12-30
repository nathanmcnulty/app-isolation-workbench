//! Shared measured operator file-byte verification, independent of intake or boundary.
use super::*;

pub(crate) fn verify_bytes(
    bytes: &[u8],
    output: &aiw_schema::OperatorArtifactFile,
) -> Result<(), RunnerError> {
    if !output.valid()
        || bytes.len() as u64 != output.size_bytes
        || hex::encode(Sha256::digest(bytes)) != output.sha256
    {
        return Err(RunnerError::Receipt(
            "retained operator artifact differs from the expected output hash or size".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expected_reference_matches_exact_binary_bytes_not_newline_normalization() {
        let bytes = b"line\n\0binary";
        let file = aiw_schema::OperatorArtifactFile {
            leaf: "result.bin".into(),
            size_bytes: bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(bytes)),
        };
        verify_bytes(bytes, &file).unwrap();
        assert!(verify_bytes(b"line\r\n\0binary", &file).is_err());
        assert!(verify_bytes(b"line\n\0binarx", &file).is_err());
    }
}
