//! A prepared excerpt survives custody completion until the immutable listing
//! is bound. The source lock protects both this file and the pending terms.
use super::super::{read_runtime_media_prepared_part, RuntimeCustodyLibraryPublishInput};
use std::{path::Path, sync::Arc};

const MAX_CLIP_BYTES: usize = 3 * 1024 * 1024;
const HEADER_BYTES: usize = 32 + 2;

#[derive(Clone)]
pub(crate) struct Clip(pub(crate) Arc<[u8]>);

impl std::fmt::Debug for Clip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clip")
            .field("length", &self.0.len())
            .finish()
    }
}

pub(in crate::protected_content_runtime) fn attach(
    data_dir: &Path,
    input: &mut RuntimeCustodyLibraryPublishInput,
    operation_root: &Path,
    consumed: bool,
) -> anyhow::Result<()> {
    let Some(listing) = input.listing.as_mut() else {
        return Ok(());
    };
    let Some(seconds) = listing.preview_seconds else {
        return Ok(());
    };
    let path = super::pending_terms_path(
        data_dir,
        &input.principal_id,
        &input.object_uri,
        &input.source_storage,
    )?
    .with_extension("preview");
    listing.preview = Some(
        load_clip(&path, operation_root, seconds, consumed).map_err(|_| {
            super::super::RuntimeCustodyAttemptConflict::media_preparation_failed(Some(
                super::super::RuntimeMediaPreparationFailure::PreviewFailed,
            ))
        })?,
    );
    Ok(())
}

fn load_clip(
    path: &Path,
    operation_root: &Path,
    seconds: u16,
    consumed: bool,
) -> anyhow::Result<Clip> {
    // The operation identifies this source digest and attempt. A retry may
    // never substitute a clip from a previous file or a longer selection.
    let operation = operation_root
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let mut header = hex::decode(operation)?;
    header.extend_from_slice(&seconds.to_be_bytes());
    anyhow::ensure!(header.len() == HEADER_BYTES, "invalid preview operation");
    let bytes = if consumed {
        let stored = crate::collaboration_config::read_owner_only_file(
            path,
            MAX_CLIP_BYTES + HEADER_BYTES,
            "pending creator preview",
        )?;
        anyhow::ensure!(
            stored.starts_with(&header),
            "preview does not match the selected clip"
        );
        stored[HEADER_BYTES..].to_vec()
    } else {
        read_runtime_media_prepared_part(
            &operation_root.join(format!("preview-{seconds}.mp4")),
            true,
            MAX_CLIP_BYTES as u64,
        )?
    };
    anyhow::ensure!(bytes.get(4..8) == Some(b"ftyp"), "invalid prepared preview");
    if !consumed {
        header.extend_from_slice(&bytes);
        super::super::write_owner_only_bytes(path, &header)?;
    }
    Ok(Clip(bytes.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn preview_survives_consumption_only_for_the_same_source_attempt_and_duration() {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let op = root.path().join("ab".repeat(32));
        fs::create_dir(&op).unwrap();
        let path = super::super::pending_terms_path(
            root.path(),
            "principal:test",
            "localhost://Users/p/Creator/clip.mp4",
            "protected_principal_root",
        )
        .unwrap()
        .with_extension("preview");
        let bytes = b"\0\0\0\x18ftypisom";
        let input = op.join("preview-10.mp4");
        fs::write(&input, b"unrelated file").unwrap();
        assert!(load_clip(&path, &op, 10, false).is_err());
        fs::write(&input, bytes).unwrap();
        assert!(load_clip(&path, &op, 5, false).is_err());
        assert_eq!(load_clip(&path, &op, 10, false).unwrap().0.as_ref(), bytes);
        fs::remove_dir_all(&op).unwrap();
        assert_eq!(load_clip(&path, &op, 10, true).unwrap().0.as_ref(), bytes);
        assert!(load_clip(&path, &op, 5, true).is_err());
        assert!(load_clip(&path, &root.path().join("cd".repeat(32)), 10, true).is_err());
        super::super::clear(
            root.path(),
            "principal:test",
            "localhost://Users/p/Creator/clip.mp4",
            "protected_principal_root",
        );
        assert!(!path.exists());
    }
}
