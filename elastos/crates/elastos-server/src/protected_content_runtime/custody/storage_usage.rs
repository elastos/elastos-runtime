use super::*;

/// Plan B POOL-MINT: the one host storage account (Anders #388): the bytes
/// of other parties' custody data this host keeps, across every pool it
/// serves: every root's share store, the shares a stopped pool's set-aside
/// root still retains (`pools/*.stopped-*`, PM-F3), the copies of its
/// pools' files this member keeps (MEMBER-COPIES) and those being staged
/// (PR2-F1), and the objects staged for pool viewing sessions (PR4-F1).
/// Nothing is deleted.
pub(crate) fn host_custody_storage_bytes(data_dir: &Path) -> anyhow::Result<u64> {
    let mut roots: Vec<PathBuf> = custody_provider_root_paths(data_dir)?
        .iter()
        .map(|root| custody_root_dir(data_dir, root))
        .collect();
    let pools = custody_provider_base(data_dir).join(custody_provider::CUSTODY_POOL_ROOTS_DIR);
    match fs::read_dir(&pools) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.contains(".stopped-"))
                {
                    roots.push(entry.path());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut total = crate::custody_consent::member_copies_bytes(data_dir)?
        .saturating_add(crate::custody_consent::member_copy_staging_bytes(data_dir)?)
        .saturating_add(crate::carrier::mint_handoff_storage_bytes(data_dir)?)
        .saturating_add(
            crate::custody_pool_seal::storage::host_remote_seal_storage_bytes(data_dir)?,
        )
        .saturating_add(crate::custody_pool_service::pool_session_stage_bytes(
            data_dir,
        )?);
    for root in roots {
        let store = custody_provider::node_share_store_dir(&root);
        let entries = match fs::read_dir(&store) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let metadata = fs::symlink_metadata(entry?.path())?;
            if metadata.is_file() {
                total = total.saturating_add(metadata.len());
            }
        }
    }
    Ok(total)
}
