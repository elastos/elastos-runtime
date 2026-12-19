use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
struct LibraryProjectionKey {
    path: PathBuf,
    principal_id: String,
    auth_state_sha256: Option<[u8; 32]>,
    dev: u64,
    ino: u64,
    file_len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

#[cfg(unix)]
const MAX_LIBRARY_PROJECTION_CACHE_ENTRIES: usize = 4096;

#[cfg(unix)]
type LibraryProjectionCacheMap = HashMap<LibraryProjectionKey, (u64, String, String)>;

#[cfg(unix)]
static LIBRARY_PROJECTION_CACHE: OnceLock<Mutex<LibraryProjectionCacheMap>> = OnceLock::new();

#[cfg(unix)]
fn auth_state_fingerprint(data_dir: &Path) -> Option<Option<[u8; 32]>> {
    let auth_path = crate::auth::auth_state_path(data_dir).ok()?;
    match fs::read(&auth_path) {
        Ok(bytes) => Some(Some(Sha256::digest(&bytes).into())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

#[cfg(unix)]
fn library_projection_key(
    data_dir: &Path,
    path: &Path,
    principal_id: &str,
    metadata: Option<&fs::Metadata>,
) -> Option<LibraryProjectionKey> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = metadata?;
    if !metadata.is_file() {
        return None;
    }
    let auth_state_sha256 = auth_state_fingerprint(data_dir)?;
    Some(LibraryProjectionKey {
        path: path.to_path_buf(),
        principal_id: principal_id.to_string(),
        auth_state_sha256,
        dev: metadata.dev(),
        ino: metadata.ino(),
        file_len: metadata.len(),
        mtime_sec: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime_sec: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    })
}

pub(super) fn cached_library_file_projection(
    data_dir: &Path,
    path: &Path,
    principal_id: &str,
    metadata: Option<&fs::Metadata>,
) -> Option<(u64, String, String)> {
    #[cfg(unix)]
    {
        let key = library_projection_key(data_dir, path, principal_id, metadata)?;
        let cache = LIBRARY_PROJECTION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock() {
            return guard.get(&key).cloned();
        }
    }
    #[cfg(not(unix))]
    let _ = (data_dir, path, principal_id, metadata);
    None
}

pub(super) fn store_library_file_projection(
    data_dir: &Path,
    path: &Path,
    principal_id: &str,
    metadata: Option<&fs::Metadata>,
    plaintext_size: u64,
    revision: &str,
    content_cid: &str,
) {
    #[cfg(unix)]
    {
        let Some(key) = library_projection_key(data_dir, path, principal_id, metadata) else {
            return;
        };
        let cache = LIBRARY_PROJECTION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut guard) = cache.lock() {
            if guard.len() >= MAX_LIBRARY_PROJECTION_CACHE_ENTRIES && !guard.contains_key(&key) {
                guard.clear();
            }
            guard.insert(
                key,
                (
                    plaintext_size,
                    revision.to_string(),
                    content_cid.to_string(),
                ),
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (
        data_dir,
        path,
        principal_id,
        metadata,
        plaintext_size,
        revision,
        content_cid,
    );
}

pub(super) fn invalidate_library_file_projection(path: &Path) {
    #[cfg(unix)]
    if let Some(cache) = LIBRARY_PROJECTION_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.retain(|key, _| key.path != path);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}
