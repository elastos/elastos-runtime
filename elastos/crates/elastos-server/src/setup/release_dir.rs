//! A release folder on this computer as the byte source for install and setup, for a
//! desktop app that carries its release (`elastos install --from <dir>`).
//!
//! The folder holds `release-head.json`, `release.json`, `sources.json`, and every
//! artifact named by its CID. The folder is untrusted: install takes the head CID,
//! publisher DID, and `sources.json` SHA-256 from its caller. Signature, CID, SHA-256,
//! channel, and candidate admission checks all pass before anything from the folder
//! executes or writes to disk.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::Context;

static SELECTED: OnceLock<PathBuf> = OnceLock::new();

const METADATA_MAX_BYTES: usize = 256 * 1024;
const SOURCES_MAX_BYTES: usize = 64 * 1024;
const RUNTIME_MAX_BYTES: u64 = 512 * 1024 * 1024;
const SETUP_IN_PROGRESS_FILE: &str = ".setup-in-progress.json";
const SETUP_IN_PROGRESS_SCHEMA: &str = "elastos.setup-in-progress/v1";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SetupInProgressMarker {
    schema: String,
    publisher_did: String,
    head_cid: String,
    version: String,
    runtime_sha256: String,
}

fn setup_in_progress_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SETUP_IN_PROGRESS_FILE)
}

fn read_setup_in_progress(data_dir: &Path) -> anyhow::Result<Option<SetupInProgressMarker>> {
    let path = setup_in_progress_path(data_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    anyhow::ensure!(
        meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= METADATA_MAX_BYTES as u64,
        "setup marker {} is not a bounded regular file",
        path.display()
    );
    let bytes = fs::read(&path)?;
    let marker: SetupInProgressMarker = serde_json::from_slice(&bytes)
        .with_context(|| format!("setup marker {} is invalid", path.display()))?;
    let valid_sha256 = marker.runtime_sha256.len() == 64
        && marker
            .runtime_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    anyhow::ensure!(
        marker.schema == SETUP_IN_PROGRESS_SCHEMA
            && !marker.publisher_did.is_empty()
            && !marker.head_cid.is_empty()
            && !marker.version.is_empty()
            && valid_sha256,
        "setup marker {} has unexpected fields or schema",
        path.display()
    );
    Ok(Some(marker))
}

fn write_setup_in_progress(
    data_dir: &Path,
    publisher_did: &str,
    head_cid: &str,
    version: &str,
    runtime_sha256: &str,
) -> anyhow::Result<()> {
    let path = setup_in_progress_path(data_dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        anyhow::ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "setup marker {} must not be a symlink or directory",
            path.display()
        );
    }
    let marker = SetupInProgressMarker {
        schema: SETUP_IN_PROGRESS_SCHEMA.to_string(),
        publisher_did: publisher_did.to_string(),
        head_cid: head_cid.to_string(),
        version: version.to_string(),
        runtime_sha256: runtime_sha256.to_string(),
    };
    let bytes = serde_json::to_vec_pretty(&marker)?;
    let temp = data_dir.join(format!(".setup-in-progress.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&temp, &bytes)?;
    }
    if let Err(err) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(err.into());
    }
    Ok(())
}

/// Remove `.setup-in-progress.json` only after `installed_release::read_without_migration`
/// verifies the installed release is intact and complete.
pub(crate) fn clear_setup_in_progress_if_admitted(data_dir: &Path) -> anyhow::Result<()> {
    if read_setup_in_progress(data_dir)?.is_none() {
        return Ok(());
    }
    let source = super::installed_release_source(data_dir)?
        .context("cannot clear setup marker without an installed release source")?;
    let binary = fs::canonicalize(&source.install_path)?;
    crate::installed_release::read_without_migration(data_dir, &binary, &source).with_context(
        || "refusing to clear setup marker because installed release verification failed",
    )?;
    let path = setup_in_progress_path(data_dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Result of `elastos install --from`: either fresh/resumed setup should run, or
/// an existing Home from the same trusted publisher was adopted intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    SetupNeeded(PathBuf),
    AdoptedExisting(PathBuf),
}

impl InstallOutcome {
    pub fn binary_path(&self) -> &Path {
        match self {
            Self::SetupNeeded(path) | Self::AdoptedExisting(path) => path,
        }
    }
}

/// CLI arguments for `elastos install`.
#[derive(Debug, clap::Args)]
pub struct InstallArgs {
    /// Release folder: release-head.json, release.json, sources.json and artifacts named by CID
    #[arg(long, value_name = "DIR")]
    pub from: PathBuf,
    /// Where the `elastos` command goes (default ~/.local/bin)
    #[arg(long, value_name = "DIR")]
    pub install_dir: Option<PathBuf>,
    /// The only publisher DID accepted to sign the release
    #[arg(long, value_name = "DID")]
    pub publisher: String,
    /// CID of the exact release-head.json to install
    #[arg(long, value_name = "CID")]
    pub head: String,
    /// SHA-256 of the release folder's sources.json (its update endpoints)
    #[arg(long, value_name = "HEX")]
    pub sources_sha256: String,
}

/// CLI handler for `elastos install --from ...`.
pub fn run_install_command(data_dir: &Path, args: InstallArgs) -> anyhow::Result<()> {
    let install_dir = match args.install_dir {
        Some(dir) => dir,
        None => dirs::home_dir()
            .ok_or_else(|| anyhow::anyhow!("no home folder"))?
            .join(".local/bin"),
    };
    match install_with_data_dir(
        data_dir,
        &args.from,
        &install_dir,
        &args.publisher,
        &args.head,
        &args.sources_sha256,
    )? {
        InstallOutcome::SetupNeeded(binary) => {
            let status = std::process::Command::new(&binary)
                .arg("setup")
                .arg("--from")
                .arg(&args.from)
                .stdin(std::process::Stdio::null())
                .status()?;
            anyhow::ensure!(
                status.success(),
                "setup from the release folder failed ({status})"
            );
        }
        InstallOutcome::AdoptedExisting(binary) => {
            println!(
                "Adopted existing ElastOS installation at {}",
                binary.display()
            );
        }
    }
    Ok(())
}

/// Fetches signed setup metadata (components, model catalog, collaboration network) from
/// either the selected release folder or the trusted Carrier source.
pub(super) async fn fetch_signed_setup_parts(
    data_dir: &Path,
    source: &crate::sources::TrustedSource,
    released_bytes: &[u8],
    components_cid: &str,
    components_size: usize,
    catalog_limit: usize,
) -> anyhow::Result<(
    super::ComponentsManifest,
    Vec<u8>,
    Option<Vec<u8>>,
    crate::capsule_record::Admission,
    Option<Vec<u8>>,
)> {
    if selected().is_none() {
        println!("Connecting to the release source...");
    }
    let client = match selected() {
        Some(_) => None,
        None => Some(crate::carrier::CarrierClient::connect_trusted_source(source, 15).await?),
    };
    let result = async {
        let components = fetch_pinned(client.as_ref(), components_cid, components_size).await?;
        let (manifest, admission) = crate::capsule_record::admit_release(
            released_bytes,
            &source.publisher_dids,
            &components,
            crate::update::detect_release_platform(),
        )?;
        let catalog = if let Some(trust) = &manifest.model_catalog {
            let bytes = fetch_pinned(client.as_ref(), &trust.head_cid, catalog_limit).await?;
            super::verify_pinned_model_catalog(trust, &bytes)?;
            Some(bytes)
        } else {
            None
        };
        let network = crate::collaboration_release_network::fetch_release_network(
            data_dir,
            manifest.collaboration_network.as_ref(),
            |pin| {
                let cid = pin.head_cid.clone();
                let client = client.as_ref();
                async move {
                    fetch_pinned(
                        client,
                        &cid,
                        crate::collaboration_startup::MAX_STARTUP_CONFIG_BYTES,
                    )
                    .await
                }
            },
        )
        .await?;
        Ok::<_, anyhow::Error>((manifest, components, catalog, admission, network))
    }
    .await;
    if let Some(client) = client {
        client.close().await;
    }
    result
}

/// Pinned bytes by CID from the selected release folder, else from the trusted source.
async fn fetch_pinned(
    client: Option<&crate::carrier::CarrierClient>,
    cid: &str,
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    match (selected(), client) {
        (Some(dir), _) => read(dir, cid, max_bytes),
        (None, Some(client)) => client.fetch_content_bounded(cid, max_bytes).await,
        (None, None) => anyhow::bail!("no trusted source connection for {cid}"),
    }
}

/// Makes `dir` this process's byte source for setup. Set once, before setup runs.
pub fn select(dir: &Path) -> anyhow::Result<()> {
    let dir = fs::canonicalize(dir)
        .with_context(|| format!("release folder {} is not readable", dir.display()))?;
    anyhow::ensure!(
        dir.is_dir(),
        "release folder {} is not a folder",
        dir.display()
    );
    SELECTED
        .set(dir)
        .map_err(|_| anyhow::anyhow!("a release folder is already selected"))
}

pub(crate) fn selected() -> Option<&'static Path> {
    SELECTED.get().map(PathBuf::as_path)
}

/// Opens `<dir>/<name>` once, without following a link or blocking on a pipe, and
/// refuses anything but a regular file.
fn open_entry(dir: &Path, name: &str) -> anyhow::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(name))
        .with_context(|| format!("the release folder has no readable {name}"))?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "{name} in the release folder is not a regular file"
    );
    Ok(file)
}

fn read_entry(dir: &Path, name: &str, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_entry(dir, name)?
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= max_bytes,
        "{name} in the release folder exceeds its {max_bytes}-byte bound"
    );
    Ok(bytes)
}

/// A CID is letters and digits only, so the name cannot leave the folder.
fn ensure_cid_name(cid: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !cid.is_empty() && cid.len() <= 128 && cid.bytes().all(|b| b.is_ascii_alphanumeric()),
        "release folder lookup needs a CID, not {cid:?}"
    );
    Ok(())
}

/// The artifact named `cid`, refused above `max_bytes` as a Carrier reply would be.
pub(crate) fn read(dir: &Path, cid: &str, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    ensure_cid_name(cid)?;
    read_entry(dir, cid, max_bytes)
}

pub(crate) fn open(dir: &Path, cid: &str) -> anyhow::Result<fs::File> {
    ensure_cid_name(cid)?;
    open_entry(dir, cid)
}

pub(crate) fn has_cid_file(dir: &Path, cid: &str) -> bool {
    ensure_cid_name(cid).is_ok()
        && fs::symlink_metadata(dir.join(cid)).is_ok_and(|meta| meta.file_type().is_file())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

/// Refuses lab/dev release versions or mismatched baked publishers in release builds,
/// matching `install.sh` version validation (`X.Y.Z` or `X.Y.Z-{alpha|beta|rc}.N`).
fn verify_release_publisher_policy(publisher: &str, version_str: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        publisher.starts_with("did:key:z") && publisher.len() > "did:key:z".len(),
        "invalid release publisher DID {publisher:?}"
    );
    let ver = semver::Version::parse(version_str)
        .with_context(|| format!("invalid signed release version {version_str:?}"))?;
    if !ver.pre.is_empty() {
        let pre = ver.pre.as_str();
        let valid_pre = pre.split_once('.').is_some_and(|(tag, n)| {
            matches!(tag, "alpha" | "beta" | "rc")
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
        });
        anyhow::ensure!(
            valid_pre,
            "lab or non-release prerelease version {version_str:?} is refused"
        );
    }
    if !cfg!(debug_assertions) {
        anyhow::ensure!(
            !ver.build.as_str().to_ascii_lowercase().contains("lab"),
            "lab release build metadata {version_str:?} is refused in release builds"
        );
        if let Some(pinned) =
            option_env!("ELASTOS_OFFICIAL_PUBLISHER_DID").filter(|s| !s.is_empty())
        {
            anyhow::ensure!(
                publisher == pinned,
                "lab or non-official publisher {publisher} is refused in release builds"
            );
        }
    }
    Ok(())
}

/// Verify folder metadata, binary hash/signature, and `sources.json` BEFORE writing anything
/// or running any executable from the folder.
struct VerifiedReleaseFolder {
    version: String,
    runtime: Vec<u8>,
    head: Vec<u8>,
    release: Vec<u8>,
    sources: serde_json::Value,
    config: crate::sources::TrustedSourcesConfig,
}

fn verify_folder(
    dir: &Path,
    binary_target: &Path,
    publisher: &str,
    head_cid: &str,
    sources_sha256: &str,
) -> anyhow::Result<VerifiedReleaseFolder> {
    let head = read_entry(dir, "release-head.json", METADATA_MAX_BYTES)?;
    crate::update::verify_release_metadata_cid(head_cid, &head)
        .context("release-head.json is not the release this installer was given")?;
    let release = read_entry(dir, "release.json", METADATA_MAX_BYTES)?;
    let manifest: serde_json::Value = serde_json::from_slice(&release)?;
    let version = manifest["payload"]["version"]
        .as_str()
        .context("the release names no version")?
        .to_string();
    verify_release_publisher_policy(publisher, &version)?;

    let descriptor =
        &manifest["payload"]["platforms"][crate::update::detect_release_platform()]["binary"];
    let (Some(cid), Some(size), Some(sha256)) = (
        descriptor["cid"].as_str(),
        descriptor["size"].as_u64(),
        descriptor["sha256"].as_str(),
    ) else {
        anyhow::bail!("the release names no Runtime for this computer");
    };
    anyhow::ensure!(
        size <= RUNTIME_MAX_BYTES,
        "the release's Runtime is too large"
    );
    let runtime = read(dir, cid, size as usize)?;
    anyhow::ensure!(
        runtime.len() as u64 == size && sha256_hex(&runtime) == sha256,
        "the Runtime in the release folder is not the one the release names"
    );

    let sources_bytes = read_entry(dir, "sources.json", SOURCES_MAX_BYTES)?;
    anyhow::ensure!(
        sha256_hex(&sources_bytes) == sources_sha256,
        "sources.json is not the one this installer was given"
    );
    let mut sources: serde_json::Value = serde_json::from_slice(&sources_bytes)?;
    let install_path = binary_target
        .to_str()
        .context("the install folder path is not UTF-8")?;
    for source in sources["sources"]
        .as_array_mut()
        .context("the release folder's sources.json lists no source")?
    {
        source["install_path"] = install_path.into();
        source["publisher_dids"] = serde_json::json!([publisher]);
        source["head_cid"] = head_cid.into();
    }
    let config: crate::sources::TrustedSourcesConfig = serde_json::from_value(sources.clone())?;
    let default_source = config
        .default_source()
        .context("the release folder's sources.json has no default source")?;
    crate::installed_release::admit_candidate(
        binary_target,
        default_source,
        &runtime,
        &head,
        &release,
    )?;

    Ok(VerifiedReleaseFolder {
        version,
        runtime,
        head,
        release,
        sources,
        config,
    })
}

/// Installs the folder's Runtime through the shared `install_release` transaction,
/// or adopts an existing Home from the same trusted publisher without overwriting it.
///
/// Trust comes from the caller, never from the folder: `head_cid` names the exact
/// release head, `publisher` is its only accepted signer, and `sources_sha256` pins
/// the folder's update endpoints. Nothing is written or executed before verification.
pub fn install(
    from: &Path,
    install_dir: &Path,
    publisher: &str,
    head_cid: &str,
    sources_sha256: &str,
) -> anyhow::Result<InstallOutcome> {
    install_with_data_dir(
        &crate::sources::default_data_dir(),
        from,
        install_dir,
        publisher,
        head_cid,
        sources_sha256,
    )
}

pub fn install_with_data_dir(
    data_dir: &Path,
    from: &Path,
    install_dir: &Path,
    publisher: &str,
    head_cid: &str,
    sources_sha256: &str,
) -> anyhow::Result<InstallOutcome> {
    let dir = fs::canonicalize(from)
        .with_context(|| format!("release folder {} is not readable", from.display()))?;
    let runtime_bin = data_dir.join("bin").join("elastos");
    let command_link = install_dir.join("elastos");

    // Verify all signatures, digests, publisher policy, and candidate binary BEFORE
    // checking or mutating anything on disk or running any binary from the folder.
    let verified = verify_folder(&dir, &runtime_bin, publisher, head_cid, sources_sha256)?;

    let existing_source = if crate::sources::trusted_sources_path(data_dir).exists() {
        let current = crate::sources::load_trusted_sources(data_dir)?;
        let default = current.default_source().cloned().ok_or_else(|| {
            anyhow::anyhow!("existing trusted sources file on this computer has no default source")
        })?;
        anyhow::ensure!(
            default.publisher_dids.iter().any(|did| did == publisher),
            "ElastOS data on this computer trusts a different publisher; this installation was not changed"
        );
        Some(default)
    } else {
        None
    };

    if let Some(current) = &existing_source {
        if let Some(outcome) = resolve_and_verify_existing_binary(
            data_dir,
            current,
            &runtime_bin,
            &command_link,
            publisher,
            head_cid,
            &verified,
        )? {
            migrate_principal_roots(data_dir)?;
            return Ok(outcome);
        }
    } else if fs::symlink_metadata(&runtime_bin).is_ok()
        || fs::symlink_metadata(&command_link).is_ok()
    {
        let link_safe = match fs::symlink_metadata(&command_link) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Ok(_) => {
                fs::canonicalize(&command_link).ok().as_ref()
                    == fs::canonicalize(&runtime_bin).ok().as_ref()
            }
            Err(_) => false,
        };
        let resumable_activation =
            crate::install_transaction::InstallTransaction::has_pending_recovery(&runtime_bin)
                && link_safe;
        if !resumable_activation {
            anyhow::bail!(
                "ElastOS is already installed; remove or repair it before installing here"
            );
        }
    }

    // Admission passed above; stage private copies so the folder cannot change under us.
    let scratch = tempfile::tempdir()?;
    let staged = scratch.path().join("elastos");
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&staged)?
            .write_all(&verified.runtime)?;
    }
    let reported = std::process::Command::new(&staged)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .context("the release's Runtime did not run on this computer")?;
    anyhow::ensure!(
        reported.status.success()
            && reported.stderr.is_empty()
            && String::from_utf8_lossy(&reported.stdout).trim_end_matches('\n')
                == format!("elastos {}", verified.version),
        "the release's Runtime does not report version {}; this installation was not changed",
        verified.version
    );

    let _ = &verified.config;
    let head_path = scratch.path().join("release-head.json");
    let release_path = scratch.path().join("release.json");
    let sources_path = scratch.path().join("sources.json");
    fs::write(&head_path, &verified.head)?;
    fs::write(&release_path, &verified.release)?;
    fs::write(&sources_path, serde_json::to_vec_pretty(&verified.sources)?)?;

    fs::create_dir_all(install_dir)?;
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data_dir)?;
        let bin_dir = data_dir.join("bin");
        if let Ok(meta) = fs::symlink_metadata(&bin_dir) {
            anyhow::ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "{} must be a real directory inside {}",
                bin_dir.display(),
                data_dir.display()
            );
        } else {
            fs::DirBuilder::new().mode(0o700).create(&bin_dir)?;
        }
    }
    crate::update::install_release_at_same_publisher(
        data_dir,
        &runtime_bin,
        Some(&command_link),
        [
            staged.as_path(),
            sources_path.as_path(),
            head_path.as_path(),
            release_path.as_path(),
        ],
        false,
    )?;
    link_runtime_command(&runtime_bin, &command_link)?;
    migrate_principal_roots(data_dir)?;
    write_setup_in_progress(
        data_dir,
        publisher,
        head_cid,
        &verified.version,
        &sha256_hex(&verified.runtime),
    )?;
    Ok(InstallOutcome::SetupNeeded(runtime_bin))
}

fn resolve_and_verify_existing_binary(
    data_dir: &Path,
    current: &crate::sources::TrustedSource,
    runtime_bin: &Path,
    command_link: &Path,
    publisher: &str,
    head_cid: &str,
    verified: &VerifiedReleaseFolder,
) -> anyhow::Result<Option<InstallOutcome>> {
    let recorded_binary = Path::new(&current.install_path);
    let canonical_runtime = fs::canonicalize(runtime_bin).ok();
    let canonical_recorded = if current.install_path.is_empty() {
        None
    } else {
        fs::canonicalize(recorded_binary).ok()
    };
    let candidate_binaries = [runtime_bin, recorded_binary, command_link];
    let Some(selected) = candidate_binaries
        .into_iter()
        .find(|p| !p.as_os_str().is_empty() && fs::symlink_metadata(p).is_ok())
    else {
        return Ok(None);
    };
    let resolved = fs::canonicalize(selected).with_context(|| {
        format!(
            "existing Runtime at {} could not be resolved; repair or remove it before continuing",
            selected.display()
        )
    })?;
    let resolved_meta = fs::symlink_metadata(&resolved)?;
    anyhow::ensure!(
        resolved_meta.is_file() && !resolved_meta.file_type().is_symlink(),
        "existing Runtime at {} is not a regular file; repair or remove it before continuing",
        selected.display()
    );
    let matches_allowed_target = canonical_runtime.as_ref() == Some(&resolved)
        || canonical_recorded.as_ref() == Some(&resolved);
    anyhow::ensure!(
        matches_allowed_target,
        "existing Runtime command {} does not point to this installation's Runtime; repair or remove it before continuing",
        selected.display()
    );
    if crate::install_transaction::InstallTransaction::has_pending_recovery(&resolved) {
        return Ok(None);
    }
    let same_release = current.head_cid == head_cid
        && current.publisher_dids == [publisher]
        && current.installed_version == verified.version;
    let verified_sha256 = sha256_hex(&verified.runtime);
    let setup_marker = read_setup_in_progress(data_dir)?;
    let components_present = data_dir.join("components.json").is_file();
    let verify_runtime_bytes = || -> anyhow::Result<()> {
        let actual_bytes = fs::read(&resolved)
            .with_context(|| format!("existing Runtime at {} is unreadable", resolved.display()))?;
        anyhow::ensure!(
            actual_bytes.len() == verified.runtime.len()
                && sha256_hex(&actual_bytes) == verified_sha256,
            "existing Runtime at {} does not match the signed release; repair or remove it before resuming setup",
            resolved.display()
        );
        Ok(())
    };
    if let Some(marker) = setup_marker {
        let marker_matches = marker.publisher_did == publisher
            && marker.head_cid == head_cid
            && marker.version == verified.version
            && marker.runtime_sha256 == verified_sha256;
        anyhow::ensure!(
            same_release && marker_matches,
            "interrupted setup marker does not match this signed release; repair or remove it before continuing"
        );
        verify_runtime_bytes()?;
        ensure_runtime_command_linked(&resolved, command_link)?;
        return Ok(Some(InstallOutcome::SetupNeeded(resolved)));
    }
    if components_present {
        crate::installed_release::read_without_migration(data_dir, &resolved, current)
            .with_context(|| {
                format!(
                    "existing Runtime at {} failed installed release verification",
                    resolved.display()
                )
            })?;
        return Ok(Some(InstallOutcome::AdoptedExisting(resolved)));
    }
    if same_release {
        verify_runtime_bytes()?;
        ensure_runtime_command_linked(&resolved, command_link)?;
        write_setup_in_progress(
            data_dir,
            publisher,
            head_cid,
            &verified.version,
            &verified_sha256,
        )?;
        return Ok(Some(InstallOutcome::SetupNeeded(resolved)));
    }
    Ok(None)
}

fn ensure_runtime_command_linked(resolved: &Path, command_link: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(command_link) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = command_link.parent() {
                fs::create_dir_all(parent)?;
            }
            link_runtime_command(resolved, command_link)
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            let link_target = fs::canonicalize(command_link).ok();
            anyhow::ensure!(
                link_target.is_none() || link_target.as_deref() == Some(resolved),
                "existing Runtime command {} does not point to this installation's Runtime; repair or remove it before continuing",
                command_link.display()
            );
            link_runtime_command(resolved, command_link)
        }
        Ok(_) => anyhow::bail!(
            "existing Runtime command {} is not a symlink to this installation's Runtime; repair or remove it before continuing",
            command_link.display()
        ),
        Err(err) => Err(err.into()),
    }
}

fn link_runtime_command(target: &Path, link: &Path) -> anyhow::Result<()> {
    let parent = link.parent().context("command link directory missing")?;
    let temp = parent.join(format!(".elastos.link.{}", std::process::id()));
    let _ = fs::remove_file(&temp);
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, &temp)?;
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, &temp)?;
    if let Err(error) = fs::rename(&temp, link) {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }
    Ok(())
}

fn migrate_principal_roots(data_dir: &Path) -> anyhow::Result<()> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let backup = data_dir.join("backups").join(format!(
        "principal-root-upgrade-{stamp}-{}",
        std::process::id()
    ));
    crate::api::auth_gateway::migrate_configured_principal_roots_offline(data_dir, &backup)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use sha2::{Digest, Sha256};

    fn did_for_key(key: &SigningKey) -> String {
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(key.verifying_key().as_bytes());
        format!("did:key:z{}", bs58::encode(multicodec).into_string())
    }

    fn sign_envelope(key: &SigningKey, domain: &str, payload: serde_json::Value) -> Vec<u8> {
        let canonical = serde_json::to_string(&payload).unwrap();
        let mut digest_input = domain.as_bytes().to_vec();
        digest_input.push(0);
        digest_input.extend_from_slice(canonical.as_bytes());
        let digest = Sha256::digest(&digest_input);
        let sig = key.sign(&digest);
        serde_json::to_vec(&json!({
            "payload": payload,
            "signature": hex::encode(sig.to_bytes()),
            "signer_did": did_for_key(key),
        }))
        .unwrap()
    }

    fn raw_cid(bytes: &[u8]) -> String {
        let hash = Sha256::digest(bytes);
        let mut raw = vec![0x01, 0x55, 0x12, 0x20];
        raw.extend_from_slice(&hash);
        cid::Cid::try_from(raw).unwrap().to_string()
    }

    fn fake_runtime_script(version: &str) -> Vec<u8> {
        format!(
            "#!/bin/sh\n# {}\necho \"elastos {version}\"\n",
            " ".repeat(200)
        )
        .into_bytes()
    }

    struct Fixture {
        dir: tempfile::TempDir,
        publisher: String,
        head_cid: String,
        sources_sha256: String,
        runtime_cid: String,
    }

    fn write_fixture(version: &str, channel: &str) -> Fixture {
        write_fixture_with_key(version, channel, 7)
    }

    fn write_fixture_with_key(version: &str, channel: &str, key_seed: u8) -> Fixture {
        let key = SigningKey::from_bytes(&[key_seed; 32]);
        let publisher = did_for_key(&key);
        let dir = tempfile::tempdir().unwrap();
        let platform = crate::update::detect_release_platform();
        let runtime = fake_runtime_script(version);
        let runtime_cid = raw_cid(&runtime);
        let runtime_sha = sha256_hex(&runtime);
        fs::write(dir.path().join(&runtime_cid), &runtime).unwrap();

        let components =
            br#"{"schema":"elastos.components/v1","external":{},"capsules":{},"profiles":{}}"#;
        let components_cid = raw_cid(components);
        let components_sha = sha256_hex(components);
        let release_payload = json!({
            "schema": "elastos.release/v1",
            "version": version,
            "channel": channel,
            "released_at": 1797000000u64,
            "platforms": {
                platform: {
                    "binary": {
                        "cid": runtime_cid,
                        "sha256": runtime_sha,
                        "size": runtime.len()
                    },
                    "components": {
                        "cid": components_cid,
                        "sha256": components_sha,
                        "size": components.len()
                    }
                }
            }
        });
        let release_bytes = sign_envelope(&key, "elastos.release.v1", release_payload);
        let release_cid = raw_cid(&release_bytes);
        let release_sha = sha256_hex(&release_bytes);
        fs::write(dir.path().join("release.json"), &release_bytes).unwrap();

        let head_payload = json!({
            "schema": "elastos.release.head/v1",
            "version": version,
            "channel": channel,
            "latest_release_cid": release_cid,
            "release_sha256": release_sha,
            "updated_at": 1797000001u64,
            "signer_did": publisher,
        });
        let head_bytes = sign_envelope(&key, "elastos.release.head.v1", head_payload);
        let head_cid = raw_cid(&head_bytes);
        fs::write(dir.path().join("release-head.json"), &head_bytes).unwrap();

        let sources_json = serde_json::to_vec(&json!({
            "schema": "elastos.trusted-sources/v1",
            "default_source": "default",
            "sources": [{
                "name": "default",
                "publisher_dids": [publisher],
                "channel": channel,
                "discovery_uri": "elastos://source/canary/0000",
                "connect_ticket": "",
                "gateways": ["https://elastos.elacitylabs.com"],
                "install_path": "/tmp/placeholder",
                "installed_version": version,
                "head_cid": head_cid,
                "publisher_node_id": "",
                "ipns_name": ""
            }]
        }))
        .unwrap();
        let sources_sha256 = sha256_hex(&sources_json);
        fs::write(dir.path().join("sources.json"), &sources_json).unwrap();

        Fixture {
            dir,
            publisher,
            head_cid,
            sources_sha256,
            runtime_cid,
        }
    }

    #[test]
    fn valid_folder_installs_and_interrupted_setup_resumes_idempotently() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");

        let out = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        let expected_bin = data.join("bin/elastos");
        assert_eq!(out, InstallOutcome::SetupNeeded(expected_bin.clone()));
        assert!(expected_bin.is_file());
        assert_eq!(fs::read_link(bin.join("elastos")).unwrap(), expected_bin);
        assert!(data.join("sources.json").is_file());

        // Interrupted before setup wrote components.json -> rerun completes cleanly without double-writing.
        let again = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        assert_eq!(
            again,
            InstallOutcome::SetupNeeded(fs::canonicalize(&expected_bin).unwrap())
        );
    }

    #[test]
    fn existing_terminal_home_is_adopted_without_overwriting() {
        let old = write_fixture("2.0.2", "stable");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        install_with_data_dir(
            &data,
            old.dir.path(),
            &bin,
            &old.publisher,
            &old.head_cid,
            &old.sources_sha256,
        )
        .unwrap();
        // Simulate completed setup & existing user identity file.
        fs::write(
            data.join("components.json"),
            br#"{"schema":"elastos.components/v1","external":{},"capsules":{},"profiles":{}}"#,
        )
        .unwrap();
        clear_setup_in_progress_if_admitted(&data).unwrap();
        fs::create_dir_all(data.join("identity")).unwrap();
        fs::write(data.join("identity/marker"), b"keep-me").unwrap();

        let new = write_fixture("2.1.0", "stable");
        let out = install_with_data_dir(
            &data,
            new.dir.path(),
            &bin,
            &new.publisher,
            &new.head_cid,
            &new.sources_sha256,
        )
        .unwrap();
        assert_eq!(
            out,
            InstallOutcome::AdoptedExisting(fs::canonicalize(data.join("bin/elastos")).unwrap())
        );
        assert_eq!(fs::read(data.join("identity/marker")).unwrap(), b"keep-me");
        let sources = crate::sources::load_trusted_sources(&data).unwrap();
        assert_eq!(sources.default_source().unwrap().installed_version, "2.0.2");
    }

    #[test]
    fn tampered_binary_and_bad_signature_and_lab_version_are_refused_without_writes() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");

        // Tamper runtime bytes: nothing must execute or write.
        let marker = root.path().join("ran");
        let bad = format!("#!/bin/sh\ntouch {}\necho tampered\n", marker.display());
        fs::write(fix.dir.path().join(&fix.runtime_cid), bad.as_bytes()).unwrap();
        let err = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Runtime"), "{err}");
        assert!(!marker.exists());
        assert!(!data.exists());
        assert!(!bin.exists());

        // Wrong publisher DID is refused before writes.
        let fix2 = write_fixture("2.1.0-rc.5", "canary");
        let wrong_did = did_for_key(&SigningKey::from_bytes(&[9u8; 32]));
        let err = install_with_data_dir(
            &data,
            fix2.dir.path(),
            &bin,
            &wrong_did,
            &fix2.head_cid,
            &fix2.sources_sha256,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Signature")
                || err.to_string().contains("signer")
                || !data.exists(),
            "{err}"
        );
        assert!(!data.exists());

        // Lab prerelease tag refused.
        let lab = write_fixture("2.1.0-lab.1", "canary");
        let err = install_with_data_dir(
            &data,
            lab.dir.path(),
            &bin,
            &lab.publisher,
            &lab.head_cid,
            &lab.sources_sha256,
        )
        .unwrap_err();
        assert!(err.to_string().contains("lab"), "{err}");
        assert!(!data.exists());
    }

    #[test]
    fn interrupted_setup_verifies_selected_binary_and_rejects_tampered_or_untrusted_link() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        let expected_bin = data.join("bin/elastos");
        assert_eq!(fs::read_link(bin.join("elastos")).unwrap(), expected_bin);

        // 1. Valid symlink to genuine verified binary passes and returns canonical target.
        let ok = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        assert_eq!(
            ok,
            InstallOutcome::SetupNeeded(fs::canonicalize(&expected_bin).unwrap())
        );

        // 2. Modified byte in installed binary fails closed instead of running tampered code.
        let original = fs::read(&expected_bin).unwrap();
        let mut tampered = original.clone();
        tampered[0] ^= 0x01;
        fs::write(&expected_bin, &tampered).unwrap();
        let err = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");

        // 3. Missing installed binary with command link pointing to an untrusted file fails closed.
        fs::remove_file(&expected_bin).unwrap();
        let evil = root.path().join("evil-elastos");
        fs::write(&evil, &original).unwrap();
        fs::remove_file(bin.join("elastos")).unwrap();
        std::os::unix::fs::symlink(&evil, bin.join("elastos")).unwrap();
        let err = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not point to this installation"),
            "{err}"
        );
    }

    #[test]
    fn install_from_resumes_after_components_json_written() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        let first = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        let expected_bin = fs::canonicalize(data.join("bin/elastos")).unwrap();
        assert_eq!(fs::canonicalize(first.binary_path()).unwrap(), expected_bin);
        assert!(matches!(first, InstallOutcome::SetupNeeded(_)));
        assert!(data.join(".setup-in-progress.json").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(data.join(".setup-in-progress.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Simulate interruption right after components.json publication (providers/Home missing).
        fs::write(
            data.join("components.json"),
            br#"{"schema":"elastos.components/v1","external":{},"capsules":{},"profiles":{}}"#,
        )
        .unwrap();
        let resumed = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .expect("interrupted install after components.json must resume");
        assert_eq!(resumed, InstallOutcome::SetupNeeded(expected_bin));

        // Clearing the marker succeeds only when installed release verification passes.
        clear_setup_in_progress_if_admitted(&data).expect("admitted release clears marker");
        assert!(!data.join(".setup-in-progress.json").exists());
    }

    #[test]
    fn install_from_resumes_midway_through_component_installation() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        let expected = fs::canonicalize(
            install_with_data_dir(
                &data,
                fix.dir.path(),
                &bin,
                &fix.publisher,
                &fix.head_cid,
                &fix.sources_sha256,
            )
            .unwrap()
            .binary_path(),
        )
        .unwrap();

        fs::write(
            data.join("components.json"),
            br#"{"schema":"elastos.components/v1","external":{},"capsules":{},"profiles":{}}"#,
        )
        .unwrap();
        let partial_dir = data.join("capsules/wallet");
        fs::create_dir_all(&partial_dir).unwrap();
        fs::write(partial_dir.join(".partial"), b"half-extracted").unwrap();

        let resumed = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .expect("midway interrupted component install must resume");
        assert_eq!(resumed, InstallOutcome::SetupNeeded(expected));
    }

    #[test]
    fn install_from_refuses_tampered_runtime_during_interrupted_resume() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        fs::write(
            data.join("components.json"),
            br#"{"schema":"elastos.components/v1","external":{},"capsules":{},"profiles":{}}"#,
        )
        .unwrap();
        let installed_bin = data.join("bin/elastos");
        let mut bytes = fs::read(&installed_bin).unwrap();
        bytes[0] ^= 0x42;
        fs::write(&installed_bin, &bytes).unwrap();

        let err = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn install_from_refuses_different_release_during_interrupted_resume() {
        let fix_a = write_fixture("2.1.0-rc.5", "canary");
        let fix_b = write_fixture("2.1.0-rc.6", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        install_with_data_dir(
            &data,
            fix_a.dir.path(),
            &bin,
            &fix_a.publisher,
            &fix_a.head_cid,
            &fix_a.sources_sha256,
        )
        .unwrap();
        fs::write(
            data.join("components.json"),
            br#"{"schema":"elastos.components/v1","external":{},"capsules":{},"profiles":{}}"#,
        )
        .unwrap();

        let err = install_with_data_dir(
            &data,
            fix_b.dir.path(),
            &bin,
            &fix_b.publisher,
            &fix_b.head_cid,
            &fix_b.sources_sha256,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("verification") || err.to_string().contains("release"),
            "{err}"
        );
    }

    #[test]
    fn install_from_fails_closed_on_post_completion_corruption() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        fs::write(
            data.join("components.json"),
            br#"{"schema":"elastos.components/v1","external":{},"capsules":{},"profiles":{}}"#,
        )
        .unwrap();
        // Simulate completed setup clearing the marker; subsequent corrupt release state must fail closed.
        let _ = fs::remove_file(data.join(".setup-in-progress.json"));
        fs::write(data.join("installation/release.json"), b"{corrupt").unwrap();

        let err = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap_err();
        assert!(err.to_string().contains("verification"), "{err}");
    }

    #[test]
    fn setup_in_progress_marker_tolerates_unknown_fields_and_rejects_malformed() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        let marker_path = data.join(".setup-in-progress.json");
        let mut marker: serde_json::Value =
            serde_json::from_slice(&fs::read(&marker_path).unwrap()).unwrap();
        marker["future_field"] = json!("ignored-for-undo");
        fs::write(&marker_path, serde_json::to_vec_pretty(&marker).unwrap()).unwrap();
        let resumed = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .expect("unknown future field on setup marker must be tolerated");
        assert!(matches!(resumed, InstallOutcome::SetupNeeded(_)));

        marker["runtime_sha256"] = json!("not-a-sha256");
        fs::write(&marker_path, serde_json::to_vec_pretty(&marker).unwrap()).unwrap();
        assert!(install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .is_err());
    }

    #[test]
    fn install_from_recovers_interrupted_activation_before_sources_json() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let other = write_fixture_with_key("2.1.0-rc.5", "canary", 9);
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        let bin_dir = data.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&bin).unwrap();
        // Existing user data must remain intact across recovery.
        let user_data = data.join("user-note.txt");
        fs::write(&user_data, b"keep-me").unwrap();

        let runtime_bin = bin_dir.join("elastos");
        let verified = verify_folder(
            fix.dir.path(),
            &runtime_bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        let sources_bytes = serde_json::to_vec_pretty(&verified.sources).unwrap();
        let tx =
            crate::install_transaction::InstallTransaction::acquire(&data, &runtime_bin).unwrap();
        tx.prepare_with_controller_receipt(
            &[
                (
                    crate::install_transaction::ReleaseFile::RuntimeBinary,
                    verified.runtime.as_slice(),
                ),
                (
                    crate::install_transaction::ReleaseFile::Sources,
                    sources_bytes.as_slice(),
                ),
                (
                    crate::install_transaction::ReleaseFile::ReleaseHead,
                    verified.head.as_slice(),
                ),
                (
                    crate::install_transaction::ReleaseFile::ReleaseManifest,
                    verified.release.as_slice(),
                ),
            ],
            None,
        )
        .unwrap();
        tx.simulate_crash_after_runtime_activation_for_test()
            .unwrap();
        drop(tx);
        assert!(runtime_bin.is_file());
        assert!(!crate::sources::trusted_sources_path(&data).exists());
        assert!(crate::install_transaction::InstallTransaction::has_pending_recovery(&runtime_bin));

        // Same trusted release recovers the journal, installs sources.json,
        // links the command, writes the setup marker, and preserves user data.
        let outcome = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .expect("interrupted activation before sources.json must recover");
        let expected_bin = fs::canonicalize(&runtime_bin).unwrap();
        assert!(matches!(outcome, InstallOutcome::SetupNeeded(_)));
        assert_eq!(
            fs::canonicalize(outcome.binary_path()).unwrap(),
            expected_bin
        );
        assert!(crate::sources::trusted_sources_path(&data).is_file());
        assert_eq!(fs::canonicalize(bin.join("elastos")).unwrap(), expected_bin);
        assert!(data.join(".setup-in-progress.json").is_file());
        assert_eq!(fs::read(&user_data).unwrap(), b"keep-me");

        // Verify a different publisher cannot hijack a recovered Home whose
        // sources.json is restored by transaction recovery.
        let err = install_with_data_dir(
            &data,
            other.dir.path(),
            &bin,
            &other.publisher,
            &other.head_cid,
            &other.sources_sha256,
        )
        .unwrap_err();
        assert!(err.to_string().contains("different publisher"), "{err}");
        assert_eq!(fs::read(&user_data).unwrap(), b"keep-me");
    }

    #[test]
    fn install_from_recovers_post_commit_before_command_link_and_setup_marker() {
        let fix = write_fixture("2.1.0-rc.5", "canary");
        let other = write_fixture_with_key("2.1.0-rc.5", "canary", 9);
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let bin = root.path().join("bin");
        let user_data = data.join("user-note.txt");
        install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .unwrap();
        fs::write(&user_data, b"keep-me-post-commit").unwrap();
        // Simulate crash immediately after install_release_at committed,
        // before link_runtime_command and write_setup_in_progress ran.
        fs::remove_file(bin.join("elastos")).unwrap();
        fs::remove_file(data.join(".setup-in-progress.json")).unwrap();

        // Untrusted publisher must fail closed without touching user data or link.
        let err = install_with_data_dir(
            &data,
            other.dir.path(),
            &bin,
            &other.publisher,
            &other.head_cid,
            &other.sources_sha256,
        )
        .unwrap_err();
        assert!(err.to_string().contains("different publisher"), "{err}");
        assert!(!bin.join("elastos").exists());
        assert_eq!(fs::read(&user_data).unwrap(), b"keep-me-post-commit");

        // Same trusted release recreates both command link and setup marker.
        let expected_bin = fs::canonicalize(data.join("bin/elastos")).unwrap();
        let resumed = install_with_data_dir(
            &data,
            fix.dir.path(),
            &bin,
            &fix.publisher,
            &fix.head_cid,
            &fix.sources_sha256,
        )
        .expect("post-commit interruption before link and marker must resume");
        assert_eq!(resumed, InstallOutcome::SetupNeeded(expected_bin.clone()));
        assert_eq!(fs::canonicalize(bin.join("elastos")).unwrap(), expected_bin);
        assert!(data.join(".setup-in-progress.json").is_file());
        assert_eq!(fs::read(&user_data).unwrap(), b"keep-me-post-commit");
    }
}
